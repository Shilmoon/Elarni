"""Check a downloaded draft release before the publish stage makes it public.

A draft is accepted only when it is one build's whole set of files: SHA256SUMS.sig is a valid Ed25519
signature by a pinned release key over "elarni-update-v1\\n" + SHA256SUMS, every file is in SHA256SUMS,
every package has build provenance from the release workflow at the draft's commit and from the same run,
nothing that run attested is left out, updater packages match update.go's exact filename patterns and
version/build, exactly one provenance bundle matches unsigned-candidate-provenance from that run, the tag
names the version it built, and the signed APK verifies with apksigner, matches the version/build, and
holds exactly what the run's unsigned APK holds.
"""
import argparse
import base64
import binascii
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = '.github/workflows/release.yml'
# The artifacts of that workflow's build stage holding the unsigned APK and detached provenance bundle.
APK_ARTIFACT = 'unsigned-candidate-linux'
PROVENANCE_ARTIFACT = 'unsigned-candidate-provenance'
# One attested file of each kind makes a build; the provenance job of the workflow lists the same files.
# The inventory itself is the subject list of the build's attestation, which names them all.
KINDS = ('*_amd64.deb', '*.AppImage', '*-linux-x64.tar.gz', '*-linux-bundled-sources.tar', '*.msi', '*.zip',
         '*-project-source.tar.gz', '*go-module-sources.tar.gz', '*.apk')
UNLISTED = ('SHA256SUMS', 'SHA256SUMS.sig')
# The publish stage's own signature, there already when a publish that failed after its upload runs again.
PUBLISHED = 'SHA256SUMS.sigstore.json'
# What signing adds to an APK besides the signing block, which is not an entry.
SIGNATURE = re.compile(r'META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))')

# Must stay in lockstep with Vendor/libXray/update/update.go.
SIGNED_FOR = b'elarni-update-v1\n'
MAX_SUMS_BYTES = 64 * 1024
UPDATE_PUBLIC_KEYS = (
    'cX8DIk4pLsEYHDd41RHWqeUQcjglqxmLgpfTp/9aAgg=',
)
UPDATER_PATTERNS = {
    'msi': re.compile(r'^Elarni-(\d+\.\d+\.\d+)-(\d+)-windows-x64(?:-UNSIGNED)?\.msi$'),
    'deb': re.compile(r'^elarni_(\d+\.\d+\.\d+)-(\d+)_amd64\.deb$'),
    'appimage': re.compile(r'^Elarni-(\d+\.\d+\.\d+)-(\d+)-x86_64\.AppImage$'),
    'apk': re.compile(r'^Elarni-(\d+\.\d+\.\d+)-(\d+)-android-arm64\.apk$'),
}
UPDATER_SUBJECT_GLOBS = {
    'msi': '*.msi',
    'deb': '*_amd64.deb',
    'appimage': '*.AppImage',
    'apk': '*.apk',
}

# Pure-Python RFC 8032 Ed25519 verification constants (matching Go crypto/ed25519).
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BASE = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
    1,
    (15112221349535400772501151409588531511454012693041857206046113283949847762202 *
     46316835694926478169428394003475163141307993866256225615783033603165251855960) % _ED_P,
)
_ED_IDENTITY = (0, 1, 1, 0)


class DraftError(Exception):
    pass


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(point, scalar):
    result = _ED_IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    return result


def _ed_decode_point(encoded):
    if len(encoded) != 32:
        return None
    y_int = int.from_bytes(encoded, 'little')
    sign = y_int >> 255
    y = y_int & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    v3 = pow(v, 3, _ED_P)
    v7 = (v3 * v3 * v) % _ED_P
    x = (u * v3 * pow((u * v7) % _ED_P, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if (vx2 - u) % _ED_P != 0:
        if (vx2 + u) % _ED_P == 0:
            x = (x * _ED_I) % _ED_P
        else:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def _ed_equal(p1, p2):
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % _ED_P == 0
            and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED_P == 0)


def ed25519_verify(public_key, message, signature):
    """Verify an RFC 8032 Ed25519 signature (matching Go crypto/ed25519.Verify)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    point_a = _ed_decode_point(public_key)
    point_r = _ed_decode_point(signature[:32])
    if point_a is None or point_r is None:
        return False
    scalar_s = int.from_bytes(signature[32:], 'little')
    if scalar_s >= _ED_L:
        return False
    digest = hashlib.sha512(signature[:32] + public_key + message).digest()
    scalar_k = int.from_bytes(digest, 'little') % _ED_L
    return _ed_equal(_ed_scalarmult(_ED_BASE, scalar_s),
                     _ed_add(point_r, _ed_scalarmult(point_a, scalar_k)))


def load_update_public_keys(update_go=None):
    """Load pinned base64 Ed25519 release public keys from Vendor/libXray/update/update.go."""
    path = Path(update_go) if update_go is not None else ROOT / 'Vendor/libXray/update/update.go'
    if not path.is_file():
        return UPDATE_PUBLIC_KEYS
    text = path.read_text(encoding='utf-8')
    block = re.search(r'var\s+keys\s*=\s*publicKeys\s*\((.*?)\)', text, re.S)
    if not block:
        raise DraftError(f'could not locate publicKeys(...) in {path}')
    found = tuple(re.findall(r'"([A-Za-z0-9+/=]+)"', block.group(1)))
    valid = []
    for encoded in found:
        try:
            raw = base64.b64decode(encoded, validate=True)
        except binascii.Error as error:
            raise DraftError(f'invalid base64 public key in {path}: {error}') from None
        if len(raw) != 32:
            raise DraftError(f'public key in {path} is {len(raw)} bytes, expected 32')
        valid.append(encoded)
    if not valid:
        raise DraftError(f'no pinned Ed25519 release public keys found in {path}')
    return tuple(valid)


def verify_sums_signature(sums_bytes, sig_bytes, public_keys=None):
    """Raise DraftError unless sig_bytes is a valid pinned-key Ed25519 signature of sums_bytes."""
    if not sums_bytes or len(sums_bytes) > MAX_SUMS_BYTES:
        raise DraftError(f'SHA256SUMS size {len(sums_bytes)} is outside 1..{MAX_SUMS_BYTES} bytes')
    try:
        sig_text = sig_bytes.decode('ascii').strip()
        raw_sig = base64.b64decode(sig_text, validate=True)
    except (UnicodeDecodeError, binascii.Error):
        raise DraftError('SHA256SUMS.sig is not valid base64') from None
    if len(raw_sig) != 64:
        raise DraftError(f'SHA256SUMS.sig decoded to {len(raw_sig)} bytes, expected 64')
    keys = UPDATE_PUBLIC_KEYS if public_keys is None else tuple(public_keys)
    if not keys:
        raise DraftError('no pinned Ed25519 public keys configured')
    message = SIGNED_FOR + sums_bytes
    for key in keys:
        raw_key = base64.b64decode(key, validate=True) if isinstance(key, str) else bytes(key)
        if len(raw_key) == 32 and ed25519_verify(raw_key, message, raw_sig):
            return
    raise DraftError('SHA256SUMS.sig failed Ed25519 verification against pinned release public keys')


def _find_android_tool(*names):
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    sdk_roots = []
    for var in ('ANDROID_HOME', 'ANDROID_SDK_ROOT'):
        if os.environ.get(var):
            sdk_roots.append(Path(os.environ[var]))
    sdk_roots.extend([
        Path('/usr/local/lib/android/sdk'),
        Path('/opt/android-sdk'),
        Path.home() / 'Library/Android/sdk',
    ])
    for sdk in sdk_roots:
        build_tools = sdk / 'build-tools'
        if not build_tools.is_dir():
            continue
        versions = sorted(
            (entry for entry in build_tools.iterdir() if entry.is_dir()),
            key=lambda p: tuple(int(part) if part.isdigit() else 0 for part in re.split(r'[.-]', p.name)),
            reverse=True,
        )
        for version_dir in versions:
            for name in names:
                for suffix in ('', '.bat', '.exe'):
                    candidate = version_dir / (name + suffix)
                    if candidate.is_file():
                        return str(candidate)
    return None


def parse_apksigner_output(output, expected_cert_sha256=None):
    """Validate `apksigner verify --verbose --print-certs` output and return the signer cert SHA-256."""
    if not re.search(r'^Verified using v[23] scheme\b.*:\s*true\s*$', output, re.M):
        raise DraftError('signed APK does not verify under APK Signature Scheme v2 or v3')
    certs = re.findall(r'^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$', output, re.M)
    if len(certs) != 1:
        raise DraftError(f'signed APK must report exactly one signing certificate digest, found {len(certs)}')
    actual = certs[0].lower()
    if expected_cert_sha256:
        expected = re.sub(r'[:\s]', '', expected_cert_sha256).lower()
        if not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise DraftError(f'invalid expected APK certificate SHA-256: {expected_cert_sha256!r}')
        if actual != expected:
            raise DraftError(f'signed APK certificate SHA-256 {actual} does not match pinned {expected}')
    return actual


def verify_apk_signature(apk_path, expected_cert_sha256=None):
    """Run `apksigner verify --verbose --print-certs` and verify scheme + optional cert fingerprint."""
    tool = _find_android_tool('apksigner')
    if not tool:
        raise DraftError('apksigner not found on PATH or in Android SDK build-tools')
    result = subprocess.run([tool, 'verify', '--verbose', '--print-certs', str(apk_path)],
                            capture_output=True, text=True)
    combined = (result.stdout or '') + '\n' + (result.stderr or '')
    if result.returncode != 0:
        raise DraftError(f'apksigner verify failed for {Path(apk_path).name}: {combined.strip()}')
    return parse_apksigner_output(combined, expected_cert_sha256=expected_cert_sha256)


def parse_aapt_badging(output, expected_version, expected_build):
    """Validate `aapt[2] dump badging` package name, versionName, versionCode, and release flag."""
    package_line = next((line for line in output.splitlines() if line.startswith('package: ')), '')
    if not package_line:
        raise DraftError('APK badging output contains no package header')
    name = re.search(r"\bname='([^']+)'", package_line)
    version_code = re.search(r"\bversionCode='([^']+)'", package_line)
    version_name = re.search(r"\bversionName='([^']+)'", package_line)
    if not (name and version_code and version_name):
        raise DraftError(f'APK badging missing package metadata: {package_line!r}')
    if name[1] != 'com.elarni':
        raise DraftError(f'APK package name is {name[1]!r}, expected com.elarni')
    if 'application-debuggable' in output:
        raise DraftError('APK is debuggable; expected a release build')
    if version_name[1] != str(expected_version) or version_code[1] != str(expected_build):
        raise DraftError(
            f'APK version {version_name[1]}+{version_code[1]} does not match expected {expected_version}+{expected_build}')
    return {'package': name[1], 'version': version_name[1], 'build': version_code[1]}


def verify_apk_version(apk_path, expected_version, expected_build):
    """Run `aapt2`/`aapt dump badging` and assert package, versionName, and versionCode match."""
    tool = _find_android_tool('aapt2', 'aapt')
    if not tool:
        raise DraftError('aapt2/aapt not found on PATH or in Android SDK build-tools')
    result = subprocess.run([tool, 'dump', 'badging', str(apk_path)], capture_output=True, text=True)
    if result.returncode != 0:
        raise DraftError(f'{Path(tool).name} dump badging failed for {Path(apk_path).name}: {result.stderr.strip()}')
    return parse_aapt_badging(result.stdout, expected_version, expected_build)


def pubspec_version(pubspec_path):
    text = Path(pubspec_path).read_text(encoding='utf-8')
    match = re.search(r'^version:\s*(\d+\.\d+\.\d+)\+(\d+)\s*$', text, re.M)
    if not match:
        raise DraftError(f'unsupported app version in {pubspec_path}')
    return match[1], match[2]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as file:
        for block in iter(lambda: file.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def check_draft(directory, tag, commit, verify, unsigned_apk, *,
                public_keys=None, provenance_bundle=None, verify_apk=None, verify_apk_meta=None):
    """Raise DraftError unless the files in `directory` are one build's release.

    verify(path) returns, for each provenance attestation of the file from the release workflow at `commit`,
    {'run': the run that made it, 'subjects': {name: sha256} of everything that attestation names}.
    unsigned_apk(run, name, sha256) returns the path of that run's unsigned APK.
    provenance_bundle(run, name) returns the path of that run's detached `.intoto.jsonl` bundle.
    verify_apk(path) verifies the signed APK's signature and returns its certificate SHA-256.
    verify_apk_meta(path, version, build) verifies the signed APK's package/versionName/versionCode.
    """
    directory = Path(directory)
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise DraftError(f"the draft's target is {commit!r}, not the commit that was built")
    files = sorted(path.name for path in directory.iterdir() if path.is_file() and path.name != PUBLISHED)
    for name in UNLISTED:
        if name not in files or not (directory / name).stat().st_size:
            raise DraftError(f'{name} is missing or empty')

    sums_bytes = (directory / 'SHA256SUMS').read_bytes()
    sig_bytes = (directory / 'SHA256SUMS.sig').read_bytes()
    verify_sums_signature(sums_bytes, sig_bytes, public_keys=public_keys)

    listed = {}
    for line in sums_bytes.decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64}) [ *](.+)', line.rstrip('\r'))
        if not match or match[2] in listed:
            raise DraftError(f'SHA256SUMS has a line that is not one file with its digest: {line!r}')
        listed[match[2]] = match[1]
    digests = {name: sha256(directory / name) for name in files if name not in UNLISTED}
    for name in digests:
        if name not in listed:
            raise DraftError(f'{name} is not in SHA256SUMS')
        if listed[name] != digests[name]:
            raise DraftError(f'{name} does not match SHA256SUMS')
    for name in listed:
        if name not in digests:
            raise DraftError(f'{name} is in SHA256SUMS but not in the draft')

    apks = [name for name in digests if name.endswith('.apk')]
    if len(apks) != 1:
        raise DraftError(f'the draft must hold one APK, not {len(apks)}')
    provenances = [name for name in digests if name.endswith('.intoto.jsonl')]
    if len(provenances) != 1:
        raise DraftError(f'the draft must hold exactly one provenance bundle (.intoto.jsonl), not {len(provenances)}')

    builds = {}
    for name in digests:
        if name in apks or name in provenances:
            continue
        builds[name] = {found['run']: found['subjects'] for found in verify(directory / name)}
        if not builds[name]:
            raise DraftError(f'{name} has no build provenance from {WORKFLOW} at {commit}')
    common = set.intersection(*(set(runs) for runs in builds.values())) if builds else set()
    if not common:
        raise DraftError('the files are not from one build: ' +
                         ', '.join(f'{name} from {" or ".join(sorted(runs))}' for name, runs in builds.items()))
    run = sorted(common)[-1]
    subjects = {}
    for runs in builds.values():
        subjects.update(runs[run])

    for kind in KINDS:
        if len(fnmatch.filter(subjects, kind)) != 1:
            raise DraftError(f'the build must attest one {kind} file; it names {", ".join(sorted(subjects))}')
    if len(subjects) != len(KINDS):
        raise DraftError(f'the build attests a file of no known kind: {", ".join(sorted(subjects))}')

    built_apk = fnmatch.filter(subjects, '*.apk')[0]
    for kind in KINDS:
        if kind == '*.apk':
            continue
        subject_name = fnmatch.filter(subjects, kind)[0]
        subject_digest = subjects[subject_name]
        matches = [name for name, digest in digests.items()
                   if fnmatch.fnmatchcase(name, kind) and digest == subject_digest]
        if len(matches) != 1:
            raise DraftError(f'{subject_name} is missing: the build made it and the draft does not hold it as {kind}')
    if len(digests) != len(KINDS) + 1:
        raise DraftError(f'the draft must hold {len(KINDS) + 1} files in SHA256SUMS, not {len(digests)}')

    deb_subject = fnmatch.filter(subjects, '*_amd64.deb')[0]
    package = re.fullmatch(r'elarni_(\d+\.\d+\.\d+)-(\d+)_amd64\.deb', deb_subject)
    if not package or tag != 'v' + package[1]:
        raise DraftError(f'the tag is {tag}, and the build is {deb_subject}')
    version, build = package[1], package[2]

    expected_provenance = f'Elarni-{version}-{build}.intoto.jsonl'
    if provenances[0] != expected_provenance:
        raise DraftError(f'provenance bundle is {provenances[0]!r}, expected {expected_provenance!r}')
    if provenance_bundle is None:
        raise DraftError('provenance bundle verifier is required')
    built_provenance = provenance_bundle(run, expected_provenance)
    if sha256(built_provenance) != digests[expected_provenance]:
        raise DraftError(f'{expected_provenance} does not match {PROVENANCE_ARTIFACT} from {run}')

    # Verify updater-expected filenames (matching Vendor/libXray/update/update.go) and exact version/build.
    for kind_name, pattern in UPDATER_PATTERNS.items():
        matched = [(name, pattern.fullmatch(name)) for name in digests if pattern.fullmatch(name)]
        if len(matched) != 1:
            raise DraftError(f'the draft must hold one updater {kind_name} package matching {pattern.pattern}, not {len(matched)}')
        draft_name, match = matched[0]
        if (match[1], match[2]) != (version, build):
            raise DraftError(
                f'updater {kind_name} package {draft_name!r} names version {match[1]}-{match[2]}, expected {version}-{build}')
        if kind_name == 'apk':
            if draft_name != apks[0]:
                raise DraftError(f'APK {apks[0]!r} does not match updater filename {draft_name!r}')
        else:
            subject_name = fnmatch.filter(subjects, UPDATER_SUBJECT_GLOBS[kind_name])[0]
            if digests[draft_name] != subjects[subject_name]:
                raise DraftError(f'updater {kind_name} package {draft_name!r} does not match attested {subject_name!r}')

    unsigned = unsigned_apk(run, built_apk, subjects[built_apk])
    if sha256(unsigned) != subjects[built_apk]:
        raise DraftError(f'the unsigned APK of {run} is not the one its provenance names')
    if digests[apks[0]] == subjects[built_apk]:
        raise DraftError(f'{apks[0]} is the unsigned APK: it is not signed')
    signed_apk_path = directory / apks[0]
    compare_apks(unsigned, signed_apk_path)

    apk_verifier = verify_apk_signature if verify_apk is None else verify_apk
    cert_sha256 = apk_verifier(signed_apk_path)
    meta_verifier = verify_apk_version if verify_apk_meta is None else verify_apk_meta
    meta_verifier(signed_apk_path, version, build)

    return {'run': run, 'version': version, 'build': build, 'files': len(files), 'apk_cert_sha256': cert_sha256}


def compare_apks(unsigned, signed):
    """Signing may add signature entries; every other entry must be the build's, byte for byte."""
    def entries(path):
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise DraftError(f'{Path(path).name} has two entries of one name')
            return {name: hashlib.sha256(archive.read(name)).hexdigest()
                    for name in names if not SIGNATURE.fullmatch(name)}
    built, shipped = entries(unsigned), entries(signed)
    different = sorted(name for name in built.keys() | shipped.keys() if built.get(name) != shipped.get(name))
    if different:
        raise DraftError(f'{Path(signed).name} differs from the unsigned APK of the build in ' + ', '.join(different[:20]))


def gh(*arguments):
    result = subprocess.run(['gh', *arguments], capture_output=True, text=True)
    if result.returncode:
        raise DraftError(f'gh {" ".join(arguments[:3])} failed: {result.stderr.strip()}')
    return result.stdout


def attestations(repository, commit):
    def verify(path):
        result = subprocess.run(
            ['gh', 'attestation', 'verify', str(path), '--repo', repository,
             '--signer-workflow', f'{repository}/{WORKFLOW}', '--source-digest', commit,
             '--deny-self-hosted-runners', '--format', 'json'], capture_output=True, text=True)
        if result.returncode:
            print(result.stderr.strip(), file=sys.stderr)
            return []
        found = []
        for entry in json.loads(result.stdout):
            verified = entry['verificationResult']
            # The certificate's fields come from GitHub's token, not from the workflow's own steps.
            certificate = verified['signature']['certificate']
            if certificate['sourceRepositoryDigest'] != commit:
                continue
            found.append({'run': certificate['runInvocationURI'],
                          'subjects': {subject['name']: subject['digest']['sha256']
                                       for subject in verified['statement']['subject']}})
        return found
    return verify


def _run_id(run):
    match = re.search(r'/actions/runs/(\d+)/attempts/\d+$', run)
    if not match:
        raise DraftError(f'{run} does not name a workflow run')
    return match[1]


def run_artifact(repository, scratch):
    def unsigned_apk(run, name, digest):
        target = Path(scratch) / 'apk'
        target.mkdir(parents=True, exist_ok=True)
        gh('run', 'download', _run_id(run), '--repo', repository, '--name', APK_ARTIFACT, '--dir', str(target))
        for path in sorted(target.rglob('*.apk')):
            if sha256(path) == digest:
                return path
        raise DraftError(f'{APK_ARTIFACT} of {run} holds no unsigned APK with the digest its provenance names for {name}')
    return unsigned_apk


def run_provenance_artifact(repository, scratch):
    def provenance_bundle(run, expected_name):
        target = Path(scratch) / 'provenance'
        target.mkdir(parents=True, exist_ok=True)
        gh('run', 'download', _run_id(run), '--repo', repository, '--name', PROVENANCE_ARTIFACT, '--dir', str(target))
        found = sorted(target.rglob('*.intoto.jsonl'))
        if len(found) != 1 or found[0].name != expected_name:
            names = ', '.join(p.name for p in found) or 'none'
            raise DraftError(f'{PROVENANCE_ARTIFACT} of {run} expected {expected_name}, found {names}')
        return found[0]
    return provenance_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('directory', nargs='?', help='the downloaded files of the draft')
    parser.add_argument('--repo', help='owner/name of the repository')
    parser.add_argument('--tag', help='the tag of the draft, such as v0.4.1')
    parser.add_argument('--commit', help="the draft's target commit")
    parser.add_argument('--apk-cert-sha256', default=os.environ.get('ELARNI_APK_CERT_SHA256', ''),
                        help='expected SHA-256 fingerprint of the Android release signing certificate')
    parser.add_argument('--update-go', type=Path, default=None,
                        help='path to Vendor/libXray/update/update.go containing pinned Ed25519 keys')
    parser.add_argument('--check-apk-version', type=Path,
                        help='verify a built APK matches pubspec.yaml versionName and versionCode, then exit')
    parser.add_argument('--pubspec', type=Path, default=ROOT / 'pubspec.yaml',
                        help='pubspec.yaml path for --check-apk-version')
    arguments = parser.parse_args()

    if arguments.check_apk_version is not None:
        try:
            ver, bld = pubspec_version(arguments.pubspec)
            meta = verify_apk_version(arguments.check_apk_version, ver, bld)
        except DraftError as error:
            print(f'REFUSED: {error}', file=sys.stderr)
            return 1
        print(f"APK {arguments.check_apk_version.name}: {meta['package']} {meta['version']}+{meta['build']} matches {arguments.pubspec}")
        return 0

    if not (arguments.directory and arguments.repo and arguments.tag and arguments.commit):
        parser.error('directory, --repo, --tag, and --commit are required unless --check-apk-version is used')

    with tempfile.TemporaryDirectory(prefix='elarni-unsigned-') as scratch:
        try:
            keys = load_update_public_keys(arguments.update_go)
            expected_cert = arguments.apk_cert_sha256.strip() or None
            build = check_draft(
                arguments.directory, arguments.tag, arguments.commit,
                attestations(arguments.repo, arguments.commit),
                run_artifact(arguments.repo, scratch),
                public_keys=keys,
                provenance_bundle=run_provenance_artifact(arguments.repo, scratch),
                verify_apk=lambda path: verify_apk_signature(path, expected_cert_sha256=expected_cert),
                verify_apk_meta=verify_apk_version,
            )
        except DraftError as error:
            print(f'REFUSED: {error}', file=sys.stderr)
            return 1
    print(f"{build['files']} files of Elarni {build['version']} (build {build['build']}) from {build['run']} "
          f"(APK cert {build['apk_cert_sha256']})")
    return 0


if __name__ == '__main__':
    sys.exit(main())
