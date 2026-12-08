"""Check a downloaded draft release before the publish stage makes it public.

A draft is accepted only when it is one build's whole set of files: SHA256SUMS.sig is a valid Ed25519
signature by a pinned release key over "elarni-update-v1\\n" + SHA256SUMS, every file is in SHA256SUMS,
every package has build provenance from the release workflow at the draft's commit and from the same run
attempt, nothing that run attested is left out, updater packages match update.go's exact filename patterns
and version/build, exactly one detached `.intoto.jsonl` provenance bundle verifies cryptographically and
structurally against that exact run attempt, workflow, commit, and subject set, the tag names the version
it built, and the signed APK verifies with apksigner against a required pinned release certificate SHA-256,
matches the version/build, and holds exactly what the run's unsigned APK holds.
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
# The artifact of that workflow's build stage holding the unsigned APK.
APK_ARTIFACT = 'unsigned-candidate-linux'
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
    if update_go is not None:
        path = Path(update_go)
        if not path.is_file():
            raise DraftError(f'update public-key source does not exist: {path}')
    else:
        path = ROOT / 'Vendor/libXray/update/update.go'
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


def normalize_cert_sha256(value):
    """Normalize and validate a required 64-hex APK certificate SHA-256 fingerprint."""
    if not isinstance(value, str) or not value.strip():
        raise DraftError('trusted APK signing certificate SHA-256 is required (set --apk-cert-sha256 or ELARNI_APK_CERT_SHA256)')
    normalized = re.sub(r'[:\s]', '', value).lower()
    if not re.fullmatch(r'[0-9a-f]{64}', normalized):
        raise DraftError(f'invalid expected APK certificate SHA-256: {value!r}')
    return normalized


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


def parse_apksigner_output(output, expected_cert_sha256=None, *, allow_unpinned=False):
    """Validate `apksigner verify --verbose --print-certs` output and return the signer cert SHA-256."""
    if not re.search(r'^Verified using v[23](?:\.\d+)? scheme\b.*:\s*true\s*$', output, re.M):
        raise DraftError('signed APK does not verify under APK Signature Scheme v2 or v3')
    signers = re.search(r'^Number of signers:\s*(\d+)\s*$', output, re.M)
    if signers and int(signers[1]) != 1:
        raise DraftError(f'signed APK must have exactly one signer, found {signers[1]}')
    # build-tools <= 36 prints "Signer #1 certificate SHA-256 digest: <hex>";
    # build-tools 37+ prints "V3.0 Signer: certificate SHA-256 digest: <hex>".
    certs = re.findall(
        r'^(?:Signer #\d+|V[23](?:\.\d+)? Signer(?:\s+#\d+)?:)\s+certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$',
        output,
        re.M,
    )
    unique_certs = list(dict.fromkeys(cert.lower() for cert in certs))
    if not unique_certs or (not signers and len(certs) != 1) or len(unique_certs) != 1:
        raise DraftError(f'signed APK must report exactly one signing certificate digest, found {len(certs)}')
    actual = unique_certs[0]
    if not allow_unpinned:
        expected = normalize_cert_sha256(expected_cert_sha256)
        if actual != expected:
            raise DraftError(f'signed APK certificate SHA-256 {actual} does not match pinned {expected}')
    elif expected_cert_sha256 is not None and str(expected_cert_sha256).strip():
        expected = normalize_cert_sha256(expected_cert_sha256)
        if actual != expected:
            raise DraftError(f'signed APK certificate SHA-256 {actual} does not match pinned {expected}')
    return actual


def verify_apk_signature(apk_path, expected_cert_sha256=None, *, allow_unpinned=False):
    """Run `apksigner verify --verbose --print-certs` and verify scheme + required cert fingerprint."""
    if not allow_unpinned:
        normalize_cert_sha256(expected_cert_sha256)
    tool = _find_android_tool('apksigner')
    if not tool:
        raise DraftError('apksigner not found on PATH or in Android SDK build-tools')
    result = subprocess.run([tool, 'verify', '--verbose', '--print-certs', str(apk_path)],
                            capture_output=True, text=True)
    combined = (result.stdout or '') + '\n' + (result.stderr or '')
    if result.returncode != 0:
        raise DraftError(f'apksigner verify failed for {Path(apk_path).name}: {combined.strip()}')
    return parse_apksigner_output(combined, expected_cert_sha256=expected_cert_sha256, allow_unpinned=allow_unpinned)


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


def parse_detached_provenance_bundle(bundle_path, *, expected_run, expected_commit, expected_workflow, expected_subjects):
    """Parse and validate a detached `.intoto.jsonl` Sigstore/DSSE bundle's in-toto SLSA statement.

    Verifies the file holds exactly one bundle entry whose decoded in-toto SLSA v1 statement matches
    the exact selected build attempt URI (`invocationId`), workflow path, commit digest, and subject map.
    Cryptographic verification of the bundle's Sigstore signature and OIDC certificate is enforced
    separately by `verify_bundle`.
    """
    try:
        lines = [line for line in Path(bundle_path).read_text(encoding='utf-8').splitlines() if line.strip()]
    except (OSError, UnicodeDecodeError) as error:
        raise DraftError(f'cannot read provenance bundle {Path(bundle_path).name}: {error}') from None
    if len(lines) != 1:
        raise DraftError(f'{Path(bundle_path).name} must contain exactly 1 JSONL bundle entry, found {len(lines)}')
    try:
        bundle = json.loads(lines[0])
    except ValueError as error:
        raise DraftError(f'{Path(bundle_path).name} is not valid JSON: {error}') from None
    if not isinstance(bundle, dict):
        raise DraftError(f'{Path(bundle_path).name} bundle must be a JSON object')
    dsse = bundle.get('dsseEnvelope')
    if not isinstance(dsse, dict) or dsse.get('payloadType') != 'application/vnd.in-toto+json':
        raise DraftError(f'{Path(bundle_path).name} missing in-toto dsseEnvelope')
    payload_b64 = dsse.get('payload')
    if not isinstance(payload_b64, str) or not payload_b64:
        raise DraftError(f'{Path(bundle_path).name} dsseEnvelope payload is missing')
    try:
        statement = json.loads(base64.b64decode(payload_b64, validate=True).decode('utf-8'))
    except (binascii.Error, UnicodeDecodeError, ValueError) as error:
        raise DraftError(f'{Path(bundle_path).name} dsseEnvelope payload is invalid: {error}') from None
    if not isinstance(statement, dict) or statement.get('_type') != 'https://in-toto.io/Statement/v1':
        raise DraftError(f'{Path(bundle_path).name} is not an in-toto Statement/v1')
    if statement.get('predicateType') != 'https://slsa.dev/provenance/v1':
        raise DraftError(f'{Path(bundle_path).name} predicateType is not SLSA provenance v1')

    raw_subjects = statement.get('subject')
    if not isinstance(raw_subjects, list) or not raw_subjects:
        raise DraftError(f'{Path(bundle_path).name} declares no subjects')
    bundle_subjects = {}
    for item in raw_subjects:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str):
            raise DraftError(f'{Path(bundle_path).name} has a malformed subject entry')
        digest_obj = item.get('digest')
        sha = digest_obj.get('sha256') if isinstance(digest_obj, dict) else None
        if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{64}', sha):
            raise DraftError(f'{Path(bundle_path).name} subject {item["name"]!r} lacks a valid sha256 digest')
        if item['name'] in bundle_subjects:
            raise DraftError(f'{Path(bundle_path).name} lists duplicate subject {item["name"]!r}')
        bundle_subjects[item['name']] = sha
    if bundle_subjects != expected_subjects:
        raise DraftError(f'{Path(bundle_path).name} subjects do not match the attested build inventory')

    predicate = statement.get('predicate')
    if not isinstance(predicate, dict):
        raise DraftError(f'{Path(bundle_path).name} missing provenance predicate')
    invocation_id = ((predicate.get('runDetails') or {}).get('metadata') or {}).get('invocationId')
    if invocation_id != expected_run:
        raise DraftError(f'{Path(bundle_path).name} invocationId is {invocation_id!r}, expected {expected_run!r}')
    workflow_info = ((predicate.get('buildDefinition') or {}).get('externalParameters') or {}).get('workflow') or {}
    if workflow_info.get('path') != expected_workflow:
        raise DraftError(f'{Path(bundle_path).name} workflow path is {workflow_info.get("path")!r}, expected {expected_workflow!r}')
    resolved = (predicate.get('buildDefinition') or {}).get('resolvedDependencies') or []
    commits = {
        (dep.get('digest') or {}).get('gitCommit')
        for dep in resolved if isinstance(dep, dict)
    }
    if expected_commit not in commits:
        raise DraftError(f'{Path(bundle_path).name} resolvedDependencies do not record commit {expected_commit}')
    return statement


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as file:
        for block in iter(lambda: file.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def run_sort_key(run_uri):
    """Order GitHub Actions runInvocationURI values numerically by (run_id, attempt)."""
    match = re.search(r'/actions/runs/(\d+)(?:/attempts/(\d+))?$', run_uri)
    if match:
        return (1, int(match[1]), int(match[2] or 1), run_uri)
    return (0, 0, 0, run_uri)


def check_draft(directory, tag, commit, verify, unsigned_apk, *,
                public_keys=None, verify_bundle=None, verify_apk=None, verify_apk_meta=None,
                expected_apk_cert_sha256=None, allow_unpinned_apk_cert=False):
    """Raise DraftError unless the files in `directory` are one build's release.

    verify(path) returns, for each provenance attestation of the file from the release workflow at `commit`,
    {'run': the run attempt URI that made it, 'subjects': {name: sha256} of everything that attestation names}.
    unsigned_apk(run, name, sha256) returns the path of that run's unsigned APK.
    verify_bundle(bundle_path, sample_path) cryptographically verifies the detached `.intoto.jsonl` bundle
    against GitHub Sigstore provenance and returns verified entries [{'run', 'commit', 'subjects'}].
    verify_apk(path) verifies the signed APK's signature and returns its certificate SHA-256.
    verify_apk_meta(path, version, build) verifies the signed APK's package/versionName/versionCode.
    expected_apk_cert_sha256 is required unless allow_unpinned_apk_cert is explicitly True.
    """
    directory = Path(directory)
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise DraftError(f"the draft's target is {commit!r}, not the commit that was built")
    pinned_cert = None if allow_unpinned_apk_cert else normalize_cert_sha256(expected_apk_cert_sha256)
    if allow_unpinned_apk_cert and expected_apk_cert_sha256 is not None and str(expected_apk_cert_sha256).strip():
        pinned_cert = normalize_cert_sha256(expected_apk_cert_sha256)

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
    run = max(common, key=run_sort_key)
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

    # Verify updater-expected filenames (matching Vendor/libXray/update/update.go) and exact version/build.
    deb_draft_name = None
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
            if kind_name == 'deb':
                deb_draft_name = draft_name

    # Verify detached `.intoto.jsonl` bundle structurally AND cryptographically against exact attempt/workflow/commit/subjects.
    expected_provenance = f'Elarni-{version}-{build}.intoto.jsonl'
    if provenances[0] != expected_provenance:
        raise DraftError(f'provenance bundle is {provenances[0]!r}, expected {expected_provenance!r}')
    bundle_path = directory / expected_provenance
    parse_detached_provenance_bundle(
        bundle_path,
        expected_run=run,
        expected_commit=commit,
        expected_workflow=WORKFLOW,
        expected_subjects=subjects,
    )
    if verify_bundle is None:
        raise DraftError('detached provenance bundle cryptographic verifier is required')
    verified_bundles = verify_bundle(bundle_path, directory / deb_draft_name)
    if len(verified_bundles) != 1:
        raise DraftError(f'{expected_provenance} did not verify as a single Sigstore provenance bundle (got {len(verified_bundles)})')
    bundle_entry = verified_bundles[0]
    if bundle_entry.get('run') != run:
        raise DraftError(f'{expected_provenance} certificate run attempt is {bundle_entry.get("run")!r}, expected {run!r}')
    if bundle_entry.get('commit', commit) != commit:
        raise DraftError(f'{expected_provenance} certificate commit is {bundle_entry.get("commit")!r}, expected {commit!r}')
    if bundle_entry.get('subjects') != subjects:
        raise DraftError(f'{expected_provenance} verified subjects do not match the build inventory')

    unsigned = unsigned_apk(run, built_apk, subjects[built_apk])
    if sha256(unsigned) != subjects[built_apk]:
        raise DraftError(f'the unsigned APK of {run} is not the one its provenance names')
    if digests[apks[0]] == subjects[built_apk]:
        raise DraftError(f'{apks[0]} is the unsigned APK: it is not signed')
    signed_apk_path = directory / apks[0]
    compare_apks(unsigned, signed_apk_path)

    if verify_apk is None:
        cert_sha256 = verify_apk_signature(
            signed_apk_path, expected_cert_sha256=pinned_cert, allow_unpinned=allow_unpinned_apk_cert)
    else:
        cert_sha256 = verify_apk(signed_apk_path)
    actual_cert = normalize_cert_sha256(cert_sha256)
    if pinned_cert is not None and actual_cert != pinned_cert:
        raise DraftError(f'signed APK certificate SHA-256 {actual_cert} does not match pinned {pinned_cert}')

    meta_verifier = verify_apk_version if verify_apk_meta is None else verify_apk_meta
    meta_verifier(signed_apk_path, version, build)

    return {'run': run, 'version': version, 'build': build, 'files': len(files), 'apk_cert_sha256': actual_cert}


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


def _parse_gh_attestations(stdout, commit):
    found = []
    for entry in json.loads(stdout):
        verified = entry['verificationResult']
        # The certificate's fields come from GitHub's token, not from the workflow's own steps.
        certificate = verified['signature']['certificate']
        if certificate['sourceRepositoryDigest'] != commit:
            continue
        found.append({
            'run': certificate['runInvocationURI'],
            'commit': certificate['sourceRepositoryDigest'],
            'subjects': {subject['name']: subject['digest']['sha256']
                         for subject in verified['statement']['subject']},
        })
    return found


def attestations(repository, commit):
    def verify(path):
        result = subprocess.run(
            ['gh', 'attestation', 'verify', str(path), '--repo', repository,
             '--signer-workflow', f'{repository}/{WORKFLOW}', '--source-digest', commit,
             '--deny-self-hosted-runners', '--format', 'json'], capture_output=True, text=True)
        if result.returncode:
            print(result.stderr.strip(), file=sys.stderr)
            return []
        return _parse_gh_attestations(result.stdout, commit)
    return verify


def attestation_bundle(repository, commit):
    """Verify a detached `.intoto.jsonl` bundle cryptographically via `gh attestation verify --bundle`."""
    def verify_bundle(bundle_path, sample_path):
        result = subprocess.run(
            ['gh', 'attestation', 'verify', str(sample_path), '--bundle', str(bundle_path),
             '--repo', repository, '--signer-workflow', f'{repository}/{WORKFLOW}',
             '--source-digest', commit, '--deny-self-hosted-runners', '--format', 'json'],
            capture_output=True, text=True)
        if result.returncode:
            print(result.stderr.strip(), file=sys.stderr)
            return []
        return _parse_gh_attestations(result.stdout, commit)
    return verify_bundle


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('directory', nargs='?', help='the downloaded files of the draft')
    parser.add_argument('--repo', help='owner/name of the repository')
    parser.add_argument('--tag', help='the tag of the draft, such as v0.4.1')
    parser.add_argument('--commit', help="the draft's target commit")
    parser.add_argument('--apk-cert-sha256', default=os.environ.get('ELARNI_APK_CERT_SHA256', ''),
                        help='required SHA-256 fingerprint of the trusted Android release signing certificate')
    parser.add_argument('--allow-unpinned-apk-cert', action='store_true',
                        help='dry-run opt-out only; never use in release publication')
    parser.add_argument('--update-go', type=Path, default=None,
                        help='path to Vendor/libXray/update/update.go containing pinned Ed25519 keys')
    parser.add_argument('--check-apk-version', type=Path,
                        help='verify a built APK matches pubspec.yaml versionName and versionCode, then exit')
    parser.add_argument('--pubspec', type=Path, default=ROOT / 'pubspec.yaml',
                        help='pubspec.yaml path for --check-apk-version')
    arguments = parser.parse_args(argv)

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
            expected_cert = None if arguments.allow_unpinned_apk_cert else normalize_cert_sha256(arguments.apk_cert_sha256)
            if arguments.allow_unpinned_apk_cert and arguments.apk_cert_sha256.strip():
                expected_cert = normalize_cert_sha256(arguments.apk_cert_sha256)
            build = check_draft(
                arguments.directory, arguments.tag, arguments.commit,
                attestations(arguments.repo, arguments.commit),
                run_artifact(arguments.repo, scratch),
                public_keys=keys,
                verify_bundle=attestation_bundle(arguments.repo, arguments.commit),
                verify_apk=lambda path: verify_apk_signature(
                    path, expected_cert_sha256=expected_cert, allow_unpinned=arguments.allow_unpinned_apk_cert),
                verify_apk_meta=verify_apk_version,
                expected_apk_cert_sha256=expected_cert,
                allow_unpinned_apk_cert=arguments.allow_unpinned_apk_cert,
            )
        except DraftError as error:
            print(f'REFUSED: {error}', file=sys.stderr)
            return 1
    print(f"{build['files']} files of Elarni {build['version']} (build {build['build']}) from {build['run']} "
          f"(APK cert {build['apk_cert_sha256']})")
    return 0


if __name__ == '__main__':
    sys.exit(main())
