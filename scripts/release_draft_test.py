"""What the publish stage accepts as a draft release: one build's whole set of files, and nothing else."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_draft  # noqa: E402
from release_draft import (  # noqa: E402
    DraftError,
    SIGNED_FOR,
    UPDATE_PUBLIC_KEYS,
    WORKFLOW,
    check_draft,
    ed25519_verify,
    load_update_public_keys,
    parse_aapt_badging,
    parse_apksigner_output,
    parse_detached_provenance_bundle,
    pubspec_version,
    run_sort_key,
    verify_sums_signature,
)

ROOT = Path(__file__).resolve().parent.parent
COMMIT = '54a46f71cfb8a880a292cbcabb7ab9b660e2b7e1'
RUN = 'https://github.com/example/elarni/actions/runs/7/attempts/2'
RUN_ATTEMPT_1 = 'https://github.com/example/elarni/actions/runs/7/attempts/1'
OTHER_RUN = 'https://github.com/example/elarni/actions/runs/6/attempts/1'
# The names the build attests, and the names the release machine gives two of them.
BUILT = ['elarni_0.7.0-17_amd64.deb', 'Elarni-0.7.0-17-x86_64.AppImage', 'elarni-0.7.0-17-linux-x64.tar.gz',
         'elarni-0.7.0-17-linux-bundled-sources.tar',
         'Elarni-0.7.0-17-windows-x64-UNSIGNED.msi', 'Elarni-0.7.0-17-windows-x64-UNSIGNED.zip',
         'Elarni-0.7.0-17-project-source.tar.gz', 'elarni-go-module-sources.tar.gz']
RENAMED = {'elarni-go-module-sources.tar.gz': 'Elarni-0.7.0-17-go-module-sources.tar.gz'}
UNSIGNED, SIGNED = 'app-release-unsigned.apk', 'Elarni-0.7.0-17-android-arm64.apk'
PROVENANCE = 'Elarni-0.7.0-17.intoto.jsonl'
TEST_SEED = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
OTHER_SEED = bytes.fromhex('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb')
CERT_SHA256 = 'a' * 64


def _ed_encode_point(point):
    x, y, z, _ = point
    z_inv = pow(z, release_draft._ED_P - 2, release_draft._ED_P)
    x_aff = (x * z_inv) % release_draft._ED_P
    y_aff = (y * z_inv) % release_draft._ED_P
    return (y_aff | ((x_aff & 1) << 255)).to_bytes(32, 'little')


def ed25519_keypair(seed):
    """Test-only RFC 8032 key derivation from a 32-byte seed."""
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 63
    a[31] |= 64
    scalar = int.from_bytes(a, 'little')
    public = _ed_encode_point(release_draft._ed_scalarmult(release_draft._ED_BASE, scalar))
    return public, scalar, h[32:]


def ed25519_sign(seed, message):
    """Test-only RFC 8032 Ed25519 signer (matches Go crypto/ed25519.Sign)."""
    public, scalar, prefix = ed25519_keypair(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), 'little') % release_draft._ED_L
    r_enc = _ed_encode_point(release_draft._ed_scalarmult(release_draft._ED_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_enc + public + message).digest(), 'little') % release_draft._ED_L
    s = (r + k * scalar) % release_draft._ED_L
    return r_enc + s.to_bytes(32, 'little')


def sign_update_sums(seed, sums_bytes):
    sig = ed25519_sign(seed, SIGNED_FOR + sums_bytes)
    return (base64.b64encode(sig).decode('ascii') + '\n').encode('ascii')


def make_intoto_bundle(subjects, *, run=RUN, commit=COMMIT, workflow=WORKFLOW):
    """Build a realistic Sigstore/DSSE `.intoto.jsonl` bundle line matching actions/attest-build-provenance."""
    statement = {
        '_type': 'https://in-toto.io/Statement/v1',
        'subject': [{'name': name, 'digest': {'sha256': sha}} for name, sha in sorted(subjects.items())],
        'predicateType': 'https://slsa.dev/provenance/v1',
        'predicate': {
            'buildDefinition': {
                'buildType': 'https://actions.github.io/buildtypes/workflow/v1',
                'externalParameters': {
                    'workflow': {
                        'ref': 'refs/heads/main',
                        'repository': 'https://github.com/example/elarni',
                        'path': workflow,
                    },
                },
                'resolvedDependencies': [
                    {'uri': 'git+https://github.com/example/elarni@refs/heads/main', 'digest': {'gitCommit': commit}},
                ],
            },
            'runDetails': {
                'builder': {'id': 'https://github.com/actions/runner/github-hosted'},
                'metadata': {'invocationId': run},
            },
        },
    }
    payload_b64 = base64.b64encode(json.dumps(statement, separators=(',', ':')).encode('utf-8')).decode('ascii')
    bundle = {
        'mediaType': 'application/vnd.dev.sigstore.bundle+json;version=0.2',
        'dsseEnvelope': {
            'payloadType': 'application/vnd.in-toto+json',
            'payload': payload_b64,
            'signatures': [{'sig': base64.b64encode(b'sigstore-test-signature').decode('ascii')}],
        },
    }
    return json.dumps(bundle, separators=(',', ':')) + '\n'


TEST_PUB_B64 = base64.b64encode(ed25519_keypair(TEST_SEED)[0]).decode('ascii')
OTHER_PUB_B64 = base64.b64encode(ed25519_keypair(OTHER_SEED)[0]).decode('ascii')


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def apk(path, entries):
    with zipfile.ZipFile(path, 'w') as archive:
        for name, data in entries.items():
            archive.writestr(name, data)


class Ed25519AndParsers(unittest.TestCase):
    def test_rfc8032_vectors_and_rejections(self):
        # RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3.
        vectors = [
            (
                '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
                'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
                '',
                'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
                '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
            ),
            (
                '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
                '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
                '72',
                '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
                '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
            ),
            (
                'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
                'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
                'af82',
                '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'
                '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
            ),
        ]
        for seed_hex, pub_hex, msg_hex, sig_hex in vectors:
            pub, _, _ = ed25519_keypair(bytes.fromhex(seed_hex))
            self.assertEqual(pub.hex(), pub_hex)
            msg = bytes.fromhex(msg_hex)
            sig = ed25519_sign(bytes.fromhex(seed_hex), msg)
            self.assertEqual(sig.hex(), sig_hex)
            self.assertTrue(ed25519_verify(pub, msg, sig))
            tampered = bytearray(sig)
            tampered[-1] ^= 1
            self.assertFalse(ed25519_verify(pub, msg, bytes(tampered)))
            self.assertFalse(ed25519_verify(pub, msg + b'\x00', sig))
            # Malleated S = S + L must be rejected.
            s_plus_l = (int.from_bytes(sig[32:], 'little') + release_draft._ED_L).to_bytes(32, 'little')
            self.assertFalse(ed25519_verify(pub, msg, sig[:32] + s_plus_l))

    def test_pinned_update_public_keys_match_update_go(self):
        update_go = ROOT / 'Vendor/libXray/update/update.go'
        self.assertTrue(update_go.is_file())
        self.assertEqual(load_update_public_keys(update_go), UPDATE_PUBLIC_KEYS)
        with self.assertRaises(DraftError) as raised:
            load_update_public_keys(ROOT / 'Vendor/libXray/update/does_not_exist.go')
        self.assertIn('does not exist', str(raised.exception))

    def test_run_sort_key_orders_run_and_attempt_numerically(self):
        r9 = 'https://github.com/example/elarni/actions/runs/10/attempts/9'
        r10 = 'https://github.com/example/elarni/actions/runs/10/attempts/10'
        r100 = 'https://github.com/example/elarni/actions/runs/100/attempts/1'
        self.assertEqual(max([r9, r10], key=run_sort_key), r10)
        self.assertEqual(max([r9, r10, r100], key=run_sort_key), r100)

    def test_verify_sums_signature_rejects_dummy_and_wrong_key(self):
        sums = b'a' * 64 + b'  elarni_0.7.0-17_amd64.deb\n'
        good = sign_update_sums(TEST_SEED, sums)
        verify_sums_signature(sums, good, public_keys=(TEST_PUB_B64,))
        with self.assertRaises(DraftError):
            verify_sums_signature(sums, b'signature', public_keys=(TEST_PUB_B64,))
        with self.assertRaises(DraftError):
            verify_sums_signature(sums, sign_update_sums(OTHER_SEED, sums), public_keys=(TEST_PUB_B64,))
        with self.assertRaises(DraftError):
            verify_sums_signature(sums + b'extra', good, public_keys=(TEST_PUB_B64,))
        with self.assertRaises(DraftError):
            verify_sums_signature(b'x' * (64 * 1024 + 1), good, public_keys=(TEST_PUB_B64,))

    def test_parse_apksigner_output_requires_pinned_cert_unless_explicitly_opted_out(self):
        valid = (
            'Verifies\n'
            'Verified using v1 scheme (JAR signing): false\n'
            'Verified using v2 scheme (APK Signature Scheme v2): true\n'
            'Verified using v3 scheme (APK Signature Scheme v3): true\n'
            f'Signer #1 certificate SHA-256 digest: {CERT_SHA256}\n'
        )
        # Missing or blank expected cert MUST fail by default.
        for missing in (None, '', '   '):
            with self.subTest(expected=missing), self.assertRaises(DraftError) as raised:
                parse_apksigner_output(valid, expected_cert_sha256=missing)
            self.assertIn('trusted APK signing certificate SHA-256 is required', str(raised.exception))
        # Explicit opt-out allows unpinned dry-run inspection only.
        self.assertEqual(parse_apksigner_output(valid, allow_unpinned=True), CERT_SHA256)
        colon_fp = ':'.join(CERT_SHA256[i:i + 2].upper() for i in range(0, 64, 2))
        self.assertEqual(parse_apksigner_output(valid, expected_cert_sha256=colon_fp), CERT_SHA256)
        with self.assertRaises(DraftError):
            parse_apksigner_output(valid, expected_cert_sha256='b' * 64)
        v1_only = (
            'Verifies\n'
            'Verified using v1 scheme (JAR signing): true\n'
            'Verified using v2 scheme (APK Signature Scheme v2): false\n'
            'Verified using v3 scheme (APK Signature Scheme v3): false\n'
            f'Signer #1 certificate SHA-256 digest: {CERT_SHA256}\n'
        )
        with self.assertRaises(DraftError):
            parse_apksigner_output(v1_only, expected_cert_sha256=CERT_SHA256)
        # Android build-tools 37.0.0 prefixes signer lines with the scheme ("V3.0 Signer:").
        bt37 = (
            'Verifies\n'
            'Verified using v1 scheme (JAR signing): false\n'
            'Verified using v2 scheme (APK Signature Scheme v2): false\n'
            'Verified using v3 scheme (APK Signature Scheme v3): true\n'
            'Verified using v3.1 scheme (APK Signature Scheme v3.1): false\n'
            'Verified using v3.2 scheme (APK Signature Scheme v3.2): false\n'
            'Number of signers: 1\n'
            'V3.0 Signer: certificate DN: CN=Elarni\n'
            f'V3.0 Signer: certificate SHA-256 digest: {CERT_SHA256}\n'
            f'V3.0 Signer: public key SHA-256 digest: {"b" * 64}\n'
        )
        self.assertEqual(parse_apksigner_output(bt37, expected_cert_sha256=CERT_SHA256), CERT_SHA256)
        two_signers = bt37.replace('Number of signers: 1', 'Number of signers: 2')
        with self.assertRaises(DraftError):
            parse_apksigner_output(two_signers, expected_cert_sha256=CERT_SHA256)

    def test_parse_aapt_badging_checks_package_version_and_release_mode(self):
        good = "package: name='com.elarni' versionCode='17' versionName='0.7.0' platformBuildVersionName='15'\n"
        self.assertEqual(parse_aapt_badging(good, '0.7.0', '17'),
                         {'package': 'com.elarni', 'version': '0.7.0', 'build': '17'})
        with self.assertRaises(DraftError):
            parse_aapt_badging(good, '0.7.1', '17')
        with self.assertRaises(DraftError):
            parse_aapt_badging(good, '0.7.0', '18')
        with self.assertRaises(DraftError):
            parse_aapt_badging(good + 'application-debuggable\n', '0.7.0', '17')
        with self.assertRaises(DraftError):
            parse_aapt_badging("package: name='com.elarni.debug' versionCode='17' versionName='0.7.0'\n", '0.7.0', '17')

    def test_pubspec_version_parses_repository_pubspec(self):
        ver, bld = pubspec_version(ROOT / 'pubspec.yaml')
        self.assertRegex(ver, r'^\d+\.\d+\.\d+$')
        self.assertRegex(bld, r'^\d+$')

    def test_parse_detached_provenance_bundle_enforces_attempt_workflow_commit_and_subjects(self):
        subjects = {'elarni_0.7.0-17_amd64.deb': '1' * 64}
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / PROVENANCE
            bundle.write_text(make_intoto_bundle(subjects))
            parse_detached_provenance_bundle(
                bundle, expected_run=RUN, expected_commit=COMMIT,
                expected_workflow=WORKFLOW, expected_subjects=subjects)
            # Wrong build attempt of the same run ID is rejected.
            with self.assertRaises(DraftError) as raised:
                parse_detached_provenance_bundle(
                    bundle, expected_run=RUN_ATTEMPT_1, expected_commit=COMMIT,
                    expected_workflow=WORKFLOW, expected_subjects=subjects)
            self.assertIn('invocationId', str(raised.exception))
            # Wrong workflow path is rejected.
            bundle.write_text(make_intoto_bundle(subjects, workflow='.github/workflows/checks.yml'))
            with self.assertRaises(DraftError) as raised:
                parse_detached_provenance_bundle(
                    bundle, expected_run=RUN, expected_commit=COMMIT,
                    expected_workflow=WORKFLOW, expected_subjects=subjects)
            self.assertIn('workflow path', str(raised.exception))
            # Wrong commit is rejected.
            bundle.write_text(make_intoto_bundle(subjects, commit='0' * 40))
            with self.assertRaises(DraftError) as raised:
                parse_detached_provenance_bundle(
                    bundle, expected_run=RUN, expected_commit=COMMIT,
                    expected_workflow=WORKFLOW, expected_subjects=subjects)
            self.assertIn('resolvedDependencies', str(raised.exception))
            # Extra line appended to JSONL bundle is rejected.
            bundle.write_text(make_intoto_bundle(subjects) + make_intoto_bundle(subjects))
            with self.assertRaises(DraftError) as raised:
                parse_detached_provenance_bundle(
                    bundle, expected_run=RUN, expected_commit=COMMIT,
                    expected_workflow=WORKFLOW, expected_subjects=subjects)
            self.assertIn('exactly 1 JSONL bundle entry', str(raised.exception))

    def test_cli_refuses_missing_or_blank_apk_cert_env_by_default(self):
        with tempfile.TemporaryDirectory() as td:
            for env_val in (None, '', '   '):
                env_patch = {} if env_val is None else {'ELARNI_APK_CERT_SHA256': env_val}
                stderr = io.StringIO()
                with mock.patch.dict(os.environ, env_patch, clear=False), \
                        mock.patch('sys.stderr', stderr):
                    if env_val is None:
                        os.environ.pop('ELARNI_APK_CERT_SHA256', None)
                    code = release_draft.main([td, '--repo', 'example/elarni', '--tag', 'v0.7.0', '--commit', COMMIT,
                                               '--apk-cert-sha256', '' if env_val is None else env_val])
                self.assertEqual(code, 1)
                self.assertIn('trusted APK signing certificate SHA-256 is required', stderr.getvalue())


class Draft(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='elarni-draft-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.draft, self.build = self.root / 'draft', self.root / 'build'
        self.draft.mkdir()
        self.build.mkdir()
        self.subjects = {}
        for name in BUILT:
            (self.draft / RENAMED.get(name, name)).write_text(name)
            self.subjects[name] = digest(self.draft / RENAMED.get(name, name))
        self.code = {'classes.dex': 'code', 'lib/arm64-v8a/libxray.so': 'core', 'AndroidManifest.xml': 'manifest'}
        apk(self.build / UNSIGNED, self.code)
        self.subjects[UNSIGNED] = digest(self.build / UNSIGNED)
        apk(self.draft / SIGNED, {**self.code, 'META-INF/CERT.SF': 'signature', 'META-INF/CERT.RSA': 'key',
                                  'META-INF/MANIFEST.MF': 'digests'})
        (self.draft / PROVENANCE).write_text(make_intoto_bundle(self.subjects))
        # Per file digest: the builds whose provenance GitHub holds for it.
        self.runs = {value: [RUN] for value in self.subjects.values()}
        self.other = dict(self.subjects)
        self.fetched = []
        self.verified_bundles = []
        self.bundle_verify_override = None
        self.verified_apks = []
        self.verified_meta = []
        self.apk_cert_return = CERT_SHA256
        self.apk_cert_error = None
        self.apk_meta_error = None
        self.sums()

    def sums(self, skip=(), sign_seed=TEST_SEED):
        lines = [f'{digest(path)}  {path.name}' for path in sorted(self.draft.iterdir())
                 if path.name not in ('SHA256SUMS', 'SHA256SUMS.sig', 'SHA256SUMS.sigstore.json', *skip)]
        sums_bytes = ('\n'.join(lines) + '\n').encode('utf-8')
        (self.draft / 'SHA256SUMS').write_bytes(sums_bytes)
        if sign_seed is not None:
            (self.draft / 'SHA256SUMS.sig').write_bytes(sign_update_sums(sign_seed, sums_bytes))

    def verify(self, path):
        return [{'run': run, 'subjects': self.subjects if run == RUN else self.other}
                for run in self.runs.get(digest(path), [])]

    def unsigned(self, run, name, sha256):
        self.fetched.append((run, name, sha256))
        return self.build / UNSIGNED

    def verify_bundle(self, bundle_path, sample_path):
        self.verified_bundles.append((bundle_path.name, sample_path.name))
        if self.bundle_verify_override is not None:
            return self.bundle_verify_override
        return [{'run': RUN, 'commit': COMMIT, 'subjects': self.subjects}]

    def verify_apk(self, path):
        self.verified_apks.append(path.name)
        if self.apk_cert_error:
            raise DraftError(self.apk_cert_error)
        return self.apk_cert_return

    def verify_apk_meta(self, path, ver, bld):
        self.verified_meta.append((path.name, ver, bld))
        if self.apk_meta_error:
            raise DraftError(self.apk_meta_error)
        return {'package': 'com.elarni', 'version': ver, 'build': bld}

    def check(self, tag='v0.7.0', commit=COMMIT, public_keys=(TEST_PUB_B64,),
              expected_apk_cert_sha256=CERT_SHA256, allow_unpinned_apk_cert=False):
        return check_draft(
            self.draft, tag, commit, self.verify, self.unsigned,
            public_keys=public_keys,
            verify_bundle=self.verify_bundle,
            verify_apk=self.verify_apk,
            verify_apk_meta=self.verify_apk_meta,
            expected_apk_cert_sha256=expected_apk_cert_sha256,
            allow_unpinned_apk_cert=allow_unpinned_apk_cert,
        )

    def refused(self, text, **arguments):
        with self.assertRaises(DraftError) as raised:
            self.check(**arguments)
        self.assertIn(text, str(raised.exception))

    def test_one_build_with_every_file_passes(self):
        self.assertEqual(self.check(), {
            'run': RUN, 'version': '0.7.0', 'build': '17', 'files': 12, 'apk_cert_sha256': CERT_SHA256,
        })
        self.assertEqual(self.fetched, [(RUN, UNSIGNED, self.subjects[UNSIGNED])])
        self.assertEqual(self.verified_bundles, [(PROVENANCE, 'elarni_0.7.0-17_amd64.deb')])
        self.assertEqual(self.verified_apks, [SIGNED])
        self.assertEqual(self.verified_meta, [(SIGNED, '0.7.0', '17')])

    def test_a_publish_that_stopped_after_its_upload_can_run_again(self):
        (self.draft / 'SHA256SUMS.sigstore.json').write_text('{}')
        self.assertEqual(self.check()['files'], 12)

    def test_a_package_the_build_made_must_be_in_the_draft(self):
        (self.draft / 'Elarni-0.7.0-17-windows-x64-UNSIGNED.msi').unlink()
        self.sums()
        self.refused('Elarni-0.7.0-17-windows-x64-UNSIGNED.msi is missing')

    def test_a_file_from_another_build_is_refused(self):
        # The same workflow built it, so its provenance is valid on its own.
        stale = self.draft / 'Elarni-0.7.0-17-x86_64.AppImage'
        stale.write_text('an earlier build')
        self.other = {**self.subjects, 'Elarni-0.7.0-17-x86_64.AppImage': digest(stale)}
        self.runs[digest(stale)] = [OTHER_RUN]
        self.sums()
        self.refused('not from one build')

    def test_a_file_without_provenance_at_the_commit_is_refused(self):
        (self.draft / 'notes.txt').write_text('extra')
        self.sums()
        self.refused('notes.txt has no build provenance')

    def test_every_file_must_be_in_the_checksums_and_match_them(self):
        self.sums(skip=['Elarni-0.7.0-17-x86_64.AppImage'])
        self.refused('Elarni-0.7.0-17-x86_64.AppImage is not in SHA256SUMS')
        self.sums()
        (self.draft / PROVENANCE).write_text('changed\n')
        self.refused(f'{PROVENANCE} does not match SHA256SUMS')
        self.sums()
        (self.draft / PROVENANCE).unlink()
        self.refused(f'{PROVENANCE} is in SHA256SUMS but not in the draft')

    def test_the_release_key_signature_is_cryptographically_verified(self):
        (self.draft / 'SHA256SUMS.sig').write_bytes(b'')
        self.refused('SHA256SUMS.sig')
        (self.draft / 'SHA256SUMS.sig').write_bytes(b'signature')
        self.refused('base64')
        self.sums(sign_seed=OTHER_SEED)
        self.refused('Ed25519 verification')
        self.sums(sign_seed=TEST_SEED)
        stale_sig = (self.draft / 'SHA256SUMS.sig').read_bytes()
        (self.draft / 'SHA256SUMS').write_bytes((self.draft / 'SHA256SUMS').read_bytes() + b' ')
        (self.draft / 'SHA256SUMS.sig').write_bytes(stale_sig)
        self.refused('Ed25519 verification')

    def test_detached_provenance_attempt_workflow_commit_and_sigstore_must_match(self):
        # Extra .intoto.jsonl file is refused.
        (self.draft / 'extra.intoto.jsonl').write_text('{}\n')
        self.sums()
        self.refused('exactly one provenance bundle')
        (self.draft / 'extra.intoto.jsonl').unlink()

        # Detached bundle from attempt 1 when build is attempt 2 is refused.
        (self.draft / PROVENANCE).write_text(make_intoto_bundle(self.subjects, run=RUN_ATTEMPT_1))
        self.sums()
        self.refused('invocationId')

        # Detached bundle with tampered subjects is refused.
        (self.draft / PROVENANCE).write_text(make_intoto_bundle({**self.subjects, 'extra.bin': '0' * 64}))
        self.sums()
        self.refused('subjects do not match')

        # Valid JSONL payload whose Sigstore verification fails (empty) or names wrong attempt is refused.
        (self.draft / PROVENANCE).write_text(make_intoto_bundle(self.subjects))
        self.sums()
        self.bundle_verify_override = []
        self.refused('single Sigstore provenance bundle')
        self.bundle_verify_override = [{'run': RUN_ATTEMPT_1, 'commit': COMMIT, 'subjects': self.subjects}]
        self.refused('certificate run attempt')
        self.bundle_verify_override = None

        # Wrong bundle filename is refused.
        (self.draft / PROVENANCE).rename(self.draft / 'Elarni-0.7.0-99.intoto.jsonl')
        self.sums()
        self.refused("expected 'Elarni-0.7.0-17.intoto.jsonl'")

    def test_misnamed_updater_packages_are_refused_even_when_digest_matches(self):
        (self.draft / 'Elarni-0.7.0-17-x86_64.AppImage').rename(self.draft / 'renamed.AppImage')
        self.sums()
        self.refused('updater appimage')
        (self.draft / 'renamed.AppImage').rename(self.draft / 'Elarni-0.7.0-17-x86_64.AppImage')
        (self.draft / SIGNED).rename(self.draft / 'elarni.apk')
        self.sums()
        self.refused('updater apk')
        (self.draft / 'elarni.apk').rename(self.draft / SIGNED)
        # Signed MSI without -UNSIGNED still satisfies updater regex.
        (self.draft / 'Elarni-0.7.0-17-windows-x64-UNSIGNED.msi').rename(
            self.draft / 'Elarni-0.7.0-17-windows-x64.msi')
        self.sums()
        self.assertEqual(self.check()['version'], '0.7.0')

    def test_the_tag_names_the_version_that_was_built(self):
        self.refused('v0.7.1', tag='v0.7.1')

    def test_the_draft_points_at_a_commit(self):
        self.refused('main', commit='main')

    def test_the_inventory_is_the_whole_list_of_package_kinds(self):
        # An attestation per file would hide a file left out of the draft.
        del self.subjects['Elarni-0.7.0-17-windows-x64-UNSIGNED.msi']
        (self.draft / 'Elarni-0.7.0-17-windows-x64-UNSIGNED.msi').unlink()
        self.sums()
        self.refused('.msi')

    def test_the_signed_apk_holds_what_the_build_made(self):
        apk(self.draft / SIGNED, {**self.code, 'classes.dex': 'other code', 'META-INF/CERT.SF': 'signature'})
        self.sums()
        self.refused('classes.dex')
        apk(self.draft / SIGNED, {**self.code, 'assets/extra.bin': 'added', 'META-INF/CERT.SF': 'signature'})
        self.sums()
        self.refused('assets/extra.bin')
        without = dict(self.code)
        del without['lib/arm64-v8a/libxray.so']
        apk(self.draft / SIGNED, {**without, 'META-INF/CERT.SF': 'signature'})
        self.sums()
        self.refused('lib/arm64-v8a/libxray.so')

    def test_the_signed_apk_cert_pinning_signature_and_version_are_enforced(self):
        # Missing or blank expected cert fails closed during publication.
        self.refused('trusted APK signing certificate SHA-256 is required', expected_apk_cert_sha256=None)
        self.refused('trusted APK signing certificate SHA-256 is required', expected_apk_cert_sha256='')
        self.refused('trusted APK signing certificate SHA-256 is required', expected_apk_cert_sha256='   ')
        # Wrong signer certificate fails even when apksigner itself succeeded.
        self.apk_cert_return = 'b' * 64
        self.refused('does not match pinned')
        self.apk_cert_return = CERT_SHA256
        # Explicit verifier failure and version mismatch both fail.
        self.apk_cert_error = 'apksigner verify failed'
        self.refused('apksigner verify failed')
        self.apk_cert_error = None
        self.apk_meta_error = 'APK version 0.7.0+16 does not match expected 0.7.0+17'
        self.refused('does not match expected 0.7.0+17')

    def test_the_unsigned_apk_compared_is_the_attested_one(self):
        apk(self.build / UNSIGNED, {**self.code, 'classes.dex': 'other code'})
        self.refused('unsigned APK')

    def test_numeric_attempt_selection_picks_attempt_10_over_attempt_9(self):
        attempt_9 = 'https://github.com/example/elarni/actions/runs/7/attempts/9'
        attempt_10 = 'https://github.com/example/elarni/actions/runs/7/attempts/10'
        (self.draft / PROVENANCE).write_text(make_intoto_bundle(self.subjects, run=attempt_10))
        self.sums()
        seen = []

        def verify(path):
            d = digest(path)
            if d in self.subjects.values():
                return [{'run': attempt_9, 'subjects': dict(self.subjects)},
                        {'run': attempt_10, 'subjects': dict(self.subjects)}]
            return []

        def verify_bundle(bundle_path, _sample_path):
            seen.append(bundle_path.name)
            return [{'run': attempt_10, 'commit': COMMIT, 'subjects': dict(self.subjects)}]

        checked = check_draft(
            self.draft, 'v0.7.0', COMMIT, verify,
            lambda run, name, _d: self.build / name,
            verify_bundle=verify_bundle,
            public_keys=(TEST_PUB_B64,),
            expected_apk_cert_sha256=CERT_SHA256,
            verify_apk=lambda _p: CERT_SHA256,
            verify_apk_meta=lambda _p, _v, _b: {'version': '0.7.0', 'build': '17'},
        )
        self.assertEqual(checked['run'], attempt_10)
        self.assertEqual(seen, [PROVENANCE])

    def test_the_apk_must_be_signed_and_alone(self):
        (self.draft / SIGNED).write_bytes((self.build / UNSIGNED).read_bytes())
        self.sums()
        self.refused('not signed')
        (self.draft / 'second.apk').write_bytes((self.draft / SIGNED).read_bytes())
        self.sums()
        self.refused('one APK')


if __name__ == '__main__':
    unittest.main()
