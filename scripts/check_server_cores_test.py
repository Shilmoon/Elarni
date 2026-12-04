"""Verify check-server-cores cache SHA-256 rehashing and credential stripping from child subprocesses."""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def load_script():
    loader = importlib.machinery.SourceFileLoader('check_server_cores', str(SCRIPTS / 'check-server-cores'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class ServerCoreCacheIntegrity(unittest.TestCase):
    def test_write_and_verify_cached_binary_rehashes_on_hit(self):
        mod = load_script()
        with tempfile.TemporaryDirectory(prefix='elarni-server-core-') as temporary:
            cache_dir = Path(temporary) / 'Xray'
            binary = cache_dir / 'v1.0.0' / 'xray'
            payload = b'#!/bin/sh\necho Xray 1.0.0\n'
            digest = mod.write_verified_cache(binary, payload)
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertEqual(mod.verify_cached_binary(binary), digest)

            # Tampering with the cached executable invalidates the cache hit.
            binary.write_bytes(b'tampered')
            self.assertIsNone(mod.verify_cached_binary(binary))

            # Missing sidecar also invalidates the cache hit (never trust file existence alone).
            binary.write_bytes(payload)
            mod.digest_sidecar(binary).unlink()
            self.assertIsNone(mod.verify_cached_binary(binary))

    def test_load_cached_record_refuses_missing_or_tampered_sha256_and_escaped_paths(self):
        mod = load_script()
        with tempfile.TemporaryDirectory(prefix='elarni-server-core-') as temporary:
            root = Path(temporary)
            cache_dir = root / 'Xray'
            binary = cache_dir / 'v1.0.0' / 'xray'
            payload = b'verified-binary'
            digest = mod.write_verified_cache(binary, payload)
            record = cache_dir / 'current.json'
            record.write_text(json.dumps({'tag': 'v1.0.0', 'path': str(binary), 'sha256': digest}) + '\n')

            loaded = mod.load_cached_record(record, cache_dir)
            self.assertEqual(loaded['sha256'], digest)

            # Legacy record without sha256 is refused.
            record.write_text(json.dumps({'tag': 'v1.0.0', 'path': str(binary)}) + '\n')
            with self.assertRaises(SystemExit):
                mod.load_cached_record(record, cache_dir)

            # Record pointing outside the cache dir is refused.
            outside = root / 'outside'
            outside.write_bytes(payload)
            record.write_text(json.dumps({'tag': 'v1.0.0', 'path': str(outside), 'sha256': digest}) + '\n')
            with self.assertRaises(SystemExit):
                mod.load_cached_record(record, cache_dir)

            # Tampered binary on disk is refused even when current.json has a valid digest.
            record.write_text(json.dumps({'tag': 'v1.0.0', 'path': str(binary), 'sha256': digest}) + '\n')
            binary.write_bytes(b'corrupted')
            with self.assertRaises(SystemExit):
                mod.load_cached_record(record, cache_dir)

    def test_sanitized_subprocess_env_strips_github_and_actions_tokens(self):
        mod = load_script()
        dirty = {
            'PATH': '/usr/bin',
            'GITHUB_TOKEN': 'ghs_secret_token',
            'GH_TOKEN': 'ghp_secret_token',
            'ACTIONS_RUNTIME_TOKEN': 'jwt_runtime',
            'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'jwt_oidc',
            'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://oidc.example/token',
            'HOME': '/tmp/home',
        }
        clean = mod.sanitized_subprocess_env(dirty, ELARNI_SERVER_CORES='[]')
        self.assertEqual(clean['PATH'], '/usr/bin')
        self.assertEqual(clean['HOME'], '/tmp/home')
        self.assertEqual(clean['ELARNI_SERVER_CORES'], '[]')
        for secret in mod.SENSITIVE_ENV_VARS:
            self.assertNotIn(secret, clean)

    def test_main_strips_github_tokens_from_version_and_test_subprocesses(self):
        mod = load_script()
        with tempfile.TemporaryDirectory(prefix='elarni-server-core-env-') as temporary:
            temp_cache = Path(temporary) / 'cache'
            seen_envs = []

            def fake_xray(_cached, token=None):
                seen_envs.append(('download_token', token))
                return 'v9.9.9', b'fake-xray-binary'

            def fake_run(cmd, *, env=None, **_kwargs):
                seen_envs.append(('version', dict(env or {})))
                return subprocess.CompletedProcess(cmd, 0, stdout='Xray 9.9.9\n', stderr='')

            def fake_call(cmd, *, env=None, **_kwargs):
                seen_envs.append(('go_test', dict(env or {})))
                return 0

            with mock.patch.object(mod, 'cache', temp_cache), \
                    mock.patch.object(mod, 'record_check', lambda _root: None), \
                    mock.patch.object(mod, 'xray', fake_xray), \
                    mock.patch.object(mod, 'three_x_ui', lambda _c, token=None: None), \
                    mock.patch.object(mod, 'remnawave', lambda _c, token=None: None), \
                    mock.patch.object(mod.subprocess, 'run', fake_run), \
                    mock.patch.object(mod.subprocess, 'call', fake_call), \
                    mock.patch.dict(os.environ, {'GITHUB_TOKEN': 'ghs_leak', 'GH_TOKEN': 'ghp_leak'}):
                code = mod.main([])
            self.assertEqual(code, 0)
            self.assertEqual(seen_envs[0], ('download_token', 'ghs_leak'))
            for label, env in seen_envs[1:]:
                for secret in mod.SENSITIVE_ENV_VARS:
                    self.assertNotIn(secret, env, f'{label} subprocess inherited {secret}')

    def test_download_only_caches_without_executing_binaries(self):
        mod = load_script()
        with tempfile.TemporaryDirectory(prefix='elarni-server-core-dl-') as temporary:
            temp_cache = Path(temporary) / 'cache'
            with mock.patch.object(mod, 'cache', temp_cache), \
                    mock.patch.object(mod, 'record_check', lambda _root: None), \
                    mock.patch.object(mod, 'xray', lambda _c, token=None: ('v9.9.9', b'fake-xray')), \
                    mock.patch.object(mod, 'three_x_ui', lambda _c, token=None: None), \
                    mock.patch.object(mod, 'remnawave', lambda _c, token=None: None), \
                    mock.patch.object(mod.subprocess, 'run', side_effect=AssertionError('must not execute binary')), \
                    mock.patch.object(mod.subprocess, 'call', side_effect=AssertionError('must not run go test')):
                code = mod.main(['--download-only'])
            self.assertEqual(code, 0)
            record = temp_cache / 'Xray' / 'current.json'
            self.assertTrue(record.is_file())
            loaded = mod.load_cached_record(record, temp_cache / 'Xray')
            self.assertEqual(loaded['tag'], 'v9.9.9')


if __name__ == '__main__':
    unittest.main()
