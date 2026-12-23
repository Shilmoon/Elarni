"""Verify check-server-cores cache SHA-256 rehashing and credential stripping from child subprocesses."""
import contextlib
import hashlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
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

    def test_fetch_tries_again_only_when_the_server_failed(self):
        mod = load_script()
        mod.RETRY_WAITS = (0, 0, 0)
        answers = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                code = answers.pop(0)
                if code == 'status':
                    self.wfile.write(b'HTTP/1.1 50')
                    return
                self.send_response(200 if code == 'cut' else code)
                self.send_header('Content-Length', '4')
                self.end_headers()
                self.wfile.write(b'co' if code == 'cut' else b'core')

            def log_message(self, *_args):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f'http://127.0.0.1:{server.server_address[1]}/'
        with contextlib.redirect_stderr(io.StringIO()):
            answers[:] = [500, 'cut', 'status', 200]
            self.assertEqual(mod.fetch(url), b'core')
            answers[:] = [429, 200]
            self.assertEqual(mod.fetch(url), b'core')
            answers[:] = [503, 503, 503, 503, 200]
            with self.assertRaises(urllib.error.HTTPError) as failed:
                mod.fetch(url)
            self.assertEqual((failed.exception.code, answers), (503, [200]))
            answers[:] = [404, 200]
            with self.assertRaises(urllib.error.HTTPError) as failed:
                mod.fetch(url)
            self.assertEqual((failed.exception.code, answers), (404, [200]))

    def test_every_try_through_a_proxy_stays_https(self):
        mod = load_script()
        mod.RETRY_WAITS = (0, 0)
        sent = []

        class Refused(urllib.request.HTTPSHandler):
            def https_open(self, request):
                sent.append(('https', request.host, request._tunnel_host))
                raise urllib.error.HTTPError(request.full_url, 503, 'busy', {}, None)

        class Plain(urllib.request.HTTPHandler):
            def http_open(self, request):
                sent.append(('http', request.host, None))
                raise urllib.error.HTTPError(request.full_url, 503, 'busy', {}, None)

        proxy = urllib.request.ProxyHandler({'https': 'http://127.0.0.1:9'})
        mod._OPENER = urllib.request.build_opener(proxy, Refused, Plain)
        with contextlib.redirect_stderr(io.StringIO()), mock.patch.dict(os.environ, {'no_proxy': ''}), \
                self.assertRaises(urllib.error.HTTPError):
            mod.fetch('https://api.example.test/core', {'Authorization': 'Bearer secret'})
        self.assertEqual(sent, [('https', '127.0.0.1:9', 'api.example.test')] * 3)

    def test_fetch_strips_authorization_on_cross_origin_redirect_and_keeps_same_origin(self):
        mod = load_script()
        seen = []

        class TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get('Authorization')
                seen.append(('target', self.path, auth))
                if auth is not None:
                    self.send_response(400)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'blob-bytes')

            def log_message(self, *_args):
                pass

        target = http.server.HTTPServer(('127.0.0.1', 0), TargetHandler)
        target_port = target.server_address[1]

        class OriginHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get('Authorization')
                seen.append(('origin', self.path, auth))
                if self.path == '/cross':
                    self.send_response(307)
                    self.send_header('Location', f'http://127.0.0.1:{target_port}/blob')
                    self.end_headers()
                elif self.path == '/same':
                    self.send_response(307)
                    self.send_header('Location', '/final')
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'same-origin')

            def log_message(self, *_args):
                pass

        origin = http.server.HTTPServer(('127.0.0.1', 0), OriginHandler)
        origin_port = origin.server_address[1]
        threads = [
            threading.Thread(target=target.serve_forever, daemon=True),
            threading.Thread(target=origin.serve_forever, daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            cross = mod.fetch(f'http://127.0.0.1:{origin_port}/cross', {'Authorization': 'Bearer secret'})
            self.assertEqual(cross, b'blob-bytes')
            same = mod.fetch(f'http://127.0.0.1:{origin_port}/same', {'Authorization': 'Bearer secret'})
            self.assertEqual(same, b'same-origin')
        finally:
            origin.shutdown()
            target.shutdown()
            origin.server_close()
            target.server_close()

        self.assertEqual(seen, [
            ('origin', '/cross', 'Bearer secret'),
            ('target', '/blob', None),
            ('origin', '/same', 'Bearer secret'),
            ('origin', '/final', 'Bearer secret'),
        ])


if __name__ == '__main__':
    unittest.main()
