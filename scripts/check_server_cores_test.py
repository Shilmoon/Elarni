"""Verify check-server-cores records and re-verifies cached executable SHA-256 digests on every cache hit."""
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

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


if __name__ == '__main__':
    unittest.main()
