"""Artifact trust boundaries: invalid locks and substituted bytes must fail."""
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import tarfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('artifacts', Path(__file__).parents[1]/'scripts/artifacts.py')
ARTIFACTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARTIFACTS)


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads(Path('artifacts/locks/amd64.json').read_text())

    def test_foreign_architecture_or_repository_is_rejected(self):
        for section in ('packages', 'build_packages'):
            for key, value in [('architecture', 'aarch64'), ('repository', 'third-party')]:
                lock = copy.deepcopy(self.lock)
                lock[section][0][key] = value
                with self.assertRaises(AssertionError):
                    ARTIFACTS.validate(lock)

    def test_unpinned_base_or_artifact_is_rejected(self):
        for key, value in [('sha256', ''), ('url', 'http://example.test/insecure'), ('filename', '../escape')]:
            lock = copy.deepcopy(self.lock)
            lock['downloads']['source'][key] = value
            with self.assertRaises(AssertionError):
                ARTIFACTS.validate(lock)
        self.lock['base_images']['runtime']['reference'] = 'ubi9:latest'
        with self.assertRaises(AssertionError):
            ARTIFACTS.validate(self.lock)

    def test_cached_corruption_is_not_trusted(self):
        item = self.lock['downloads']['source']
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory/item['filename']).write_bytes(b'substituted content')
            with self.assertRaises(AssertionError):
                ARTIFACTS.acquire(item, directory)


class AuditableLockTests(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads(Path('artifacts/locks/amd64.json').read_text())
        self.content = b'version = 4\n# Synthetic published tool lock\n'
        self.lock['downloads']['cargo-auditable']['cargo_lock_sha256'] = hashlib.sha256(self.content).hexdigest()

    def archive(self, directory, content, version=None):
        version = version or self.lock['toolchains']['cargo_auditable']
        path = directory / self.lock['downloads']['cargo-auditable']['filename']
        with tarfile.open(path, 'w:gz') as archive:
            member = tarfile.TarInfo(f'cargo-auditable-{version}/Cargo.lock')
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))

    def test_bundled_publisher_lock_is_accepted_without_modification(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.archive(directory, self.content)
            before = (directory / 'cargo-auditable.crate').read_bytes()
            ARTIFACTS.verify_auditable(self.lock, directory)
            self.assertEqual((directory / 'cargo-auditable.crate').read_bytes(), before)

    def test_changed_or_wrong_release_lock_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.archive(directory, b'substituted lock')
            with self.assertRaises(AssertionError):
                ARTIFACTS.verify_auditable(self.lock, directory)
            self.archive(directory, self.content, version='0.0.0')
            with self.assertRaises(KeyError):
                ARTIFACTS.verify_auditable(self.lock, directory)

    def test_missing_lock_digest_is_rejected(self):
        self.lock['downloads']['cargo-auditable']['cargo_lock_sha256'] = ''
        with self.assertRaises(AssertionError):
            ARTIFACTS.validate(self.lock)

    def test_owned_tool_lock_is_hash_checked_before_staging(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / 'chosen.Cargo.lock'
            source.write_bytes(self.content)
            self.lock['downloads']['cargo-auditable']['build_cargo_lock_sha256'] = hashlib.sha256(self.content).hexdigest()
            ARTIFACTS.stage_tooling_lock(self.lock, directory, source)
            self.assertEqual((directory / 'cargo-auditable.Cargo.lock').read_bytes(), self.content)
            source.write_bytes(b'substituted tool lock')
            with self.assertRaises(ValueError):
                ARTIFACTS.stage_tooling_lock(self.lock, directory, source)
            source.unlink()
            with self.assertRaises(FileNotFoundError):
                ARTIFACTS.stage_tooling_lock(self.lock, directory, source)

    def test_owned_tool_lock_pin_cannot_be_omitted(self):
        for digest in ('', 'not-a-sha256'):
            self.lock['downloads']['cargo-auditable']['build_cargo_lock_sha256'] = digest
            with self.assertRaises(AssertionError):
                ARTIFACTS.validate(self.lock)


class FidoCacheTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.output = self.root / 'bundle'
        self.cache = self.root / 'cache'
        self.blob = b'synthetic feed bytes'
        self.pin = {'url': 'https://example.test/feed', 'filename': 'fido-mds.jwt',
                    'sha256': hashlib.sha256(self.blob).hexdigest(),
                    'blob_number': 303, 'next_update': '2099-01-01'}
        self.download = mock.patch.object(ARTIFACTS.fido_mds, 'download', return_value=self.blob).start()
        self.crls = mock.patch.object(ARTIFACTS.fido_mds, 'fetch_crls').start()
        self.verify = mock.patch.object(ARTIFACTS.fido_mds, 'verify', return_value=self.pin).start()
        self.addCleanup(mock.patch.stopall)

    def cached_file(self, data):
        self.cache.mkdir(exist_ok=True)
        file = self.cache / self.pin['filename']
        file.write_bytes(data)
        return file

    def test_cache_miss_downloads_verifies_then_publishes(self):
        def verify(blob, pin, crls):
            self.assertFalse((self.cache / self.pin['filename']).exists())
            self.assertFalse((self.output / self.pin['filename']).exists())
            return pin
        self.verify.side_effect = verify
        ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
        self.download.assert_called_once_with(self.pin['url'], sha256=self.pin['sha256'])
        self.crls.assert_called_once_with(self.output / 'mds-crls')
        self.verify.assert_called_once_with(self.blob, self.pin, self.output / 'mds-crls')
        self.assertEqual((self.cache / self.pin['filename']).read_bytes(), self.blob)
        self.assertEqual((self.output / self.pin['filename']).read_bytes(), self.blob)
        self.assertEqual([p.name for p in self.cache.iterdir()], [self.pin['filename']])

    def test_cache_hit_avoids_feed_download_but_reverifies_with_fresh_crls(self):
        file = self.cached_file(self.blob)
        before = file.stat().st_mtime_ns
        ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
        self.download.assert_not_called()
        self.crls.assert_called_once_with(self.output / 'mds-crls')
        self.verify.assert_called_once_with(self.blob, self.pin, self.output / 'mds-crls')
        self.assertEqual(file.stat().st_mtime_ns, before)

    def test_wrong_cache_hash_falls_back_to_verified_live_download(self):
        file = self.cached_file(b'wrong feed')
        ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
        self.download.assert_called_once_with(self.pin['url'], sha256=self.pin['sha256'])
        self.verify.assert_called_once()
        self.assertEqual(file.read_bytes(), self.blob)

    def test_wrong_download_hash_is_rejected_without_cache_publication(self):
        self.download.return_value = b'changed live feed'
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
        self.verify.assert_not_called()
        self.assertFalse(self.cache.exists())
        self.assertFalse((self.output / self.pin['filename']).exists())

    def test_cached_verification_errors_never_fall_back_or_write_a_bundle(self):
        file = self.cached_file(self.blob)
        before = file.stat().st_mtime_ns
        for failure in ('signature', 'wrong root', 'revoked CRL', 'expired certificate',
                        'serial rollback', 'stale nextUpdate'):
            with self.subTest(failure=failure):
                self.verify.side_effect = ValueError(failure)
                with self.assertRaisesRegex(ValueError, failure):
                    ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
                self.assertFalse((self.output / self.pin['filename']).exists())
                self.assertEqual(file.stat().st_mtime_ns, before)
        self.download.assert_not_called()
        self.assertEqual(self.crls.call_count, 6)
        self.assertEqual(self.verify.call_count, 6)

    def test_failed_live_verification_or_metadata_mismatch_cannot_populate_cache(self):
        self.verify.side_effect = ValueError('bad signature')
        with self.assertRaisesRegex(ValueError, 'bad signature'):
            ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
        self.assertFalse(self.cache.exists())
        self.verify.side_effect = None
        self.verify.return_value = dict(self.pin, blob_number=304)
        with self.assertRaisesRegex(ValueError, 'differs from lock'):
            ARTIFACTS.acquire_fido(self.pin, self.output, self.cache)
        self.assertFalse(self.cache.exists())
        self.assertFalse((self.output / self.pin['filename']).exists())

    def test_without_optional_cache_still_verifies_live_feed(self):
        ARTIFACTS.acquire_fido(self.pin, self.output)
        self.download.assert_called_once()
        self.verify.assert_called_once()
        self.assertFalse(self.cache.exists())

    def test_acquire_fido_cli_accepts_cache_environment(self):
        import os
        import sys
        with mock.patch.dict(os.environ, FIDO_MDS_CACHE_DIR=str(self.cache)), \
                mock.patch.object(sys, 'argv', ['artifacts', 'acquire-fido', 'artifacts/locks/amd64.json',
                                               '--output', str(self.output)]), \
                mock.patch.object(ARTIFACTS, 'acquire_fido') as acquire:
            ARTIFACTS.main()
        self.assertEqual(acquire.call_args.args[1:], (self.output, self.cache))
