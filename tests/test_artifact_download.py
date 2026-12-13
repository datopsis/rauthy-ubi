"""No live network: bounded retries must preserve acquisition integrity."""
import datetime as dt
from email.utils import format_datetime
import hashlib
import io
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import artifact_download as downloads
import artifacts
import fido_mds

URL = 'https://example.test/artifact'
DATA = b'complete verified artifact'
DIGEST = hashlib.sha256(DATA).hexdigest()


class Response(io.BytesIO):
    def __init__(self, data=DATA, length=None):
        super().__init__(data)
        self.url = URL
        self.headers = {'Content-Length': str(len(data) if length is None else length)}


class ResetResponse(Response):
    def read(self, size=-1):
        if self.tell():
            raise ConnectionResetError('connection reset after partial bytes')
        return super().read(4)


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.target = self.directory / 'artifact'
        self.opener = mock.patch.object(downloads.urllib.request, 'urlopen').start()
        self.sleep = mock.patch.object(downloads.time, 'sleep').start()
        self.addCleanup(mock.patch.stopall)

    def fetch(self, **kwargs):
        return downloads.download(URL, self.target, sha256=DIGEST, **kwargs)

    def test_reset_then_success_discards_partial_file_and_restarts_hash(self):
        def open_response(*args, **kwargs):
            self.assertFalse(self.target.exists())
            # Only the new attempt's temporary file exists, never the old partial.
            self.assertEqual(len(list(self.directory.iterdir())), 1)
            return ResetResponse() if self.opener.call_count == 1 else Response()
        self.opener.side_effect = open_response
        self.fetch(size=len(DATA))
        self.assertEqual(self.target.read_bytes(), DATA)
        self.assertEqual(self.opener.call_count, 2)
        self.sleep.assert_called_once_with(2)
        self.assertEqual(list(self.directory.iterdir()), [self.target])

    def test_429_honours_retry_after(self):
        self.opener.side_effect = [urllib.error.HTTPError(URL, 429, 'rate limited', {'Retry-After': '13'}, None),
                                   Response()]
        self.fetch()
        self.sleep.assert_called_once_with(13)
        self.assertEqual(self.target.read_bytes(), DATA)

    def test_retry_after_cap_and_http_date(self):
        tomorrow = format_datetime(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1), usegmt=True)
        for header in ('99999', tomorrow):
            with self.subTest(header=header):
                self.opener.side_effect = [urllib.error.HTTPError(URL, 503, 'unavailable', {'Retry-After': header}, None),
                                           Response()]
                self.sleep.reset_mock()
                self.fetch()
                self.sleep.assert_called_once_with(60)

    def test_404_and_other_client_errors_fail_immediately_and_clearly(self):
        for status in (400, 401, 403, 404, 408, 410):
            with self.subTest(status=status):
                self.opener.reset_mock()
                self.opener.side_effect = urllib.error.HTTPError(URL, status, 'client error', {}, None)
                with self.assertRaisesRegex(ValueError, f'HTTP {status}.*not retrying'):
                    self.fetch()
                self.assertEqual(self.opener.call_count, 1)
                self.sleep.assert_not_called()
                self.assertEqual(list(self.directory.iterdir()), [])

    def test_hash_mismatch_fails_without_retry_or_replacing_verified_file(self):
        self.target.write_bytes(b'previous verified artifact')
        self.opener.return_value = Response(b'substituted artifact')
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            self.fetch()
        self.assertEqual(self.opener.call_count, 1)
        self.sleep.assert_not_called()
        self.assertEqual(self.target.read_bytes(), b'previous verified artifact')
        self.assertEqual(list(self.directory.iterdir()), [self.target])

    def test_all_attempts_exhausted_with_exponential_backoff(self):
        self.opener.side_effect = [urllib.error.URLError('connection failed'), TimeoutError('timeout'),
                                   urllib.error.HTTPError(URL, 502, 'bad gateway', {}, None)]
        with self.assertRaisesRegex(RuntimeError, 'failed after 3 attempts'):
            self.fetch()
        self.assertEqual(self.opener.call_count, 3)
        self.assertEqual(self.sleep.call_args_list, [mock.call(2), mock.call(8)])
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_short_body_retries_but_pinned_size_mismatch_does_not(self):
        self.opener.side_effect = [Response(b'partial', length=len(DATA)), Response()]
        self.fetch()
        self.sleep.assert_called_once_with(2)
        self.target.unlink()
        self.opener.reset_mock()
        self.sleep.reset_mock()
        self.opener.side_effect = None
        self.opener.return_value = Response()
        with self.assertRaisesRegex(ValueError, 'size differs from pin'):
            self.fetch(size=len(DATA) + 1)
        self.sleep.assert_not_called()
        self.assertEqual(self.opener.call_count, 1)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_size_limit_and_certificate_failure_are_not_retried(self):
        self.opener.return_value = Response()
        with self.assertRaisesRegex(ValueError, 'too large'):
            self.fetch(max_size=3)
        self.assertEqual(self.opener.call_count, 1)
        self.sleep.assert_not_called()
        self.opener.reset_mock()
        self.opener.side_effect = urllib.error.URLError(ssl.SSLCertVerificationError('untrusted certificate'))
        with self.assertRaises(urllib.error.URLError):
            self.fetch()
        self.assertEqual(self.opener.call_count, 1)
        self.sleep.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_artifact_and_locked_fido_fetch_use_the_same_verified_helper(self):
        self.opener.side_effect = [ConnectionResetError('reset'), Response()]
        artifacts.acquire({'url': URL, 'filename': 'artifact', 'sha256': DIGEST}, self.directory)
        self.assertEqual(self.target.read_bytes(), DATA)
        self.sleep.assert_called_once_with(2)
        self.sleep.reset_mock()
        self.opener.side_effect = [TimeoutError('timeout'), Response()]
        self.assertEqual(fido_mds.download(URL, sha256=DIGEST), DATA)
        self.sleep.assert_called_once_with(2)
        self.sleep.reset_mock()
        self.opener.side_effect = None
        self.opener.return_value = Response(b'substituted feed')
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            fido_mds.download(URL, sha256=DIGEST)
        self.sleep.assert_not_called()


if __name__ == '__main__':
    unittest.main()
