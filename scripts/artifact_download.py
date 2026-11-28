#!/usr/bin/env python3
"""Bounded HTTPS retries; publish only complete, integrity-checked downloads."""
import datetime as dt
from email.utils import parsedate_to_datetime
import hashlib
import http.client
from pathlib import Path
import ssl
import tempfile
import time
import urllib.error
import urllib.request

BACKOFF = (2, 8)
RETRY_AFTER_CAP = 60


def retry_delay(error, backoff):
    value = error.headers.get('Retry-After') if isinstance(error, urllib.error.HTTPError) and error.headers else None
    if value:
        try:
            seconds = int(value)
        except ValueError:
            try:
                date = parsedate_to_datetime(value)
                if date.tzinfo is None:
                    date = date.replace(tzinfo=dt.timezone.utc)
                seconds = (date - dt.datetime.now(dt.timezone.utc)).total_seconds()
            except (ValueError, TypeError, OverflowError):
                seconds = 0
        return max(backoff, min(RETRY_AFTER_CAP, max(0, seconds)))
    return backoff


def download(url, destination, *, sha256, max_size=None, size=None):
    """Three attempts, new temp file each time; integrity failures never retry.

    sha256 is mandatory for pinned artifacts. None is used only for mutable MDS
    maintenance/CRLs, which must pass their existing signature checks before use.
    Size is checked against Content-Length when supplied, an optional exact pin,
    and an optional maximum. Short HTTP bodies are interrupted transfers.
    """
    if not url.startswith('https://'):
        raise ValueError('HTTPS required')
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(3):
        pending = None
        try:
            with tempfile.NamedTemporaryFile(dir=destination.parent, prefix='.' + destination.name + '-',
                                             delete=False) as temporary:
                pending = Path(temporary.name)
                with urllib.request.urlopen(url, timeout=120) as response:
                    if not response.url.startswith('https://'):
                        raise ValueError('HTTPS redirect required')
                    declared = response.headers.get('Content-Length')
                    if declared is not None:
                        if not declared.isdigit():
                            raise ValueError('Invalid Content-Length')
                        declared = int(declared)
                        if max_size is not None and declared > max_size:
                            raise ValueError('Download too large')
                        if size is not None and declared != size:
                            raise ValueError('Download size differs from pin')
                    digest, count = hashlib.sha256(), 0
                    while chunk := response.read(1024 * 1024):
                        count += len(chunk)
                        if max_size is not None and count > max_size:
                            raise ValueError('Download too large')
                        temporary.write(chunk)
                        digest.update(chunk)
                    if declared is not None and count < declared:
                        raise http.client.IncompleteRead(b'', declared - count)
                    if declared is not None and count != declared:
                        raise ValueError('Download size differs from Content-Length')
                    if not count or (size is not None and count != size):
                        raise ValueError('Download size is empty or differs from pin')
                    if sha256 is not None and digest.hexdigest() != sha256:
                        raise ValueError('Download SHA-256 mismatch: ' + url)
            pending.replace(destination)
            return destination
        except (urllib.error.URLError, ConnectionError, TimeoutError,
                http.client.IncompleteRead, ssl.SSLEOFError) as error:
            if isinstance(error, urllib.error.HTTPError):
                error.close()
                if error.code != 429 and not 500 <= error.code <= 599:
                    raise ValueError(f'HTTP {error.code}: {url}; not retrying') from error
            elif isinstance(getattr(error, 'reason', None), ssl.SSLCertVerificationError):
                raise  # Certificate trust failures are not transient connection failures.
            if attempt == 2:
                raise RuntimeError(f'Download failed after 3 attempts: {url}: {error}') from error
            delay = retry_delay(error, BACKOFF[attempt])
            print(f'Download attempt {attempt + 1}/3 failed: {url}; retrying in {delay:g}s', flush=True)
            # Remove partial bytes before waiting or opening the next attempt.
            if pending is not None:
                pending.unlink(missing_ok=True)
            time.sleep(delay)
        finally:
            if pending is not None:
                pending.unlink(missing_ok=True)
