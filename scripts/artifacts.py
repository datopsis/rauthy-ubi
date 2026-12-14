#!/usr/bin/env python3
"""Acquire only checksum-pinned inputs; validate before any build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fido_mds
from artifact_download import download


def validate(lock):
    assert lock['architecture'] in ('amd64', 'arm64')
    assert re.fullmatch(r'[0-9a-f]{40}', lock['upstream']['commit'])
    for base in lock['base_images'].values():
        assert re.search(r'@sha256:[0-9a-f]{64}$', base['reference'])
    for item in [*lock['downloads'].values(), *lock['packages'], *lock['build_packages']]:
        assert item['url'].startswith('https://')
        assert re.fullmatch(r'[0-9a-f]{64}', item['sha256'])
        assert Path(item['filename']).name == item['filename']
    for field in ('cargo_lock_sha256', 'build_cargo_lock_sha256'):
        assert re.fullmatch(r'[0-9a-f]{64}', lock['downloads']['cargo-auditable'][field])
    for section in ('packages', 'build_packages'):
        assert lock[section]
        assert len({p['nevra'] for p in lock[section]}) == len(lock[section])
    for p in [*lock['packages'], *lock['build_packages']]:
        assert p['architecture'] in (lock['rpm_architecture'], 'noarch')
        assert p['nevra'] == f"{p['name']}-{p['epoch']}:{p['version']}-{p['release']}.{p['architecture']}"
        assert p['repository'] in ('ubi-9-baseos-rpms', 'ubi-9-appstream-rpms', 'ubi-9-codeready-builder-rpms')


def acquire(item, directory):
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / item['filename']
    if not target.exists():
        download(item['url'], target, sha256=item['sha256'], size=item.get('size'))
    with target.open('rb') as source:
        assert hashlib.file_digest(source, 'sha256').hexdigest() == item['sha256'], target


def acquire_fido(item, directory, cache_directory=None):
    """A matching cache supplies bytes, never trust. Verify anew before publishing."""
    cached = cache_directory / item['filename'] if cache_directory else None
    try:
        blob = cached.read_bytes() if cached else None
    except OSError:
        blob = None
    cache_hit = blob is not None and hashlib.sha256(blob).hexdigest() == item['sha256']
    if cache_hit:
        print('FIDO feed source: cache (locked SHA-256 matched; full verification required)', flush=True)
    else:
        if blob is not None:
            print('FIDO cache SHA-256 mismatch; ignoring cached bytes', flush=True)
        print('FIDO feed source: live download (cache miss)', flush=True)
        blob = fido_mds.download(item['url'], sha256=item['sha256'])
    if hashlib.sha256(blob).hexdigest() != item['sha256']:
        raise ValueError('FIDO feed SHA-256 differs from lock')
    crls = directory / 'mds-crls'
    fido_mds.fetch_crls(crls)
    evidence = fido_mds.verify(blob, item, crls)
    if evidence != item:
        raise ValueError('FIDO feed differs from lock')
    # No feed or cache file is written before every publisher/freshness check passes.
    directory.mkdir(parents=True, exist_ok=True)
    (directory / item['filename']).write_bytes(blob)
    if cached and not cache_hit:
        cache_directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=cache_directory, prefix='.verified-fido-', delete=False) as temporary:
            temporary.write(blob)
        pending = Path(temporary.name)
        try:
            pending.replace(cached)
        finally:
            pending.unlink(missing_ok=True)
    print(f"FIDO feed verified: serial={item['blob_number']} nextUpdate={item['next_update']} "
          f"sha256={item['sha256']}", flush=True)


def verify_source(lock, directory):
    with tarfile.open(directory / lock['downloads']['source']['filename']) as archive:
        prefix = 'rauthy-' + lock['upstream']['commit'] + '/'
        for name, digest in lock['upstream']['lockfiles'].items():
            content = archive.extractfile(prefix + name).read()
            assert hashlib.sha256(content).hexdigest() == digest, name


def verify_auditable(lock, directory):
    """Check the publisher's bundled Cargo.lock before any tool dependency resolution."""
    item = lock['downloads']['cargo-auditable']
    with tarfile.open(directory / item['filename']) as archive:
        prefix = 'cargo-auditable-' + lock['toolchains']['cargo_auditable'] + '/'
        content = archive.extractfile(prefix + 'Cargo.lock').read()
    assert hashlib.sha256(content).hexdigest() == item['cargo_lock_sha256'], 'cargo-auditable Cargo.lock'


def stage_tooling_lock(lock, directory, source=None):
    # This is our chosen build-tool lock, never Rauthy's release lock.
    source = source or Path(__file__).resolve().parents[1] / 'artifacts/cargo-auditable.Cargo.lock'
    content = source.read_bytes()
    digest = lock['downloads']['cargo-auditable']['build_cargo_lock_sha256']
    if hashlib.sha256(content).hexdigest() != digest:
        raise ValueError('Owned cargo-auditable build lock digest mismatch')
    (directory / 'cargo-auditable.Cargo.lock').write_bytes(content)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['validate-lock', 'acquire', 'acquire-source', 'acquire-fido'])
    parser.add_argument('lock', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--fido-mds-cache-dir', type=Path, default=os.environ.get('FIDO_MDS_CACHE_DIR'))
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text())
    validate(lock)
    if args.mode == 'acquire-fido':
        acquire_fido(lock['downloads']['fido-mds'], args.output, args.fido_mds_cache_dir)
        return
    if args.mode == 'acquire-source':
        # Only the verified upstream source tree, for lockfile audits. No toolchains or RPMs.
        acquire(lock['downloads']['source'], args.output)
        verify_source(lock, args.output)
        with tarfile.open(args.output / lock['downloads']['source']['filename']) as archive:
            archive.extractall(args.output / 'src', filter='data')
        return
    if args.mode == 'acquire':
        acquire_fido(lock['downloads']['fido-mds'], args.output, args.fido_mds_cache_dir)
        for name, item in lock['downloads'].items():
            if name != 'fido-mds':
                acquire(item, args.output)
        verify_source(lock, args.output)
        verify_auditable(lock, args.output)
        stage_tooling_lock(lock, args.output)
        for item in lock['packages']:
            acquire(item, args.output / 'rpms')
        for item in lock['build_packages']:
            acquire(item, args.output / 'build-rpms')
        (args.output / 'BUILD-NEVRAS').write_text(''.join(sorted(p['nevra'] + '\n' for p in lock['build_packages'])))
        (args.output / 'SHA256SUMS').write_text(''.join(
            f"{p['sha256']}  rpms/{p['filename']}\n" for p in lock['packages']) + ''.join(
            f"{p['sha256']}  {p['filename']}\n" for p in lock['downloads'].values()) + ''.join(
            f"{p['sha256']}  build-rpms/{p['filename']}\n" for p in lock['build_packages']) +
            f"{lock['downloads']['cargo-auditable']['build_cargo_lock_sha256']}  cargo-auditable.Cargo.lock\n")
        (args.output / 'NEVRAS').write_text(''.join(sorted(p['nevra'] + '\n' for p in [*lock['packages']])))


if __name__ == '__main__':
    main()
