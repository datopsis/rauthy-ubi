#!/usr/bin/env python3
"""Audit the shipped ELF inventory and full unchanged lock; enforce upstream ownership and report freshness."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request
import zlib

ROOT = Path(__file__).resolve().parents[1]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def inventory(data):
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected little-endian ELF64')
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, strings = struct.unpack_from('<HHH', data, 58)
    if size != 64 or not 0 < strings < count or offset + size * count > len(data):
        raise ValueError('Invalid ELF section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    for section in sections:
        if section[1] != 8 and section[4] + section[5] > len(data):  # SHT_NOBITS has no file data.
            raise ValueError('Truncated ELF section')
    table = sections[strings]
    names = data[table[4]:table[4] + table[5]]
    matches = [s for s in sections if names[s[0]:].split(b'\0', 1)[0] == b'.dep-v0']
    if len(matches) != 1:
        raise ValueError('Missing/duplicate cargo-auditable section; no heuristic fallback')
    section = matches[0]
    decoder = zlib.decompressobj()
    decoded = decoder.decompress(data[section[4]:section[4] + section[5]], 8 * 1024 * 1024)
    if not decoder.eof or decoder.unused_data:
        raise ValueError('Invalid/oversized cargo-auditable data')
    obj = json.loads(decoded)
    packages = obj['packages']
    if obj.get('format', 0) < 2:
        raise ValueError('Inventory must distinguish proc macros from runtime dependencies (format >=2)')
    if not packages or sum(bool(p.get('root')) for p in packages) != 1:
        raise ValueError('Inventory must identify one root binary')
    if any(not p['name'] or not p['version'] or p.get('kind', 'runtime') not in ('runtime', 'build')
           for p in packages):
        raise ValueError('Invalid package identity/kind')
    root, = [p for p in packages if p.get('root')]
    if root['name'] != 'rauthy' or root.get('kind', 'runtime') != 'runtime':
        raise ValueError('Expected the Rauthy runtime root')
    return obj


def shipped_packages(metadata, lock):
    selected = []
    for package in metadata['packages']:
        matches = [p for p in lock['package'] if (p['name'], p['version']) ==
                   (package['name'], package['version'])]
        # Auditable omits registry URLs and git commits: ambiguity fails closed.
        if len(matches) != 1:
            raise ValueError(f'Embedded package absent/ambiguous in exact Cargo.lock: {package}')
        match = matches[0]
        source = match.get('source', '')
        expected = 'git' if source.startswith('git+') else 'registry' if source else 'local'
        actual = package['source']
        if (actual if actual != 'crates.io' else 'registry') != expected:
            raise ValueError('Embedded package source disagrees with Cargo.lock')
        if package.get('kind', 'runtime') == 'runtime':
            selected.append(match)
    return selected


def write_lock(path, packages):
    lines = ['# Generated audit inventory, never a build input', 'version = 4', '']
    for package in packages:
        lines.append('[[package]]')
        for key in ('name', 'version', 'source', 'checksum'):
            if key in package:
                lines.append(f'{key} = {json.dumps(package[key])}')
        lines.append('')
    path.write_text('\n'.join(lines), encoding='utf-8')


def findings(report):
    rows = list(report['vulnerabilities']['list'])
    for kind, values in report['warnings'].items():
        for value in values:
            rows.append({**value, 'warning_kind': kind})
    result = []
    for row in rows:
        advisory = row['advisory']
        patched = row['versions']['patched']
        if not advisory['id'].startswith('RUSTSEC-') or not isinstance(patched, list):
            raise ValueError('Malformed advisory/patch data')
        if any(not isinstance(p, str) or not p for p in patched):
            raise ValueError('Malformed patched version requirement')
        result.append(dict(id=advisory['id'], name=row['package']['name'],
                           version=row['package']['version'], source=row['package'].get('source'),
                           patched=sorted(patched), kind=advisory.get('informational') or 'vulnerability',
                           title=advisory['title'], description=advisory['description'],
                           url=advisory.get('url'), aliases=sorted(advisory.get('aliases', [])),
                           cvss=advisory.get('cvss')))
    return result


def classify(full, shipped, upstream=()):
    selected = {(p['name'], p['version'], p.get('source')) for p in shipped}
    upstream = {(p['name'], p['version'], p.get('source')) for p in upstream}
    result = []
    for finding in findings(full):
        runtime = (finding['name'], finding['version'], finding['source']) in selected
        owned_upstream = (finding['name'], finding['version'], finding['source']) in upstream
        result.append({**finding, 'shipped': runtime, 'upstream_only': runtime and owned_upstream,
                       'decision': 'BLOCK' if runtime and finding['patched'] and not owned_upstream else 'REPORT',
                       'reason': 'upstream-only with patch' if runtime and finding['patched'] and owned_upstream else
                                 'our-fixable shipped crate' if runtime and finding['patched'] else
                                 'shipped without patch' if runtime else 'build-only or unselected'})
    return sorted(result, key=lambda r: (r['id'], r['name'], r['version'], r['source'] or ''))


def tooling_findings(report):
    return [{**row, 'shipped': False, 'upstream_only': False,
             'decision': 'BLOCK' if row['patched'] else 'REPORT',
             'reason': 'our build tooling with patch' if row['patched'] else 'our build tooling without patch'}
            for row in findings(report)]


def dependency_paths(metadata):
    packages = metadata['packages']
    root, = [i for i, p in enumerate(packages) if p.get('root')]
    paths = {root: [root]}
    queue = [root]
    for index in queue:
        for child in packages[index].get('dependencies', []):
            if not isinstance(child, int) or not 0 <= child < len(packages):
                raise ValueError('Invalid embedded dependency edge')
            if child not in paths:
                paths[child] = paths[index] + [child]
                queue.append(child)
    return {f"{p['name']} {p['version']}": ' → '.join(
        f"{packages[i]['name']} {packages[i]['version']}" for i in paths[index])
        for index, p in enumerate(packages) if index in paths}


def upstream_rows(summary):
    return [r for r in summary['findings'] if r.get('upstream_only') and r['patched']]


def upstream_markdown(summary):
    rows = upstream_rows(summary)
    ids = sorted({r['id'] for r in rows})
    lines = ['# Upstream RustSec advisories', '',
             f"Upstream release commit: `{summary['upstream_commit']}`.",
             f"Cargo.lock SHA-256: `{summary['cargo_lock_sha256']}`.",
             f"Upstream advisories: {len(ids)}", '',
             'These fixable advisories affect crates shipped from the unmodified Rauthy release lock.',
             'They are reported under the owner decision of 2026-12-14. Our-fixable findings block.',
             'No-patch findings retain the 2026-11-27 report-only policy and appear in CI evidence',
             'and scheduled tracking separately. Counts below exclude those no-patch findings.', '',
             '| Advisory | Crate | Shipped | Patched | Severity (CVSS) / aliases | Dependency path | Upstream tracking |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for row in rows:
        path = summary['upstream_paths'].get(f"{row['name']} {row['version']}")
        if not path:
            raise ValueError('Missing embedded dependency path for upstream advisory')
        values = [f"[{row['id']}](https://rustsec.org/advisories/{row['id']}.html)",
                  row['name'], row['version'], ', '.join(row['patched']),
                  (row.get('cvss') or 'not assigned') + '; ' + (', '.join(row.get('aliases', [])) or 'no aliases'),
                  path, row.get('url') or 'none recorded in RustSec']
        lines.append('| ' + ' | '.join(str(v).replace('|', '&#124;').replace('\n', ' ') for v in values) + ' |')
    return '\n'.join(lines) + '\n'


def check_committed_report(summary, report=None, readme=None):
    report = ROOT / 'docs/RUSTSEC-UPSTREAM.md' if report is None else report
    readme = ROOT / 'README.md' if readme is None else readme
    # Compare the whole generated table, including IDs/count and remediation metadata.
    if report.read_text() != upstream_markdown(summary):
        raise ValueError('Upstream RustSec report drift: review live upstream.md and commit the current report')
    count = len({r['id'] for r in upstream_rows(summary)})
    color = 'orange' if count else 'green'
    badge = f'[![upstream advisories: {count}](https://img.shields.io/badge/upstream_advisories-{count}-{color})](docs/RUSTSEC-UPSTREAM.md)'
    if readme.read_text().count(badge) != 1:
        raise ValueError('Upstream RustSec README badge count/color drift')


def markdown(summary):
    lines = ['## Shipped Rauthy RustSec audit', '',
             f"Binary SHA-256: `{summary['binary_sha256']}`.",
             f"Advisory database: `{summary['database_commit']}`.",
             'Our-fixable shipped advisories block; exact upstream-only crates are reported.',
             'No-patch and upstream build-only/unselected advisories are report-only. No ignore lists.', '']
    for row in summary['findings']:
        patched = ', '.join(row['patched']) or 'none'
        lines.append(f"- **{row['decision']}** {row['id']}: {row['name']} {row['version']} "
                     f"({row['kind']}; {row['reason']}; patched: {patched}). {row['title']}")
    if not summary['findings']:
        lines.append('No RustSec advisories found.')
    return '\n'.join(lines) + '\n'


def audit(tool, lock, database, output):
    command = [str(tool), 'audit', '--file', str(lock), '--db', str(database),
               '--no-fetch', '--no-yanked', '--deny', 'warnings', '--json']
    result = subprocess.run(command, text=True, capture_output=True, cwd=output.parent)
    output.write_text(result.stdout, encoding='utf-8')
    output.with_suffix('.stderr.txt').write_text(result.stderr, encoding='utf-8')
    report = json.loads(result.stdout)
    rows = findings(report)
    if result.returncode not in (0, 1) or bool(rows) != (result.returncode == 1):
        raise ValueError('cargo-audit status/report disagreement or execution error')
    return report


def scan(architecture, output):
    output.mkdir(parents=True, exist_ok=True)
    output = output.resolve()
    lock = json.loads((ROOT / f'artifacts/locks/{architecture}.json').read_text())
    with tarfile.open(ROOT / '.artifact-bundle/source.tar.gz') as archive:
        data = archive.extractfile('rauthy-' + lock['upstream']['commit'] + '/Cargo.lock').read()
    if hashlib.sha256(data).hexdigest() != lock['upstream']['lockfiles']['Cargo.lock']:
        raise ValueError('Upstream Cargo.lock digest mismatch')
    (output / 'full.Cargo.lock').write_bytes(data)
    metadata = inventory((output / 'rauthy').read_bytes())
    write_json(output / 'cargo-auditable.json', metadata)
    selected = shipped_packages(metadata, tomllib.loads(data.decode()))
    write_lock(output / 'shipped.Cargo.lock', selected)
    tool_pin = lock['downloads']['cargo-auditable']
    with tarfile.open(ROOT / '.artifact-bundle' / tool_pin['filename']) as archive:
        tool_data = archive.extractfile('cargo-auditable-' + lock['toolchains']['cargo_auditable'] + '/Cargo.lock').read()
    if hashlib.sha256(tool_data).hexdigest() != tool_pin['cargo_lock_sha256']:
        raise ValueError('Build tooling Cargo.lock digest mismatch')
    tool_data = (ROOT / '.artifact-bundle/cargo-auditable.Cargo.lock').read_bytes()
    if hashlib.sha256(tool_data).hexdigest() != tool_pin['build_cargo_lock_sha256']:
        raise ValueError('Owned build tooling Cargo.lock digest mismatch')
    (output / 'tooling.Cargo.lock').write_bytes(tool_data)
    tool_lock = json.loads((ROOT / 'artifacts/cargo-audit.lock.json').read_text())
    pin = tool_lock['archives'][architecture]
    with tempfile.TemporaryDirectory(prefix='rauthy-rustsec-') as temp:
        temp = Path(temp)
        if not pin['url'].startswith('https://github.com/rustsec/rustsec/releases/download/'):
            raise ValueError('Expected official HTTPS release URL')
        with urllib.request.urlopen(pin['url'], timeout=120) as response:
            archive_data = response.read()
        if hashlib.sha256(archive_data).hexdigest() != pin['sha256']:
            raise ValueError('cargo-audit archive digest mismatch')
        (temp / 'tool.tgz').write_bytes(archive_data)
        with tarfile.open(temp / 'tool.tgz') as archive:
            member, = [m for m in archive.getmembers() if m.isfile() and m.name.endswith('/cargo-audit')]
            tool = temp / 'cargo-audit'
            tool.write_bytes(archive.extractfile(member).read())
            tool.chmod(0o755)
        version = subprocess.check_output([str(tool), '--version'], text=True).strip()
        if version != 'cargo-audit ' + tool_lock['version']:
            raise ValueError('Unexpected cargo-audit version')
        database = temp / 'advisory-db'
        subprocess.run(['git', 'clone', '--depth', '1', 'https://github.com/RustSec/advisory-db.git',
                        str(database)], check=True)
        commit = subprocess.check_output(['git', '-C', str(database), 'rev-parse', 'HEAD'], text=True).strip()
        full = audit(tool, output / 'full.Cargo.lock', database, output / 'full.json')
        runtime = audit(tool, output / 'shipped.Cargo.lock', database, output / 'shipped.json')
        rows = classify(full, selected, upstream=selected)
        expected = [r for r in rows if r['shipped']]
        if expected != classify(runtime, selected, upstream=selected):
            raise ValueError('Full-lock and shipped audit disagree')
        tooling = audit(tool, output / 'tooling.Cargo.lock', database, output / 'tooling.json')
        rows.extend(tooling_findings(tooling))
    summary = dict(architecture=architecture, binary_sha256=hashlib.sha256((output / 'rauthy').read_bytes()).hexdigest(),
                   cargo_lock_sha256=hashlib.sha256(data).hexdigest(), upstream_commit=lock['upstream']['commit'],
                   tool_version=version, tool_archive_sha256=pin['sha256'], database_commit=commit,
                   shipped_package_count=len(selected), findings=rows,
                   upstream_paths=dependency_paths(metadata), tooling_lock_sha256=hashlib.sha256(tool_data).hexdigest())
    write_json(output / 'summary.json', summary)
    (output / 'upstream.md').write_text(upstream_markdown(summary), encoding='utf-8')
    (output / 'summary.md').write_text(markdown(summary), encoding='utf-8')
    print(markdown(summary))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('scan', 'gate'))
    parser.add_argument('architecture', choices=('amd64', 'arm64'))
    args = parser.parse_args()
    output = ROOT / f'rustsec-{args.architecture}'
    if args.mode == 'scan':
        scan(args.architecture, output)
        return 0  # The separate mandatory gate runs after runtime/scanner evidence collection.
    summary = json.loads((output / 'summary.json').read_text())
    if summary['architecture'] != args.architecture or not summary['shipped_package_count']:
        raise ValueError('Missing/wrong audit coverage')
    pin = json.loads((ROOT / f'artifacts/locks/{args.architecture}.json').read_text())
    if summary['tooling_lock_sha256'] != pin['downloads']['cargo-auditable']['build_cargo_lock_sha256']:
        raise ValueError('Tooling audit does not match the chosen build lock')
    check_committed_report(summary)
    return int(any(r['decision'] == 'BLOCK' for r in summary['findings']))


if __name__ == '__main__':
    raise SystemExit(main())
