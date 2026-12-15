#!/usr/bin/env python3
"""Maintain one scheduled report-only RustSec issue; comment only on set/remediation changes."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zlib

TITLE = 'RustSec report-only advisories (scheduled tracking)'
MARKER = re.compile(r'<!-- rustsec-state ([A-Za-z0-9+/=]+) -->')


def gh(*args):
    return subprocess.check_output(['gh', *args], text=True)


def key(row):
    return (row['architecture'], row['id'], row['name'], row['version'])


def state(reports):
    if sorted(r['architecture'] for r in reports) != ['amd64', 'arm64']:
        raise ValueError('Both native audit reports are required')
    rows = []
    for report in reports:
        for row in report['findings']:
            if row['decision'] == 'REPORT':
                rows.append(dict(architecture=report['architecture'], id=row['id'], name=row['name'],
                                 version=row['version'], patched=row['patched'], shipped=row['shipped'],
                                 guidance=hashlib.sha256(json.dumps([row['title'], row['description'],
                                                                    row['url']]).encode()).hexdigest()))
    return sorted(rows, key=key)


def latest(texts):
    matches = [m for text in texts for m in MARKER.findall(text or '')]
    return json.loads(zlib.decompress(base64.b64decode(matches[-1]))) if matches else None


def changes(previous, reports):
    current = {key(dict(row, architecture=report['architecture'])): row
               for report in reports for row in report['findings']}
    flags = []
    for old in previous or []:
        row = current.get(key(old))
        if row is None:
            flags.append(f"{old['id']} {old['name']}: no longer reported; review resolution/removal.")
        elif not old['patched'] and row['patched']:
            flags.append(f"FIX AVAILABLE: {old['id']} {old['name']}: {', '.join(row['patched'])}"
                         + ('; now BLOCKING.' if row['decision'] == 'BLOCK' else '; remains report-only under upstream/build-only policy.'))
        elif old['guidance'] != hashlib.sha256(json.dumps([row['title'], row['description'], row['url']]).encode()).hexdigest():
            flags.append(f"REMEDIATION CHANGED: {old['id']} {old['name']}; review advisory for fix/replacement guidance.")
    return sorted(set(flags))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--assignee', required=True)
    parser.add_argument('--run-url', required=True)
    parser.add_argument('--reports', required=True, type=Path)
    args = parser.parse_args()
    reports = []
    for arch in ('amd64', 'arm64'):
        path, = args.reports.glob(f'rustsec-{arch}-*/summary.json')
        reports.append(json.loads(path.read_text()))
    current = state(reports)
    issues = json.loads(gh('issue', 'list', '--repo', args.repo, '--state', 'all', '--limit', '100',
                           '--search', f'"{TITLE}" in:title', '--json', 'number,title,state'))
    matching = [i for i in issues if i['title'] == TITLE]
    if len(matching) > 1:
        raise ValueError('Multiple tracking issues; refusing to create/update duplicates')
    issue = matching[0] if matching else None
    previous = None
    if issue:
        # Paginate comments explicitly: the latest state must not fall outside a CLI default page.
        view = json.loads(gh('api', f"repos/{args.repo}/issues/{issue['number']}"))
        pages = json.loads(gh('api', '--paginate', '--slurp',
                              f"repos/{args.repo}/issues/{issue['number']}/comments?per_page=100"))
        previous = latest([view['body']] + [c['body'] for page in pages for c in page])
    if previous == current:
        print('RustSec report-only set unchanged; no comment')
        if issue and current:
            gh('issue', 'edit', str(issue['number']), '--repo', args.repo, '--add-assignee', args.assignee)
            if issue['state'] == 'CLOSED' and current:
                gh('issue', 'reopen', str(issue['number']), '--repo', args.repo)
        elif issue and issue['state'] == 'OPEN':
            gh('issue', 'close', str(issue['number']), '--repo', args.repo)
        return
    # Avoid creating an empty issue on the first clean run. Existing issues record resolution.
    if issue is None and not current:
        print('No report-only findings; no tracking issue needed')
        return
    flags = changes(previous, reports)
    lines = ['Report-only RustSec advisories: exact upstream-only shipped crates, no-patch findings,',
             'and build-only/unselected upstream crates. Our-fixable advisories block CI.',
             'Changes to RustSec remediation text flag possible replacements for review.', '', *flags, '']
    for report in reports:
        lines.append(f"### {report['architecture']} — DB `{report['database_commit']}`")
        for row in report['findings']:
            if row['decision'] == 'REPORT':
                lines.append(f"- {row['id']} {row['name']} {row['version']}: {row['reason']}; "
                             f"patched: {', '.join(row['patched']) or 'none'}. {row['title']} "
                             f"https://rustsec.org/advisories/{row['id']}.html")
    body = '\n'.join(lines)[:45000] + f'\n\nFull evidence: {args.run_url}\n'
    encoded = base64.b64encode(zlib.compress(json.dumps(current, sort_keys=True).encode())).decode()
    body += f'\n<!-- rustsec-state {encoded} -->\n'
    if len(body) > 65000:
        raise ValueError('Tracking state exceeds GitHub issue limit')
    if issue:
        if issue['state'] == 'CLOSED' and current:
            gh('issue', 'reopen', str(issue['number']), '--repo', args.repo)
        gh('issue', 'comment', str(issue['number']), '--repo', args.repo, '--body', body)
        if current:
            gh('issue', 'edit', str(issue['number']), '--repo', args.repo, '--add-assignee', args.assignee)
        elif issue['state'] == 'OPEN':
            gh('issue', 'close', str(issue['number']), '--repo', args.repo)
    else:
        gh('issue', 'create', '--repo', args.repo, '--title', TITLE, '--body', body, '--assignee', args.assignee)


if __name__ == '__main__':
    main()
