#!/usr/bin/env python3
"""Verify the live feed, then update one tracking issue only for a newer serial."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile

import fido_mds

TITLE = 'FIDO MDS verified feed refresh (scheduled tracking)'
MARKER = '<!-- fido-mds-refresh -->'


def gh(*args):
    return subprocess.run(['gh', *args], check=True, capture_output=True, text=True).stdout


def track(repo, report, assignee='joey-huckabee'):
    # Exclude observation time and CRL renewal from the notification state.
    state = {'feed': report['feed'], 'patch': report['patch']}
    fingerprint = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    pages = json.loads(gh('api', '--paginate', '--slurp', f'repos/{repo}/issues?state=all&per_page=100'))
    matches = [issue for page in pages for issue in page
               if 'pull_request' not in issue and issue['title'] == TITLE and MARKER in (issue['body'] or '')]
    if len(matches) > 1:
        raise ValueError('multiple tracking issues; resolve duplicates before refreshing')
    issue = matches[0] if matches else None
    drift = bool(report['patch'])
    if issue is None and not drift:
        return
    if issue and (type(issue.get('number')) is not int or issue['number'] <= 0):
        raise ValueError('invalid tracking issue number')
    previous = re.search(r'<!-- fido-state:([0-9a-f]{64}):(\d+) -->', issue['body'] or '') if issue else None
    changed = previous is None or previous[1] != fingerprint
    sequence = int(previous[2]) if previous else 0
    sequence += int(changed)
    checkpoint = f'<!-- fido-state:{fingerprint}:{sequence} -->'
    body = (f'{MARKER}\n{checkpoint}\n'
            + ('Verified FIDO MDS feed differs from lock.' if drift else 'FIDO MDS feed matches lock; resolved.')
            + '\n\n' + report['verification'] + '\n\n```json\n'
            + json.dumps(state, indent=2) + '\n```\n\nNo lock was written. Reverify before applying.\n')
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / 'body.md'
        file.write_text(body)
        if issue is None:
            # Establish checkpoint only after the comment succeeds.
            file.write_text(MARKER)
            url = gh('issue', 'create', '--repo', repo, '--title', TITLE,
                     '--assignee', assignee, '--body-file', str(file)).strip()
            number = url.rsplit('/', 1)[-1]
            if not number.isdigit() or int(number) <= 0:
                raise ValueError('invalid created issue URL')
        else:
            number = str(issue['number'])
            if drift and not any(a['login'] == assignee for a in issue.get('assignees', [])):
                gh('issue', 'edit', number, '--repo', repo, '--add-assignee', assignee)
            if drift and issue['state'] == 'closed':
                gh('issue', 'reopen', number, '--repo', repo)
        if changed:
            token = f'<!-- fido-comment:{fingerprint}:{sequence} -->'
            comments = json.loads(gh('api', '--paginate', '--slurp',
                                     f'repos/{repo}/issues/{number}/comments?per_page=100'))
            if not any(token in c['body'] for page in comments for c in page):
                file.write_text(('Verified FIDO MDS drift changed.' if drift else 'FIDO MDS drift resolved.')
                                + '\n\n' + token)
                gh('issue', 'comment', number, '--repo', repo, '--body-file', str(file))
            file.write_text(body)
            gh('issue', 'edit', number, '--repo', repo, '--body-file', str(file))
        if not drift and issue and issue['state'] == 'open':
            gh('issue', 'close', number, '--repo', repo, '--reason', 'completed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--assignee', default='joey-huckabee')
    args = parser.parse_args()
    # A subprocess runs the very same verifier as acquisition. No issue mutation
    # happens unless the complete verification and cross-architecture comparison succeed.
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / 'report.json'
        blob = Path(tmp) / 'feed.jwt'
        pinned = json.loads((fido_mds.REPO / 'artifacts/locks/amd64.json').read_text())['downloads']['fido-mds']
        blob.write_bytes(fido_mds.download(pinned['url']))
        subprocess.run(['python3', str(Path(__file__).with_name('fido_mds.py')), 'report',
                        '--blob', str(blob), '--crl-dir', str(Path(tmp) / 'crls'), '--fetch-crls', '--output', str(report)], check=True)
        result = json.loads(report.read_text())
        cache = Path('.fido-mds-cache/fido-mds.jwt')
        cache.parent.mkdir(exist_ok=True)
        cache.write_bytes(blob.read_bytes())
        if os.environ.get('GITHUB_OUTPUT'):
            with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
                output.write(f"cache_key=fido-mds-{result['feed']['sha256']}\n")
        track(args.repo, result, args.assignee)


if __name__ == '__main__':
    main()
