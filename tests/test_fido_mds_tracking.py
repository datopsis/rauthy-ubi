"""Tracking issues are deduplicated and mutations follow successful verification."""
import importlib.util
import json
import os
import tempfile
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path('scripts').resolve()))
SPEC = importlib.util.spec_from_file_location('tracking', Path('scripts/fido-mds-tracking.py'))
TRACK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRACK)

REPORT = {'previous_serial': 301, 'feed': {'blob_number': 302, 'sha256': 'a' * 64}, 'verification': 'verified', 'patch': 'diff\n'}


class TrackingTests(unittest.TestCase):
    def issue(self, state='open'):
        return {'number': 7, 'title': TRACK.TITLE, 'body': TRACK.MARKER,
                'state': state, 'assignees': [{'login': 'joey-huckabee'}]}

    def test_unchanged_does_not_comment(self):
        with mock.patch.object(TRACK, 'gh', return_value='[[]]') as gh:
            TRACK.track('owner/repo', dict(REPORT, patch=''))
        self.assertEqual(gh.call_count, 1)

    def test_changed_once_then_unchanged(self):
        issue = self.issue()
        bodies = []

        def github(*args):
            if args[0] == 'api':
                return '[[]]' if '/comments?' in args[-1] else json.dumps([[issue]])
            if args[:2] == ('issue', 'edit'):
                bodies.append(Path(args[-1]).read_text())
            return ''

        with mock.patch.object(TRACK, 'gh', side_effect=github) as gh:
            TRACK.track('owner/repo', REPORT)
            self.assertEqual(sum(c.args[:2] == ('issue', 'comment') for c in gh.call_args_list), 1)
            issue['body'] = bodies[-1]
            gh.reset_mock()
            TRACK.track('owner/repo', dict(REPORT, verified_at='different'))
            self.assertEqual(gh.call_count, 1)

    def test_back_to_locked_closes(self):
        with mock.patch.object(TRACK, 'gh', side_effect=[json.dumps([[self.issue()]]), '[[]]', '', '', '']) as gh:
            TRACK.track('owner/repo', dict(REPORT, patch=''))
        self.assertEqual(gh.call_args.args[:2], ('issue', 'close'))

    def test_new_serial_creates_assigned_issue(self):
        with mock.patch.object(TRACK, 'gh', side_effect=['[[]]', 'https://github.com/owner/repo/issues/7', '[[]]', '', '']) as gh:
            TRACK.track('owner/repo', REPORT)
        self.assertIn('--assignee', gh.call_args_list[1].args)

    def test_closed_issue_reopens(self):
        with mock.patch.object(TRACK, 'gh', side_effect=[json.dumps([[self.issue('closed')]]), '', '[[]]', '', '']) as gh:
            TRACK.track('owner/repo', REPORT)
        self.assertEqual(gh.call_args_list[1].args[:2], ('issue', 'reopen'))

    def test_mocked_feed_end_to_end(self):
        def verify(command, **kwargs):
            self.assertEqual(command[2], 'report')
            self.assertIn('--fetch-crls', command)
            self.assertEqual(Path(command[command.index('--blob') + 1]).read_bytes(), b'mocked feed')
            Path(command[-1]).write_text(json.dumps(REPORT))

        original = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                with mock.patch.dict(os.environ, {'GITHUB_OUTPUT': str(Path(tmp) / 'outputs')}), \
                        mock.patch.object(sys, 'argv', ['tracking', '--repo', 'owner/repo']), \
                        mock.patch.object(TRACK.fido_mds, 'download', return_value=b'mocked feed'), \
                        mock.patch.object(TRACK.subprocess, 'run', side_effect=verify), \
                        mock.patch.object(TRACK, 'track') as track:
                    TRACK.main()
                track.assert_called_once_with('owner/repo', REPORT, 'joey-huckabee')
                self.assertEqual(Path('.fido-mds-cache/fido-mds.jwt').read_bytes(), b'mocked feed')
                self.assertEqual(Path('outputs').read_text(), 'cache_key=fido-mds-' + 'a' * 64 + '\n')
            finally:
                os.chdir(original)

    def test_duplicate_tracking_issues_fail_closed(self):
        issue = {'number': 7, 'title': TRACK.TITLE, 'body': TRACK.MARKER, 'state': 'open'}
        with mock.patch.object(TRACK, 'gh', return_value=json.dumps([[issue, issue]])) as gh:
            with self.assertRaises(ValueError):
                TRACK.track('owner/repo', REPORT)
        self.assertEqual(gh.call_count, 1)

    def test_failed_verifier_cannot_mutate_issue(self):
        with mock.patch.object(sys, 'argv', ['tracking', '--repo', 'owner/repo']), \
                mock.patch.object(TRACK.fido_mds, 'download', return_value=b'mocked feed'), \
                mock.patch.object(TRACK.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'verify')), \
                mock.patch.object(TRACK, 'track') as track:
            with self.assertRaises(subprocess.CalledProcessError):
                TRACK.main()
        track.assert_not_called()
