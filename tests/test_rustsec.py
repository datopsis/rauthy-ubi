import base64
import importlib.util
import json
from pathlib import Path
import struct
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rustsec = load('rustsec', 'rustsec.py')
tracking = load('tracking', 'rustsec-tracking.py')


def finding(patched, name='runtime', informational=None):
    return {'advisory': {'id': 'RUSTSEC-2099-0001', 'title': 'Synthetic advisory',
                         'description': 'Synthetic remediation', 'url': None,
                         'informational': informational},
            'package': {'name': name, 'version': '1.0.0', 'source': 'registry+https://example.test'},
            'versions': {'patched': patched, 'unaffected': []}}


def report(row, warning=False):
    return {'vulnerabilities': {'list': [] if warning else [row]},
            'warnings': {'unmaintained': [row]} if warning else {}}


def elf(metadata):
    data = bytearray(64)
    data[:6] = b'\x7fELF\x02\x01'
    names = b'\0.shstrtab\0.dep-v0\0'
    compressed = zlib.compress(json.dumps(metadata).encode())
    data += names + compressed
    offset = len(data)
    struct.pack_into('<Q', data, 40, offset)
    struct.pack_into('<HHH', data, 58, 64, 3, 1)
    data += bytes(64)
    data += struct.pack('<IIQQQQIIQQ', 1, 3, 0, 0, 64, len(names), 0, 0, 1, 0)
    data += struct.pack('<IIQQQQIIQQ', 11, 1, 0, 0, 64 + len(names), len(compressed), 0, 0, 1, 0)
    return bytes(data)


class PolicyTests(unittest.TestCase):
    selected = [{'name': 'runtime', 'version': '1.0.0', 'source': 'registry+https://example.test'}]

    def test_fixable_blocks_all_types_without_severity_filter(self):
        for kind in (None, 'unsound', 'unmaintained', 'notice'):
            with self.subTest(kind=kind):
                rows = rustsec.classify(report(finding(['>=2.0'], informational=kind), warning=bool(kind)), self.selected)
                self.assertEqual(rows[0]['decision'], 'BLOCK')

    def test_no_patch_is_report_only_including_vulnerabilities(self):
        for kind in (None, 'unmaintained'):
            rows = rustsec.classify(report(finding([], informational=kind), warning=bool(kind)), self.selected)
            self.assertEqual(rows[0]['decision'], 'REPORT')
            self.assertTrue(rows[0]['shipped'])

    def test_build_only_and_unselected_report_even_if_fixable(self):
        for name in ('build-script', 'unselected-feature'):
            rows = rustsec.classify(report(finding(['>=2.0'], name=name)), self.selected)
            self.assertEqual(rows[0]['decision'], 'REPORT')
            self.assertFalse(rows[0]['shipped'])

    def test_missing_or_malformed_patch_data_fails_closed(self):
        for patched in (None, '>=2', [None], ['']):
            with self.assertRaises(ValueError):
                rustsec.classify(report(finding(patched)), self.selected)
        row = finding([])
        del row['versions']
        with self.assertRaises(KeyError):
            rustsec.classify(report(row), self.selected)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.metadata = {'format': 2, 'packages': [
            {'name': 'rauthy', 'version': '1.0.0', 'source': 'local', 'root': True},
            {'name': 'runtime', 'version': '1.0.0', 'source': 'crates.io'},
            {'name': 'macro', 'version': '1.0.0', 'source': 'registry', 'kind': 'build'}]}
        self.lock = {'package': [dict(p, source='registry+https://example.test') if p['name'] != 'rauthy'
                                 else {'name': 'rauthy', 'version': '1.0.0'} for p in self.metadata['packages']]}

    def test_reads_embedded_data_and_excludes_build_kind(self):
        metadata = rustsec.inventory(elf(self.metadata))
        selected = rustsec.shipped_packages(metadata, self.lock)
        self.assertEqual([p['name'] for p in selected], ['rauthy', 'runtime'])

    def test_missing_or_old_inventory_rejected_no_heuristic_fallback(self):
        with self.assertRaises(ValueError):
            rustsec.inventory(b'not an ELF')
        self.metadata['format'] = 0
        with self.assertRaises(ValueError):
            rustsec.inventory(elf(self.metadata))

    def test_truncated_elf_fails_closed(self):
        with self.assertRaises(ValueError):
            rustsec.inventory(elf(self.metadata)[:-1])

    def test_lock_missing_ambiguous_or_wrong_source_rejected(self):
        for packages in (self.lock['package'][:-1], self.lock['package'] * 2,
                         [dict(p, source='git+https://example.test') for p in self.lock['package']]):
            with self.assertRaises(ValueError):
                rustsec.shipped_packages(self.metadata, {'package': packages})


class TrackingTests(unittest.TestCase):
    def reports(self, patched=(), description='Synthetic remediation'):
        row = finding(list(patched))
        row['advisory']['description'] = description
        return [dict(architecture=arch, findings=rustsec.classify(report(row), PolicyTests.selected))
                for arch in ('amd64', 'arm64')]

    def test_identical_set_ignores_run_and_database_metadata(self):
        reports = self.reports()
        previous = tracking.state(reports)
        for r in reports:
            r['database_commit'] = 'new database revision'
        self.assertEqual(previous, tracking.state(reports))
        encoded = base64.b64encode(zlib.compress(json.dumps(previous).encode())).decode()
        self.assertEqual(tracking.latest(['', f'<!-- rustsec-state {encoded} -->']), previous)
        self.assertEqual(tracking.changes(previous, reports), [])

    def test_fix_promotes_to_block_and_flags_tracking_transition(self):
        previous = tracking.state(self.reports())
        current = self.reports(['>=2'])
        self.assertNotEqual(previous, tracking.state(current))
        self.assertTrue(any('FIX AVAILABLE' in flag and 'BLOCKING' in flag
                            for flag in tracking.changes(previous, current)))

    def test_replacement_guidance_change_is_flagged(self):
        previous = tracking.state(self.reports())
        current = self.reports(description='Replace with maintained alternative')
        self.assertNotEqual(previous, tracking.state(current))
        self.assertTrue(any('REMEDIATION CHANGED' in flag for flag in tracking.changes(previous, current)))

    def test_missing_architecture_is_not_a_clean_tracking_result(self):
        with self.assertRaises(ValueError):
            tracking.state(self.reports()[:1])

class UpstreamPolicyTests(unittest.TestCase):
    def test_only_verified_upstream_fixable_findings_are_reported(self):
        selected = PolicyTests.selected
        raw = report(finding(['>=2']))
        self.assertEqual(rustsec.classify(raw, selected)[0]['decision'], 'BLOCK')
        row, = rustsec.classify(raw, selected, upstream=selected)
        self.assertEqual(row['decision'], 'REPORT')
        self.assertTrue(row['upstream_only'])
        # Same crate name with a chosen version/source cannot inherit ownership.
        for upstream in ([dict(selected[0], version='2.0')], [dict(selected[0], source='git+https://example.test')]):
            self.assertEqual(rustsec.classify(raw, selected, upstream)[0]['decision'], 'BLOCK')

    def test_report_and_badge_drift_fail_including_resolution(self):
        import tempfile
        row, = rustsec.classify(report(finding(['>=2'])), PolicyTests.selected, PolicyTests.selected)
        summary = dict(findings=[row], upstream_commit='test', cargo_lock_sha256='test',
                       upstream_paths={'runtime 1.0.0': 'rauthy 1.0.0 → runtime 1.0.0'})
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / 'report.md'
            readme = Path(directory) / 'README.md'
            report_path.write_text(rustsec.upstream_markdown(summary))
            readme.write_text('[![upstream advisories: 1](https://img.shields.io/badge/upstream_advisories-1-orange)](docs/RUSTSEC-UPSTREAM.md)')
            rustsec.check_committed_report(summary, report_path, readme)
            readme.write_text('stale badge')
            with self.assertRaises(ValueError):
                rustsec.check_committed_report(summary, report_path, readme)
            summary['findings'] = []
            with self.assertRaises(ValueError):
                rustsec.check_committed_report(summary, report_path, readme)

    def test_dependency_path_missing_or_invalid_blocks(self):
        meta = {'packages': [{'name': 'rauthy', 'version': '1', 'root': True, 'dependencies': [99]}]}
        with self.assertRaises(ValueError):
            rustsec.dependency_paths(meta)


class OwnedToolingTests(unittest.TestCase):
    def test_all_fixable_tooling_types_block_even_when_not_shipped(self):
        for kind in (None, 'unsound', 'unmaintained'):
            row, = rustsec.tooling_findings(report(finding(['>=2'], informational=kind), warning=bool(kind)))
            self.assertEqual(row['decision'], 'BLOCK')
            self.assertFalse(row['shipped'])
            self.assertFalse(row['upstream_only'])
        row, = rustsec.tooling_findings(report(finding([])))
        self.assertEqual(row['decision'], 'REPORT')


class TrackingLifecycleTests(unittest.TestCase):
    def publish(self, reports, previous, issue_state='OPEN'):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for r in reports:
                r = dict(r, database_commit='test-db')
                output = directory / f"rustsec-{r['architecture']}-test"
                output.mkdir()
                (output / 'summary.json').write_text(json.dumps(r))
            encoded = base64.b64encode(zlib.compress(json.dumps(previous).encode())).decode()
            marker = f'<!-- rustsec-state {encoded} -->'
            calls = []

            def gh(*args):
                calls.append(args)
                if args[:2] == ('issue', 'list'):
                    return json.dumps([dict(number=1, title=tracking.TITLE, state=issue_state)])
                if args == ('api', 'repos/test/repo/issues/1'):
                    return json.dumps(dict(body=marker))
                if args[:3] == ('api', '--paginate', '--slurp'):
                    return '[[]]'
                return ''

            argv = ['tracking', '--repo', 'test/repo', '--assignee', 'test-owner',
                    '--run-url', 'https://example.test/run', '--reports', str(directory)]
            with patch('sys.argv', argv), patch.object(tracking, 'gh', side_effect=gh):
                tracking.main()
            return calls

    def test_unchanged_set_assigns_owner_without_comment(self):
        reports = TrackingTests().reports()
        calls = self.publish(reports, tracking.state(reports))
        self.assertFalse(any(c[:2] == ('issue', 'comment') for c in calls))
        self.assertTrue(any('--add-assignee' in c and 'test-owner' in c for c in calls))

    def test_empty_set_comments_once_and_closes_then_retries_silently(self):
        previous = tracking.state(TrackingTests().reports())
        clean = [dict(architecture=arch, findings=[]) for arch in ('amd64', 'arm64')]
        calls = self.publish(clean, previous)
        self.assertEqual(sum(c[:2] == ('issue', 'comment') for c in calls), 1)
        self.assertTrue(any(c[:2] == ('issue', 'close') for c in calls))
        calls = self.publish(clean, [])
        self.assertFalse(any(c[:2] == ('issue', 'comment') for c in calls))
        self.assertTrue(any(c[:2] == ('issue', 'close') for c in calls))

    def test_closed_issue_reopens_without_duplicate_set_comment(self):
        reports = TrackingTests().reports()
        calls = self.publish(reports, tracking.state(reports), issue_state='CLOSED')
        self.assertTrue(any(c[:2] == ('issue', 'reopen') for c in calls))
        self.assertFalse(any(c[:2] == ('issue', 'comment') for c in calls))


if __name__ == '__main__':
    unittest.main()
