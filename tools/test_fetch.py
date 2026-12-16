#!/usr/bin/env python3
"""Offline tests for capture names, archive grouping, and fetch results.

    python tools/test_fetch.py
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import verify  # noqa: E402


class Names(unittest.TestCase):
    def test_mirror_layouts(self):
        for url in ('http://voxel.dl.sourceforge.net/project/bitcoin/Bitcoin/bitcoin-0.1.5.rar/bitcoin-0.1.5.rar',
                    'http://heanet.dl.sourceforge.net/sourceforge/bitcoin/bitcoin-0.1.5.rar',
                    'http://downloads.sourceforge.net/bitcoin/bitcoin-0.1.5.rar?use_mirror=voxel',
                    'http://sourceforge.net/projects/bitcoin/files/Bitcoin/bitcoin-0.1.5.rar/download',
                    'http://dl.sourceforge.net/sourceforge/bitcoin/bitcoin%2D0.1.5.rar'):
            self.assertEqual(fetch.rar_names_in(url), ['bitcoin-0.1.5.rar'], url)

    def test_control_query_string_is_not_a_name(self):
        self.assertEqual(fetch.rar_names_in('http://x/download.php?file=bitcoin-0.1.5.rar'), [])


class Groups(unittest.TestCase):
    def test_same_bytes_under_two_names_form_one_group(self):
        groups = fetch.group_rows(verify.read_record(verify.load_pins()))
        names = sorted(sorted(r['file'] for r in rows) for rows in groups.values())
        self.assertEqual(names, [['bitcoin-0.1.0.rar', 'bitcoin-0.1.3.rar'], ['bitcoin-0.1.2.rar'], ['bitcoin-0.1.5.rar']])

    def test_non_release_rows_are_left_out(self):
        groups = fetch.group_rows(verify.read_record(verify.load_pins()))
        self.assertNotIn('bitcoin.pdf', {r['file'] for rows in groups.values() for r in rows})


class FetchResults(unittest.TestCase):
    def run_fetch(self, only, cdx_error=None):
        pins = dict(verify.load_pins(), archive_sources=[], wayback_mirror_hosts=[],
                    wayback_other_prefixes=['example.test/bitcoin/'])
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as artifacts, contextlib.ExitStack() as stack:
            argv = ['fetch.py', '--artifacts', artifacts, '--only', only]
            stack.enter_context(patch.object(sys, 'argv', argv))
            stack.enter_context(patch.object(verify, 'load_pins', return_value=pins))
            stack.enter_context(patch.object(fetch, '_wayback', {'complete': True, 'captures': None}))
            stack.enter_context(patch.object(fetch.time, 'sleep'))
            get = stack.enter_context(patch.object(
                fetch, 'get', return_value=(b'[]', 'application/json'), side_effect=cdx_error,
            ))
            stack.enter_context(contextlib.redirect_stdout(stdout))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            try:
                status = fetch.main()
            except SystemExit as error:
                status = error.code
        return status, stdout.getvalue(), stderr.getvalue(), get.call_count

    def test_cdx_http_errors_leave_the_search_incomplete(self):
        for status in (403, 429):
            with self.subTest(http_status=status):
                error = HTTPError('https://example.test/cdx', status, 'test response', {}, None)
                result, stdout, _, calls = self.run_fetch('bitcoin-0.1.5.rar', error)
                self.assertEqual(result, 2, stdout)
                self.assertIn('the search was incomplete', stdout)
                self.assertEqual(calls, 1)

    def test_cdx_empty_response_completes_the_search(self):
        status, stdout, _, calls = self.run_fetch('bitcoin-0.1.5.rar')
        self.assertEqual(status, 1, stdout)
        self.assertIn('not held: bitcoin-0.1.5.rar', stdout)
        self.assertNotIn('the search was incomplete', stdout)
        self.assertEqual(calls, 1)

    def test_only_rejects_an_unknown_release_archive(self):
        for only in ('bitcoin-0.1.5.rra', ''):
            with self.subTest(only=only):
                status, _, stderr, calls = self.run_fetch(only)
                self.assertEqual(status, 2, stderr)
                self.assertIn('--only', stderr)
                self.assertIn(repr(only), stderr)
                self.assertEqual(calls, 0)

    def test_only_keeps_both_names_of_the_selected_archive(self):
        with patch.object(fetch, 'fetch_group', return_value=True) as fetch_group:
            status, _, _, _ = self.run_fetch('bitcoin-0.1.3.rar')
        self.assertEqual(status, 0)
        fetch_group.assert_called_once()
        rows = fetch_group.call_args.args[0]
        self.assertEqual(sorted(row['file'] for row in rows), ['bitcoin-0.1.0.rar', 'bitcoin-0.1.3.rar'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
