#!/usr/bin/env python3
"""Offline tests for staging the three original node binaries."""
import contextlib
import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import stage


class StageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / 'node'
        self.files = {name: name.encode() for name in stage.BINARIES}
        self.pins = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}

    def run_stage(self, **extract_result):
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(sys, 'argv', ['stage.py', str(self.output)]))
            stack.enter_context(patch.object(stage, 'pins', return_value=self.pins))
            stack.enter_context(patch.object(stage.verify, 'find_7z', return_value='test-7z'))
            stack.enter_context(patch.object(stage.verify, 'extract', **extract_result))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stage.main()

    def test_extraction_failure_leaves_the_destination_available_for_retry(self):
        with self.assertRaisesRegex(RuntimeError, 'extraction failed'):
            self.run_stage(side_effect=RuntimeError('extraction failed'))
        self.assertEqual(list(self.root.iterdir()), [])

        self.run_stage(return_value=self.files)

        self.assertEqual({file.name: file.read_bytes() for file in self.output.iterdir()}, self.files)
        self.assertEqual(list(self.root.iterdir()), [self.output])

    def test_a_bad_or_missing_binary_leaves_no_partial_destination(self):
        last_binary = stage.BINARIES[-1]
        bad = {**self.files, last_binary: b'different bytes'}
        missing = {name: data for name, data in self.files.items() if name != last_binary}
        for files, message in [(bad, 'does not match the manifest'), (missing, 'missing from the archive')]:
            with self.subTest(message=message):
                with self.assertRaisesRegex(SystemExit, message):
                    self.run_stage(return_value=files)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_destination_is_left_alone(self):
        self.output.mkdir()
        marker = self.output / 'keep.txt'
        marker.write_bytes(b'keep me')
        with self.assertRaisesRegex(SystemExit, 'already exists'):
            self.run_stage(return_value=self.files)
        self.assertEqual(list(self.output.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b'keep me')


if __name__ == '__main__':
    unittest.main()
