#!/usr/bin/env python3
"""Tests for verify.py. Every gate has a case that must pass and controls that must fail: a check
that cannot fail proves nothing.

Runs offline from the files under release/ (no archive and no 7-Zip needed):
    python tools/test_verify.py
"""
import datetime
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify  # noqa: E402

UTC = datetime.timezone.utc


def _version_key(name):
    return tuple(int(x) for x in name.lstrip('v').split('.'))


def release_files():
    pins = verify.load_pins()
    rel = os.path.join(verify.ROOT, 'release')
    versions = sorted(os.listdir(rel), key=_version_key) if os.path.isdir(rel) else []
    if not versions:
        raise unittest.SkipTest('release/ is empty: run tools/verify.py --export first')
    return pins, verify.read_tree(os.path.join(rel, versions[-1]))


def fake_pe(when):
    """The smallest bytes pe_timestamp() reads: MZ, the PE offset at 0x3c, 'PE\\0\\0', a TimeDateStamp."""
    stamp = int(when.timestamp())
    return b'MZ' + b'\x00' * 58 + struct.pack('<I', 0x40) + b'PE\x00\x00' + b'\x00' * 4 + struct.pack('<I', stamp)


RAW = b'stand-in archive bytes'
RELEASED = datetime.datetime(2009, 1, 13, 16, 58, 39, tzinfo=UTC)


def row(file='bitcoin-0.1.3.rar', released=RELEASED, raw=RAW, md5=None):
    return {'path': '/Bitcoin/%s/%s' % (file, file), 'file': file, 'bytes': len(raw),
            'md5': md5 or hashlib.md5(raw).hexdigest(), 'released': released}


def good_files():
    pins, files = release_files()
    files = dict(files)
    files['bitcoin.exe'] = fake_pe(datetime.datetime(2009, 1, 12, 5, 20, 24, tzinfo=UTC))
    return pins, files


class Gates(unittest.TestCase):
    def gates(self, r=None, raw=RAW, files=None, pins=None):
        p, f = good_files()
        return verify.evaluate(r or row(), raw, f if files is None else files, pins or p)['gates']

    def test_positive_every_gate_passes(self):
        g = self.gates()
        self.assertEqual(set(g.values()), {'PASS'}, g)

    def test_G1_not_held(self):
        p, f = good_files()
        self.assertEqual(verify.evaluate(row(), None, None, p)['gates']['G1_bytes_match_record'], 'NOT HELD')

    def test_G1_control_wrong_md5(self):
        self.assertTrue(self.gates(r=row(md5='0' * 32))['G1_bytes_match_record'].startswith('FAIL'))

    def test_G1_control_wrong_size(self):
        r = row()
        r['bytes'] += 1
        self.assertTrue(self.gates(r=r)['G1_bytes_match_record'].startswith('FAIL'))

    def test_G2_control_label_mismatch(self):
        self.assertTrue(self.gates(r=row(file='bitcoin-0.1.5.rar'))['G2_contents_match_label'].startswith('FAIL'))

    def test_G3_control_after_version_control(self):
        late = datetime.datetime(2009, 8, 30, 3, 46, 40, tzinfo=UTC)
        g = self.gates(r=row(released=late))
        self.assertTrue(g['G3_released_before_version_control'].startswith('FAIL'))

    def test_G4_control_built_after_release(self):
        p, f = good_files()
        f['bitcoin.exe'] = fake_pe(datetime.datetime(2009, 1, 14, tzinfo=UTC))
        self.assertTrue(self.gates(files=f)['G4_binary_built_in_window'].startswith('FAIL'))

    def test_G4_control_zero_timestamp(self):
        p, f = good_files()
        f['bitcoin.exe'] = fake_pe(datetime.datetime(1970, 1, 1, tzinfo=UTC))
        self.assertTrue(self.gates(files=f)['G4_binary_built_in_window'].startswith('FAIL'))

    def test_G4_control_no_binary(self):
        p, f = good_files()
        del f['bitcoin.exe']
        self.assertTrue(self.gates(files=f)['G4_binary_built_in_window'].startswith('FAIL'))

    def test_G5_control_unclassified_file(self):
        p, f = good_files()
        f['notes.txt'] = b'hello'
        self.assertTrue(self.gates(files=f)['G5_every_file_classified'].startswith('FAIL'))

    def test_G5_control_gate_input_opts_out(self):
        """main.cpp declaring itself public domain must not slip past G5 while G6 still reads it."""
        p, f = good_files()
        f['src/main.cpp'] = f['src/main.cpp'].replace(verify.NOTICE.encode(), b'This file is public domain', 1)
        g = self.gates(files=f)
        self.assertTrue(g['G5_every_file_classified'].startswith('FAIL'), g)

    def test_G5_control_gate_input_pinned_as_third_party(self):
        """Isolates the gate-input rule: main.cpp is made a valid third-party file, so only that rule can fail G5."""
        import copy
        p, f = good_files()
        f['src/main.cpp'] = f['src/main.cpp'].replace(verify.NOTICE.encode(), b'This file is public domain', 1)
        pins = copy.deepcopy(p)
        pins['third_party_files']['src/main.cpp'] = {'sha256': [verify.sha256(f['src/main.cpp'])], 'reason': 'test'}
        self.assertEqual(verify.classify('src/main.cpp', f['src/main.cpp'], pins)[0], 'third-party')
        g = self.gates(files=f, pins=pins)
        self.assertTrue(g['G5_every_file_classified'].startswith('FAIL'), g)
        self.assertIn('src/main.cpp', g['G5_every_file_classified'])

    def test_G5_control_second_copyright_holder(self):
        p, f = good_files()
        f['src/util.h'] = f['src/util.h'].replace(b'\r\n', b'\r\n// Copyright (c) 2009 Someone Else\r\n', 1)
        self.assertTrue(self.gates(files=f)['G5_every_file_classified'].startswith('FAIL'))

    def test_G6_control_changed_nonce(self):
        p, f = good_files()
        f['src/main.cpp'] = f['src/main.cpp'].replace(b'= 2083236893;', b'= 2083236894;', 1)
        self.assertTrue(self.gates(files=f)['G6_source_rederives_block_0'].startswith('FAIL'))

    def test_extraction_failure_fails_every_later_gate(self):
        p, _ = good_files()
        g = verify.evaluate(row(), RAW, None, p, 'no RAR codec')['gates']
        self.assertEqual(g['G1_bytes_match_record'], 'PASS')
        self.assertTrue(all(v.startswith('FAIL') for k, v in g.items() if k != 'G1_bytes_match_record'))


class Genesis(unittest.TestCase):
    def test_source_rederives_mainnet_block_0(self):
        pins, files = release_files()
        g = verify.derive_genesis(files)
        self.assertTrue(g['ok'])
        self.assertEqual(g['derived_block_hash'], pins['mainnet_block_0'])
        self.assertEqual(g['derived_merkle_root'],
                         '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b')

    def _mutated(self, old, new):
        _, files = release_files()
        src = files['src/main.cpp']
        self.assertEqual(src.count(old), 1, 'the mutation target must occur exactly once')
        return verify.derive_genesis(dict(files, **{'src/main.cpp': src.replace(old, new)}))

    def test_control_changed_nonce_fails(self):
        self.assertFalse(self._mutated(b'block.nNonce   = 2083236893;', b'block.nNonce   = 2083236894;')['ok'])

    def test_control_changed_headline_fails(self):
        self.assertFalse(self._mutated(b'Chancellor on brink', b'Chancellor on edge')['ok'])

    def test_control_changed_time_fails(self):
        self.assertFalse(self._mutated(b'block.nTime    = 1231006505;', b'block.nTime    = 1231006506;')['ok'])


class Encoding(unittest.TestCase):
    def test_opcode_numbering(self):
        _, files = release_files()
        ops = verify._opcode_values(files['src/script.h'].decode('latin-1'))
        self.assertEqual(ops['OP_CHECKSIG'], 0xac)
        self.assertEqual(ops['OP_0'], 0)
        self.assertEqual(ops['OP_PUSHDATA1'], 0x4c)

    def test_bignum_vch(self):
        self.assertEqual(verify._bn_getvch(0x1d00ffff), bytes.fromhex('ffff001d'))
        self.assertEqual(verify._bn_getvch(4), b'\x04')
        self.assertEqual(verify._bn_getvch(0x80), b'\x80\x00')      # sign byte added
        self.assertEqual(verify._bn_getvch(0), b'')

    def test_naive_date_is_utc(self):
        naive = datetime.datetime(2009, 1, 13, 16, 58, 39)
        self.assertEqual(verify.utc(naive), RELEASED)


class Classification(unittest.TestCase):
    def setUp(self):
        self.pins = verify.load_pins()

    def c(self, rel, data):
        return verify.classify(rel, data, self.pins)[0]

    def test_notice_and_mit_is_work(self):
        self.assertEqual(self.c('src/x.cpp', b'// Copyright (c) 2009 Satoshi Nakamoto\n'
                                             b'// Distributed under the MIT/X11 software license, see\n'), 'work')

    def test_control_notice_without_mit_is_not_work(self):
        self.assertEqual(self.c('src/x.cpp', b'// Copyright (c) 2009 Satoshi Nakamoto\n// all rights reserved\n'),
                         'unclassified')

    def test_control_notice_deep_in_file_is_not_work(self):
        self.assertEqual(self.c('src/x.cpp', b'\n' * 10 + b'// Copyright (c) 2009 Satoshi Nakamoto\n'
                                             b'// Distributed under the MIT/X11 software license\n'), 'unclassified')

    def test_control_second_holder_is_not_work(self):
        self.assertEqual(self.c('src/x.cpp', b'// Copyright (c) 2009 Satoshi Nakamoto\n'
                                             b'// Copyright (c) 2009 Someone Else\n'
                                             b'// Distributed under the MIT/X11 software license\n'), 'unclassified')

    def test_control_joint_holder_on_the_notice_line(self):
        self.assertEqual(self.c('src/x.cpp', b'// Copyright (c) 2009 Satoshi Nakamoto and A. N. Other\n'
                                             b'// Distributed under the MIT/X11 software license\n'), 'unclassified')

    def test_control_boilerplate_words_outside_the_licence(self):
        self.assertEqual(self.c('src/x.cpp', b'// Copyright (c) 2009 Satoshi Nakamoto\n'
                                             b'// Distributed under the MIT/X11 software license\n'
                                             b'// Copyright (c) 2008 Eric Young; the above copyright notice applies\n'),
                         'unclassified')

    def test_notice_in_a_quoted_string_is_allowed(self):
        self.assertEqual(self.c('src/x.cpp', b'// Copyright (c) 2009 Satoshi Nakamoto\n'
                                             b'// Distributed under the MIT/X11 software license\n'
                                             b'label = "Copyright \xc2\xa9 2009 Satoshi Nakamoto.";\n'), 'work')

    def test_fbp(self):
        head = b'<?xml version="1.0" ?>\n<wxFormBuilder_Project>\n'
        self.assertEqual(self.c('src/ui.fbp', head + b'<p>Copyright \xc2\xa9 2009 Satoshi Nakamoto.</p>'), 'resource')
        self.assertEqual(self.c('src/ui.fbp', head + b'<p>Copyright (c) 2008 Foo</p>'), 'unclassified')

    def test_third_party_needs_the_pinned_bytes(self):
        self.assertEqual(self.c('src/sha.cpp', b'// This file is public domain\n// changed\n'), 'unclassified')

    def test_control_rc_with_code_is_not_resource(self):
        self.assertEqual(self.c('src/ui.rc', b'bitcoin ICON "rc/bitcoin.ico"\nint main() { return 0; }\n'),
                         'unclassified')

    def test_control_unknown_and_fake_binary(self):
        self.assertEqual(self.c('notes.txt', b'hello'), 'unclassified')
        self.assertEqual(self.c('fake.exe', b'MZ not a PE'), 'unclassified')

    def test_every_released_file_is_work(self):
        _, files = release_files()
        self.assertTrue(files)
        for rel, data in files.items():
            self.assertEqual(self.c(rel, data), 'work', rel)


class Record(unittest.TestCase):
    def test_record_rows(self):
        rows = {r['path']: r for r in verify.read_record(verify.load_pins())}
        r = rows['/Bitcoin/bitcoin-0.1.3.rar/bitcoin-0.1.3.rar']
        self.assertEqual((r['bytes'], r['md5']), (2127418, '9a73e0826d5c069091600ca295c6d224'))
        self.assertEqual(r['released'], RELEASED)
        r = rows['/Bitcoin/bitcoin-0.1.5.rar/bitcoin-0.1.5.rar']
        self.assertEqual((r['bytes'], r['md5']), (2139348, '8d5c12b3b52eb03dbc9ebad08ab91816'))

    def test_version_control_root_matches_pins(self):
        verify.check_version_control_root(verify.load_pins())      # raises SystemExit on any mismatch

    def test_version_sort_is_numeric(self):
        self.assertEqual(sorted(['v0.1.9', 'v0.1.10', 'v0.1.3'], key=_version_key), ['v0.1.3', 'v0.1.9', 'v0.1.10'])


class CommandLine(unittest.TestCase):
    def test_partial_json_write_preserves_the_previous_report(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / 'report.json'
            previous = b'{"previous": true}'
            report.write_bytes(previous)
            if os.name == 'posix':
                report.chmod(0o640)
            mode = report.stat().st_mode
            command = [verify.__file__, '--artifacts', directory,
                       '--7z', sys.executable, '--json', str(report)]

            def partial_dump(report_data, stream, **kwargs):
                stream.write('{"rows": [')
                raise OSError('simulated report write failure')

            with mock.patch.object(sys, 'argv', command), mock.patch('builtins.print'):
                with mock.patch.object(verify.json, 'dump', side_effect=partial_dump):
                    with self.assertRaisesRegex(OSError, 'simulated report write failure'):
                        verify.main()

                self.assertEqual(report.read_bytes(), previous)
                self.assertEqual(report.stat().st_mode, mode)
                self.assertCountEqual(report.parent.iterdir(), [report])

                self.assertEqual(verify.main(), 1)  # No archives were supplied.

            self.assertIsNone(verify.json.loads(report.read_bytes())['selected'])
            self.assertEqual(report.stat().st_mode, mode)
            self.assertCountEqual(report.parent.iterdir(), [report])

    def test_removes_work_directory_when_json_cannot_be_written(self):
        with tempfile.TemporaryDirectory() as directory:
            report = os.path.join(directory, 'missing', 'report.json')
            env = dict(os.environ, TMPDIR=directory, TEMP=directory, TMP=directory)
            # No archives are present, so the required 7-Zip path is never executed.
            command = [sys.executable, verify.__file__, '--artifacts', directory,
                       '--7z', sys.executable, '--json', report]
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('FileNotFoundError', result.stderr)
            self.assertEqual(os.listdir(directory), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
