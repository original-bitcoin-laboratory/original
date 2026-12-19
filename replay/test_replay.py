#!/usr/bin/env python3
"""Tests for the replay tools that need neither Wine nor the network.

  - the feeder, against a stand-in client that speaks the January 2009 protocol as src/main.cpp does;
  - analyse.py, on made-up evidence folders, including controls that must answer 'no';
  - run_replay.py, on a failed isolated run with a partial evidence folder;
  - the header checks of fetch_chain.py, on the real headers if they have been fetched.

    python replay/test_replay.py
"""
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import analyse  # noqa: E402
import feed_v01  # noqa: E402
import fetch_chain  # noqa: E402
import run_replay  # noqa: E402

MAGIC = bytes.fromhex('f9beb4d9')


def load_json(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def load_text(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def fake_chain(n):
    """n blocks: an 80-byte header linking to the previous one, then a zero transaction count."""
    blocks, prev = [], b'\x00' * 32
    for h in range(n):
        hdr = struct.pack('<i32s32sIII', 1, prev, bytes([h % 256]) * 32, 1231006505 + h, 0x1d00ffff, h)
        blocks.append(hdr + b'\x00')
        prev = dsha(hdr)
    return blocks


def write_blocks(path, blocks):
    with open(path, 'wb') as w:
        for b in blocks:
            w.write(struct.pack('<I', len(b)) + b)


def msg(cmd, payload=b''):
    return MAGIC + cmd.encode().ljust(12, b'\x00') + struct.pack('<I', len(payload)) + payload


class StandInClient(threading.Thread):
    """Listens like v0.1.3, sends its version on accept, asks for blocks with getblocks once the peer's
    version arrives, asks with getdata for every block announced, and logs 'new best' like the client."""

    def __init__(self, blocks, log_path):
        super().__init__(daemon=True)
        self.blocks, self.log_path = blocks, log_path
        self.srv = socket.socket()
        self.srv.bind(('127.0.0.1', 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.received = []

    def run(self):
        c, _ = self.srv.accept()
        c.sendall(msg('version', struct.pack('<iQq', 103, 1, 0) + b'\x00' * 26))
        buf, have, height = b'', {dsha(self.blocks[0][:80])}, 0
        while height < len(self.blocks) - 1:
            chunk = c.recv(1 << 16)
            if not chunk:
                return
            buf += chunk
            while len(buf) >= 20:
                n, = struct.unpack_from('<I', buf, 16)
                if len(buf) < 20 + n:
                    break
                cmd, p, buf = buf[4:16].rstrip(b'\x00').decode(), buf[20:20 + n], buf[20 + n:]
                if cmd == 'version':
                    loc = struct.pack('<i', 103) + b'\x01' + dsha(self.blocks[0][:80])
                    c.sendall(msg('getblocks', loc + b'\x00' * 32))
                elif cmd == 'inv':
                    c.sendall(msg('getdata', p))                # ask for everything announced
                elif cmd == 'block':
                    self.received.append(p)
                    h = dsha(p[:80])
                    if p[4:36] in have:
                        have.add(h)
                        height += 1
                        with open(self.log_path, 'a') as w:
                            w.write('AddToBlockIndex: new best=%s  height=%d\n' % (h[::-1].hex()[:14], height))
        c.close()
        self.srv.close()


class Feeder(unittest.TestCase):
    def test_serves_every_block_in_order_and_reports_complete(self):
        d = tempfile.mkdtemp()
        try:
            blocks = fake_chain(2500)
            write_blocks(os.path.join(d, 'blocks.dat'), blocks)
            client = StandInClient(blocks, os.path.join(d, 'debug.log'))
            client.start()
            rc = subprocess.call([sys.executable, os.path.join(HERE, 'feed_v01.py'), '--blocks', os.path.join(d, 'blocks.dat'),
                                  '--debug-log', os.path.join(d, 'debug.log'), '--status', os.path.join(d, 'status.json'),
                                  '--port', str(client.port), '--stall', '30'], stdout=subprocess.DEVNULL)
            client.join(10)
            self.assertEqual(rc, 0)
            status = load_json(os.path.join(d, 'status.json'))
            self.assertEqual(status['result'], 'complete')
            self.assertEqual(status['client_best_height'], 2499)
            self.assertEqual(client.received, blocks[1:])        # unchanged, in height order, each once
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_control_a_wrong_logged_block_is_a_mismatch(self):
        d = tempfile.mkdtemp()
        try:
            blocks = fake_chain(3)
            hashes = [dsha(b[:80])[::-1].hex() for b in blocks]
            with open(os.path.join(d, 'debug.log'), 'w') as w:
                w.write('AddToBlockIndex: new best=%s  height=1\n' % hashes[2][:14])
            watch = feed_v01.LogWatcher(os.path.join(d, 'debug.log'), hashes)
            watch.poll()
            self.assertEqual(len(watch.bad), 1)
        finally:
            shutil.rmtree(d, ignore_errors=True)


BINS = {'bitcoin.exe': 'aa' * 32, 'libeay32.dll': 'bb' * 32, 'mingwm10.dll': 'cc' * 32}


def evidence(d, blocks_path, blocks, stored, log_heights, binaries=None, isolation='== verdict: isolated\n',
             feeder='complete'):
    """A made-up run folder, as run_isolated.sh leaves it."""
    os.makedirs(os.path.join(d, 'datadir'))
    with open(os.path.join(d, 'datadir', 'blk0001.dat'), 'wb') as w:
        for b in stored:
            w.write(MAGIC + struct.pack('<I', len(b)) + b)
        w.write(b'\x00' * 64)
    with open(os.path.join(d, 'debug.log'), 'w') as w:
        for h in log_heights:
            w.write('AddToBlockIndex: new best=%s  height=%d\n' % (dsha(blocks[h][:80])[::-1].hex()[:14], h))
    with open(os.path.join(d, 'inputs.sha256'), 'w') as w:
        for name, digest in (binaries or BINS).items():
            w.write('%s  %s\n' % (digest, name))
        w.write('%s  blocks-2009.dat\n' % analyse.sha256_file(blocks_path))
    with open(os.path.join(d, 'isolation.txt'), 'w') as w:
        w.write(isolation)
    with open(os.path.join(d, 'feeder-status.json'), 'w') as w:
        json.dump({'result': feeder}, w)


class Analyse(unittest.TestCase):
    def run_case(self, stored_fn=lambda b: b, log_heights=None, **kw):
        d = tempfile.mkdtemp()
        try:
            blocks = fake_chain(50)
            bp = os.path.join(d, 'blocks.dat')
            write_blocks(bp, blocks)
            with open(os.path.join(d, 'manifest.tsv'), 'w') as w:
                w.write('# test\n# path\tbytes\tsha256\tclass\treason\n')
                for name, digest in BINS.items():
                    w.write('%s\t1\t%s\tbinary\tx\n' % (name, digest))
            with open(os.path.join(d, 'chain.json'), 'w') as w:
                json.dump({'blocks_file_sha256': analyse.sha256_file(bp)}, w)
            out = os.path.join(d, 'out')
            evidence(out, bp, blocks, stored_fn(blocks), range(0, 50) if log_heights is None else log_heights, **kw)
            rc = subprocess.call([sys.executable, os.path.join(HERE, 'analyse.py'), out, '--blocks', bp,
                                  '--manifest', os.path.join(d, 'manifest.tsv'), '--chain', os.path.join(d, 'chain.json'),
                                  '--write', os.path.join(d, 'r.json')], stdout=subprocess.DEVNULL)
            return rc, load_json(os.path.join(d, 'r.json'))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_positive_with_block_0_logged(self):
        rc, r = self.run_case()
        self.assertEqual((rc, r['answer']), (0, 'yes'), r)

    def test_positive_without_block_0_logged(self):
        self.assertEqual(self.run_case(log_heights=range(1, 50))[1]['answer'], 'yes')

    def test_control_missing_block(self):
        self.assertEqual(self.run_case(lambda b: b[:25] + b[26:])[1]['answer'], 'no')

    def test_control_foreign_block(self):
        self.assertEqual(self.run_case(lambda b: b + [fake_chain(60)[55]])[1]['answer'], 'no')

    def test_control_altered_block(self):
        self.assertEqual(self.run_case(lambda b: b[:10] + [b[10] + b'\x00'] + b[11:])[1]['answer'], 'no')

    def test_control_duplicate_block(self):
        self.assertEqual(self.run_case(lambda b: b + [b[7]])[1]['answer'], 'no')

    def test_control_log_short_of_the_last_height(self):
        self.assertEqual(self.run_case(log_heights=range(0, 40))[1]['answer'], 'no')

    def test_control_other_binary(self):
        self.assertEqual(self.run_case(binaries=dict(BINS, **{'bitcoin.exe': 'dd' * 32}))[1]['answer'], 'no')

    def test_control_not_isolated(self):
        self.assertEqual(self.run_case(isolation='ISOLATION FAILED: a route exists\n')[1]['answer'], 'no')

    def test_control_feed_incomplete(self):
        self.assertEqual(self.run_case(feeder='stalled')[1]['answer'], 'no')


class ReplayDriver(unittest.TestCase):
    def test_isolated_failure_keeps_its_status_and_the_previous_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'release' / 'v0.1.3').mkdir(parents=True)
            manifest = root / 'evidence' / 'manifest-v0.1.3.tsv'
            manifest.parent.mkdir()
            binaries = {name: name.encode() for name in run_replay.BINARIES}
            manifest.write_text(''.join(
                f'{name}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\tbinary\ttest\n'
                for name, data in binaries.items()
            ), encoding='utf-8')
            artifacts = root / 'artifacts'
            blocks = artifacts / 'chain' / 'blocks-2009.dat'
            blocks.parent.mkdir(parents=True)
            blocks.write_bytes(b'blocks fixture')
            result = root / 'replay' / 'RESULT.json'
            result.parent.mkdir()
            (result.parent / 'CHAIN.json').write_text(json.dumps({
                'blocks_file_sha256': hashlib.sha256(blocks.read_bytes()).hexdigest(),
            }), encoding='utf-8')
            previous_result = b'{"answer": "yes"}\n'
            result.write_bytes(previous_result)

            def extract(_archive, _seven_zip, target):
                Path(target).mkdir()
                return binaries

            def call(command):
                if '--write' in command:
                    result.write_bytes(b'{"answer": "no"}\n')
                    return 1
                output = artifacts / Path(command[-1]).name
                output.mkdir()
                (output / 'isolation.txt').write_text('ISOLATION FAILED\n', encoding='utf-8')
                return 4

            with mock.patch.object(run_replay, 'ROOT', directory), \
                    mock.patch.object(run_replay.verify, 'find_7z', return_value='7z'), \
                    mock.patch.object(run_replay.verify, 'extract', side_effect=extract), \
                    mock.patch.object(run_replay.subprocess, 'call', side_effect=call) as child:
                status = run_replay.main()

            self.assertEqual(status, 4)
            child.assert_called_once()
            self.assertEqual(result.read_bytes(), previous_result)
            self.assertEqual(len(list(artifacts.glob('replay-*/isolation.txt'))), 1)


class Headers(unittest.TestCase):
    def real_headers(self, n):
        path = os.path.join(ROOT, 'artifacts', 'chain', 'headers.dat')
        if not os.path.isfile(path):
            raise unittest.SkipTest('run replay/fetch_chain.py first')
        with open(path, 'rb') as f:
            data = f.read(80 * n)
        return [data[k:k + 80] for k in range(0, len(data), 80)]

    def test_real_headers_through_the_first_difficulty_change(self):
        hs = self.real_headers(32300)                           # height 32256 is the first change of difficulty
        hashes, _, _ = fetch_chain.check_headers(hs)
        self.assertEqual(hashes[0][::-1].hex(), '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f')

    def test_control_changed_nonce(self):
        hs = self.real_headers(100)
        hs[50] = hs[50][:76] + bytes([hs[50][76] ^ 1]) + hs[50][77:]
        with self.assertRaises(ValueError):
            fetch_chain.check_headers(hs)

    def test_control_changed_difficulty_at_the_retarget(self):
        hs = self.real_headers(32300)
        bits = struct.unpack_from('<I', hs[32256], 72)[0]
        hs[32256] = hs[32256][:72] + struct.pack('<I', bits + 1) + hs[32256][76:]
        with self.assertRaises(ValueError):
            fetch_chain.check_headers(hs)

    def test_compact_round_trip(self):
        for bits in (0x1d00ffff, 0x1d00d86a, 0x1b0404cb, 0x170331db):
            self.assertEqual(fetch_chain.target_to_bits(fetch_chain.bits_to_target(bits)), bits)


if __name__ == '__main__':
    unittest.main(verbosity=2)
