#!/usr/bin/env python3
"""Fetch the real Bitcoin blocks of 2009 from the Bitcoin network itself, anchored by the whole chain's work.

1. From one full-node peer, download every block header from block 0 to the current tip, and check each:
   it links to its parent, its hash meets its target, its target follows the difficulty rule (a retarget
   every 2016 blocks, with the original off-by-one), and its time exceeds the median of the 11 before it.
2. Ask two more peers (from the same DNS seeds) whether their best chain and this one coincide.
3. Download the block bodies of 2009: heights 0 to N, where N+1 is the first block stamped 2010 or later.
   Each body must carry its checked header, list no transaction twice (a repeated list leaves the merkle
   root unchanged, so it is checked separately), and rebuild its header's merkle root.

No explorer or archive is trusted. A different set of 2009 blocks could only pass by carrying more
proof of work than the whole chain since; checks 1 and 2 are what rule that out.

    python replay/fetch_chain.py               writes artifacts/chain/ and replay/CHAIN.json
    python replay/fetch_chain.py --out DIR     save and check the files in DIR
    python replay/fetch_chain.py --peer IP     use this peer first
    python replay/fetch_chain.py --check-only  re-check the saved files offline and rewrite CHAIN.json
    python replay/fetch_chain.py --reconfirm   ask other peers again about the saved chain, then check

Standard library only. It connects out to public Bitcoin nodes on port 8333, as any node does.
"""
import argparse
import datetime
import hashlib
import json
import os
import random
import socket
import struct
import sys
import time
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAGIC = bytes.fromhex('f9beb4d9')
PROTOCOL = 70016
POW_LIMIT = 0x00000000ffff0000000000000000000000000000000000000000000000000000
GENESIS = bytes.fromhex('000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f')[::-1]
SEEDS = ['seed.bitcoin.sipa.be', 'dnsseed.bluematt.me', 'seed.bitcoin.jonasschnelli.ch',
         'seed.btc.petertodd.net', 'seed.bitcoin.sprovoost.nl', 'dnsseed.emzy.de', 'seed.bitcoin.wiz.biz']
YEAR_END = int(datetime.datetime(2010, 1, 1, tzinfo=datetime.timezone.utc).timestamp())


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    if n <= 0xffffffff:
        return b'\xfe' + struct.pack('<I', n)
    return b'\xff' + struct.pack('<Q', n)


def read_varint(b, i):
    x = b[i]
    if x < 0xfd:
        return x, i + 1
    if x == 0xfd:
        return struct.unpack_from('<H', b, i + 1)[0], i + 3
    if x == 0xfe:
        return struct.unpack_from('<I', b, i + 1)[0], i + 5
    return struct.unpack_from('<Q', b, i + 1)[0], i + 9


# ---------------------------------------------------------------- consensus arithmetic

def bits_to_target(bits):
    exp, mant = bits >> 24, bits & 0x007fffff
    return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))


def target_to_bits(t):
    size = (t.bit_length() + 7) // 8
    compact = t << (8 * (3 - size)) if size <= 3 else t >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | (size << 24)


def check_headers(headers):
    """headers: list of 80-byte headers from height 0. Returns (hashes, chainwork). Raises on any violation."""
    hashes, times, work = [], [], 0
    bits = None
    for h, hdr in enumerate(headers):
        version, prev, merkle, ntime, nbits, nonce = struct.unpack('<i32s32sIII', hdr)
        hsh = dsha(hdr)
        if h == 0:
            if hsh != GENESIS:
                raise ValueError('height 0 is not the genesis block')
        else:
            if prev != hashes[-1]:
                raise ValueError('height %d does not link to height %d' % (h, h - 1))
            if h % 2016 == 0:
                span = times[h - 1] - times[h - 2016]               # the original off-by-one: 2015 intervals
                span = min(max(span, 1209600 // 4), 1209600 * 4)
                want = target_to_bits(min(bits_to_target(bits) * span // 1209600, POW_LIMIT))
            else:
                want = bits
            if nbits != want:
                raise ValueError('height %d: nBits %08x, the difficulty rule gives %08x' % (h, nbits, want))
            if ntime <= sorted(times[-11:])[len(times[-11:]) // 2]:
                raise ValueError('height %d: time not above the median of the previous 11' % h)
        target = bits_to_target(nbits)
        if target > POW_LIMIT or int.from_bytes(hsh, 'little') > target:
            raise ValueError('height %d: proof of work does not meet its target' % h)
        work += (1 << 256) // (target + 1)
        bits = nbits
        hashes.append(hsh)
        times.append(ntime)
    return hashes, times, work


def merkle_root(txids):
    layer = list(txids)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [dsha(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def tx_ids(block):
    """txids of a block in legacy (non-witness) serialization."""
    n, i = read_varint(block, 80)
    ids = []
    for _ in range(n):
        start = i
        i += 4
        nin, i = read_varint(block, i)
        for _ in range(nin):
            i += 36
            ln, i = read_varint(block, i)
            i += ln + 4
        nout, i = read_varint(block, i)
        for _ in range(nout):
            i += 8
            ln, i = read_varint(block, i)
            i += ln
        i += 4
        ids.append(dsha(block[start:i]))
    if i != len(block):
        raise ValueError('trailing bytes after the last transaction')
    if len(set(ids)) != len(ids):
        raise ValueError('a transaction is listed twice (a mutated block)')
    return ids


# ---------------------------------------------------------------- the wire

class Peer:
    def __init__(self, ip, port=8333, timeout=60):
        self.ip = ip
        self.s = socket.create_connection((ip, port), timeout=timeout)
        self.buf = b''
        self.services = 0
        self.height = 0

    def send(self, cmd, payload=b''):
        hdr = MAGIC + cmd.encode().ljust(12, b'\x00') + struct.pack('<I', len(payload)) + dsha(payload)[:4]
        self.s.sendall(hdr + payload)

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(1 << 20)
            if not chunk:
                raise ConnectionError('peer closed the connection')
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        """Next message, answering pings on the way."""
        while True:
            hdr = self._read(24)
            if hdr[:4] != MAGIC:
                raise ConnectionError('bad magic')
            cmd = hdr[4:16].rstrip(b'\x00').decode()
            n, = struct.unpack('<I', hdr[16:20])
            payload = self._read(n)
            if dsha(payload)[:4] != hdr[20:24]:
                raise ConnectionError('bad checksum')
            if cmd == 'ping':
                self.send('pong', payload)
                continue
            return cmd, payload

    def handshake(self):
        addr = struct.pack('<Q', 0) + b'\x00' * 10 + b'\xff\xff' + b'\x00' * 4 + struct.pack('>H', 0)
        ua = b'/archive-verification:1.0/'
        payload = (struct.pack('<iQq', PROTOCOL, 0, int(time.time())) + addr + addr
                   + struct.pack('<Q', random.getrandbits(64)) + varint(len(ua)) + ua + struct.pack('<i', 0) + b'\x00')
        self.send('version', payload)
        got_version = got_verack = False
        while not (got_version and got_verack):
            cmd, p = self.recv()
            if cmd == 'version':
                self.services = struct.unpack_from('<Q', p, 4)[0]
                ua_len, i = read_varint(p, 80)
                self.height = struct.unpack_from('<i', p, i + ua_len)[0]
                self.send('verack')
                got_version = True
            elif cmd == 'verack':
                got_verack = True
        return self

    def getheaders(self, locator):
        self.send('getheaders', struct.pack('<i', PROTOCOL) + varint(len(locator)) + b''.join(locator) + b'\x00' * 32)
        while True:
            cmd, p = self.recv()
            if cmd == 'headers':
                n, i = read_varint(p, 0)
                out = []
                for _ in range(n):
                    out.append(p[i:i + 80])
                    i += 81                                     # 80 bytes plus a zero tx count
                return out

    def getblocks(self, hashes):
        self.send('getdata', varint(len(hashes)) + b''.join(struct.pack('<I', 2) + h for h in hashes))
        want, got = set(hashes), {}
        while want - set(got):
            cmd, p = self.recv()
            if cmd == 'block':
                got[dsha(p[:80])] = p
            elif cmd == 'notfound':
                raise ConnectionError('peer does not have the requested blocks')
        return got

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def candidate_peers(first=None):
    ips = []
    for seed in SEEDS:
        try:
            ips += [a[4][0] for a in socket.getaddrinfo(seed, 8333, socket.AF_INET, socket.SOCK_STREAM)]
        except OSError:
            pass
    random.shuffle(ips)
    ips = list(dict.fromkeys(ips))
    return ([first] if first else []) + ips


def connect_full_node(ips, exclude=()):
    for ip in ips:
        if ip in exclude:
            continue
        try:
            p = Peer(ip, timeout=6).handshake()                 # unreachable peers fail fast
            if p.services & 1:                                  # NODE_NETWORK: serves the whole chain
                p.s.settimeout(60)
                print('   peer %s (height %d)' % (ip, p.height), flush=True)
                return p
            p.close()
        except (OSError, ConnectionError, struct.error, IndexError):
            continue
    raise SystemExit('no reachable full-node peer')


def locator(hashes):
    out, step, i = [], 1, len(hashes) - 1
    while i > 0:
        out.append(hashes[i])
        if len(out) >= 10:
            step *= 2
        i -= step
    return out + [hashes[0]]


# ---------------------------------------------------------------- second opinions

def second_opinions(ips, used, hashes, want=2, attempts=8):
    """Ask other full nodes for the headers after our chain (sent as a locator). A peer whose best chain is ours
    answers with nothing (our tip is its tip) or with headers that continue from a block of ours; a peer on
    another chain answers from the point where the chains part. Returns (agreeing, disagreeing, notes)."""
    agree = disagree = 0
    notes = []
    recent = {h: k for k, h in enumerate(hashes[-5000:], start=len(hashes) - min(5000, len(hashes)))}
    for _ in range(attempts):
        if agree >= want:
            break
        try:
            q = connect_full_node(ips, exclude=used)
        except SystemExit:
            break
        used.add(q.ip)
        try:
            nxt = q.getheaders(locator(hashes))
        except (OSError, ConnectionError, struct.error, IndexError) as e:
            notes.append('a peer did not answer (%s)' % type(e).__name__)
            q.close()
            continue
        q.close()
        if not nxt:
            ok, what = True, 'its best chain ends at a block of ours'
        else:
            start = recent.get(nxt[0][4:36])
            ok = start is not None and all(
                start + 1 + k >= len(hashes) or dsha(h) == hashes[start + 1 + k] for k, h in enumerate(nxt))
            what = ('it continues our chain from height %d' % start) if ok else 'its chain parts from ours'
        notes.append('peer reporting height %d: %s' % (q.height, what))
        print('   second opinion: %s' % notes[-1], flush=True)
        agree += ok
        disagree += not ok
    return agree, disagree, notes


# ---------------------------------------------------------------- the saved files, checked

def report_input_path(path):
    try:
        return path.relative_to(Path(ROOT).resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def check_files(out_dir, fetch_meta):
    """Re-check everything from the saved files alone, and return the CHAIN.json record."""
    headers_path = Path(out_dir, 'headers.dat').resolve()
    with headers_path.open('rb') as f:
        data = f.read()
    headers = [data[k:k + 80] for k in range(0, len(data), 80)]
    hashes, times, work = check_headers(headers)
    n = next(h for h in range(len(times)) if times[h] >= YEAR_END) - 1
    blocks_path = Path(out_dir, 'blocks-2009.dat').resolve()
    with blocks_path.open('rb') as f:
        blob = f.read()
    i, h = 0, 0
    while i < len(blob):
        ln, = struct.unpack_from('<I', blob, i)
        b = blob[i + 4:i + 4 + ln]
        if h > n or b[:80] != headers[h]:
            raise SystemExit('blocks file: record %d does not carry the checked header at that height' % h)
        if merkle_root(tx_ids(b)) != b[36:68]:
            raise SystemExit('blocks file: height %d does not rebuild its merkle root' % h)
        i += 4 + ln
        h += 1
    if h != n + 1:
        raise SystemExit('blocks file: %d records, expected %d' % (h, n + 1))
    tip = len(headers) - 1
    return {
        'what': 'the real Bitcoin blocks of 2009, fetched from the Bitcoin network',
        'last_height': n,
        'last_hash': hashes[n][::-1].hex(),
        'last_time_utc': datetime.datetime.fromtimestamp(times[n], datetime.timezone.utc).isoformat(),
        'first_2010_height': n + 1,
        'blocks_file': report_input_path(blocks_path),
        'blocks_file_format': 'for each height from 0: 4-byte little-endian length, then the block as serialized on the wire',
        'blocks_file_sha256': hashlib.sha256(blob).hexdigest(),
        'blocks_checked': 'each carries its checked header, lists no transaction twice, and rebuilds its merkle root',
        'headers_file': report_input_path(headers_path),
        'headers_file_sha256': hashlib.sha256(data).hexdigest(),
        'headers_checked_to_height': tip,
        'headers_checked_to_hash': hashes[-1][::-1].hex(),
        'headers_checked_to_time_utc': datetime.datetime.fromtimestamp(times[-1], datetime.timezone.utc).isoformat(),
        'headers_chainwork_hex': '%x' % work,
        'headers_checked': 'every header from 0: parent link, proof of work, difficulty retarget rule, median-time rule',
        'fetch': fetch_meta,
    }


def write_chain_json(record):
    with open(os.path.join(ROOT, 'replay', 'CHAIN.json'), 'w', encoding='utf-8', newline='\n') as w:
        json.dump(record, w, indent=1)
        w.write('\n')
    print(json.dumps(record, indent=1))


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--peer')
    ap.add_argument('--out', default=os.path.join(ROOT, 'artifacts', 'chain'),
                    help='directory for the saved headers and blocks')
    ap.add_argument('--check-only', action='store_true')
    ap.add_argument('--reconfirm', action='store_true')
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    chain_json = os.path.join(ROOT, 'replay', 'CHAIN.json')

    if a.check_only or a.reconfirm:
        with open(chain_json, encoding='utf-8') as f:
            meta = json.load(f).get('fetch', {})
        if a.reconfirm:
            with open(os.path.join(a.out, 'headers.dat'), 'rb') as f:
                data = f.read()
            hashes = [dsha(data[k:k + 80]) for k in range(0, len(data), 80)]
            agree, disagree, notes = second_opinions(candidate_peers(a.peer), set(), hashes)
            meta = dict(meta, other_peers_agreeing=agree, other_peers_disagreeing=disagree, other_peer_answers=notes,
                        confirmed_utc=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
            if agree < 2 or disagree > agree:
                raise SystemExit('the chain was not confirmed by two other peers')
        write_chain_json(check_files(a.out, meta))
        return 0

    ips = candidate_peers(a.peer)
    print('candidate peers: %d' % len(ips), flush=True)

    # 1. every header to the tip. Any peer will do as a source: every header is checked here. A slow or
    #    failing peer is replaced; progress is saved so that an interrupted run resumes.
    partial = os.path.join(a.out, 'headers.partial')
    headers, hashes = [None], [GENESIS]                         # the genesis header is filled in below
    if os.path.isfile(partial):
        with open(partial, 'rb') as f:
            data = f.read()
        for k in range(0, len(data) - len(data) % 80, 80):
            h = data[k:k + 80]
            if h[4:36] != hashes[-1]:
                break
            headers.append(h)
            hashes.append(dsha(h))
        print('resuming after %d saved headers' % (len(headers) - 1), flush=True)
    used, p, started, batches = set(), None, time.time(), 0
    while True:
        if p is None:
            p = connect_full_node(ips, exclude=used)
            used.add(p.ip)
        t0 = time.time()
        try:
            batch = p.getheaders(locator(hashes))
        except (OSError, ConnectionError, struct.error, IndexError):
            p.close()
            p = None
            continue
        slow = time.time() - t0 > 6
        for h in batch:
            if h[4:36] != hashes[-1]:
                raise SystemExit('peer sent a header that does not extend the chain')
            headers.append(h)
            hashes.append(dsha(h))
        batches += 1
        if batches % 10 == 0 or len(batch) < 2000:
            print('   %d headers (%.0f s)' % (len(headers) - 1, time.time() - started), flush=True)
            with open(partial, 'wb') as w:
                w.write(b''.join(headers[1:]))
        if len(batch) < 2000:
            break
        if slow:                                                # try a faster peer for the next batch
            p.close()
            p = None
    if p is None:
        p = connect_full_node(ips, exclude=used)
        used.add(p.ip)
    headers[0] = p.getblocks([GENESIS])[GENESIS][:80]
    hashes, times, _ = check_headers(headers)
    print('checked %d headers: links, proof of work, difficulty rule, median time: all pass' % len(headers), flush=True)
    with open(os.path.join(a.out, 'headers.dat'), 'wb') as w:
        w.write(b''.join(headers))

    # 2. other peers: does their best chain coincide with this one?
    agree, disagree, notes = second_opinions(ips, used, hashes)
    if agree < 2 or disagree > agree:
        raise SystemExit('the chain was not confirmed by two other peers')

    # 3. the block bodies of 2009
    n = next(h for h in range(len(times)) if times[h] >= YEAR_END) - 1
    print('blocks of 2009: heights 0 to %d' % n, flush=True)
    blocks = {}
    for start in range(0, n + 1, 500):
        want = hashes[start:min(start + 500, n + 1)]
        for attempt in range(3):
            try:
                blocks.update(p.getblocks(want))
                break
            except (OSError, ConnectionError):
                p.close()
                p = connect_full_node(ips, exclude=used)
                used.add(p.ip)
    p.close()
    path = os.path.join(a.out, 'blocks-2009.dat')
    with open(path + '.part', 'wb') as w:
        for h in range(n + 1):
            w.write(struct.pack('<I', len(blocks[hashes[h]])) + blocks[hashes[h]])
    os.replace(path + '.part', path)
    if os.path.isfile(partial):
        os.remove(partial)

    meta = {'fetched_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'source': 'Bitcoin full-node peers found through the DNS seeds listed in this script',
            'other_peers_agreeing': agree, 'other_peers_disagreeing': disagree, 'other_peer_answers': notes,
            'note': 'all peers came from the same DNS seeds; agreement means their best chain and ours coincide'}
    write_chain_json(check_files(a.out, meta))
    return 0


if __name__ == '__main__':
    sys.exit(main())
