#!/usr/bin/env python3
"""Select and verify the latest Bitcoin release that passes every gate in README.md.

Offline and standard-library only, apart from 7-Zip (with its RAR codec), which reads the archives.
It reads the pinned SourceForge record, projects every release row in it, checks each held archive
against the gates, selects the latest release that passes all of them, and compares that release's
notice-bearing files with the copies under release/.

    python tools/verify.py                 verify; exit 0 only if a release is selected and every check passes
    python tools/verify.py --export        also (re)write release/<version>/ and evidence/manifest-<version>.tsv
    python tools/verify.py --json out.json write the full report as JSON

Archives are looked for in artifacts/ (see tools/fetch.py) or in the folder given with --artifacts.
"""
import argparse
import datetime
import email.utils
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PINS = os.path.join(ROOT, 'PINS.json')
NOTICE = 'Copyright (c) 2009 Satoshi Nakamoto'
MIT_MARKERS = ('MIT/X11 software license', 'Permission is hereby granted, free of charge')
LICENCE_BOILERPLATE = ('above copyright notice', 'COPYRIGHT HOLDERS')
READ_BY_GATES = ('src/serialize.h', 'src/main.cpp', 'src/main.h', 'src/script.h')
RELEASE_FILE = re.compile(r'bitcoin-0\.1\.(\d+)\.rar$')


# ---------------------------------------------------------------- helpers

def read_bytes(path):
    with open(path, 'rb') as f:
        return f.read()


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def dsha256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def load_pins():
    with open(PINS, encoding='utf-8') as f:
        return json.load(f)


def utc(dt):
    """A datetime in UTC; a naive one (RFC 2822 '-0000') is taken as UTC, not as local time."""
    return dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt.astimezone(datetime.timezone.utc)


def find_7z(explicit=None):
    """7zz (the 7-zip.org build) first: some distribution packages named 7z lack the RAR codec."""
    cands = [explicit, os.environ.get('SEVENZIP'), shutil.which('7zz'), shutil.which('7z'),
             r'C:\Program Files\7-Zip\7z.exe', r'C:\Program Files (x86)\7-Zip\7z.exe']
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


# ---------------------------------------------------------------- the 2009 record

def read_record(pins):
    """Parse the pinned SourceForge file-index feed. Returns every file row (folder rows are skipped)."""
    rec = pins['record']
    raw = read_bytes(os.path.join(ROOT, rec['file']))
    if sha256(raw) != rec['sha256']:
        raise SystemExit('FAIL record: %s does not hash to its pin' % rec['file'])
    ns = {'media': 'http://video.search.yahoo.com/mrss/'}
    rows = []
    for item in ET.fromstring(raw).iter('item'):
        title = (item.findtext('title') or '').strip()
        content = item.find('media:content', ns)
        if content is None or not content.get('filesize'):
            continue
        md5 = content.find('media:hash', ns)
        rows.append({
            'path': title,
            'file': title.rsplit('/', 1)[-1],
            'bytes': int(content.get('filesize')),
            'md5': md5.text.strip().lower() if md5 is not None else None,
            'released': utc(email.utils.parsedate_to_datetime(item.findtext('pubDate'))),
        })
    return rows


def check_version_control_root(pins):
    """The held Software Heritage record must hash to its pin and say what PINS.json says: G3 rests on it."""
    vc = pins['version_control_root']
    raw = read_bytes(os.path.join(ROOT, vc['file']))
    r = json.loads(raw.decode('utf-8'))
    hdr = dict(r.get('extra_headers') or [])
    problems = [k for k, ok in (
        ('sha256', sha256(raw) == vc['sha256']),
        ('id', r.get('id') == vc['swh_revision']),
        ('no parent', r.get('parents') == []),
        ('svn revision', hdr.get('svn_revision') == vc['svn_revision']),
        ('repo uuid', hdr.get('svn_repo_uuid') == vc['svn_repo_uuid']),
        ('date', r.get('date') == vc['date']),
        ('author', (r.get('author') or {}).get('name') == vc['author'])) if not ok]
    if problems:
        raise SystemExit('FAIL version-control root: %s differs from PINS.json (%s)' % (vc['file'], ', '.join(problems)))


# ---------------------------------------------------------------- extraction and classification

def extract(archive, sevenzip, dest):
    r = subprocess.run([sevenzip, 'x', '-y', '-o' + dest, archive], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError('7-Zip could not extract %s (it needs the RAR codec): %s'
                           % (os.path.basename(archive), (r.stderr or r.stdout).strip()[:200]))
    files = {}
    for base, dirs, names in os.walk(dest):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(base, n)
            files[os.path.relpath(p, dest).replace(os.sep, '/')] = read_bytes(p)
    return files


_COPYRIGHT_LINE = re.compile(r'copyright|\xa9|\(c\)\s*\d{4}', re.I)
_BINARY_MARKERS = ((rb'OpenSSL \d+\.\d+\.\d+[a-z]?', '%s'), (rb'Berkeley DB \d+\.\d+\.\d+', '%s'),
                   (rb'wxWidgets/include/', 'wxWidgets'), (rb'mingwthr_key_dtor', 'MinGW runtime'))
_RC_LINE = re.compile(r'\s*(#include\s+"[^"]+"|\w+\s+(ICON|BITMAP)\s+"[^"]+")\s*$')


# The notice itself, exactly, ended by the line end, a full stop or a closing quote ("... Nakamoto and X" is not it).
# Text is decoded as latin-1, so a UTF-8 copyright sign appears as '\xc2\xa9'.
_EXACT_NOTICE = re.compile(r'Copyright (?:\(c\)|\xc2\xa9|\xa9) 2009 Satoshi Nakamoto(?=\s*$|\.|")')


def foreign_copyright(text, licence_text=False):
    """Lines with a copyright mention left over once the exact notice is removed. The MIT boilerplate
    ('the above copyright notice', 'COPYRIGHT HOLDERS') is allowed only in the pinned licence text."""
    out = []
    for ln in text.splitlines():
        rest = _EXACT_NOTICE.sub('', ln)
        if licence_text:
            for b in LICENCE_BOILERPLATE:
                rest = rest.replace(b, '')
        if _COPYRIGHT_LINE.search(rest):
            out.append(ln.strip()[:100])
    return out


def classify(rel, data, pins):
    """Return (class, reason).

    work         the notice in the first six lines, an MIT marker near the top, and no copyright line
                 naming anyone else anywhere in the file;
    third-party  a file pinned by sha256 in PINS.json "third_party_files";
    binary       .exe/.dll with a valid PE header;
    resource     .bmp/.ico by magic number, .rc whose every line is an ICON/BITMAP/#include statement,
                 .fbp that is a wxFormBuilder XML project;
    unclassified anything else; it fails the release.
    """
    text = data.decode('latin-1')
    top = '\n'.join(text[:600].splitlines()[:6])
    is_licence = sha256(data) in pins.get('licence_text_sha256', [])
    if NOTICE in top and any(m in text[:600] for m in MIT_MARKERS):
        other = foreign_copyright(text, licence_text=is_licence)
        if other:
            return 'unclassified', 'carries the notice but also another copyright line: %s' % other[0]
        return 'work', 'carries the notice "%s" and the MIT licence text or pointer; no other copyright line' % NOTICE
    pinned = pins.get('third_party_files', {}).get(rel)
    if pinned and sha256(data) in pinned['sha256']:
        return 'third-party', pinned['reason']
    low = rel.lower()
    if low.endswith(('.exe', '.dll')) and pe_timestamp(data) is not None:
        found = []
        for pattern, label in _BINARY_MARKERS:
            m = re.search(pattern, data)
            if m:
                found.append(label % m.group(0).decode('latin-1') if '%s' in label else label)
        return 'binary', 'compiled; its own strings identify code by others: %s' % (', '.join(found) or 'none found')
    if low.endswith('.bmp') and data[:2] == b'BM':
        return 'resource', 'bitmap image; carries no notice'
    if low.endswith('.ico') and data[:4] == b'\x00\x00\x01\x00':
        return 'resource', 'icon image; carries no notice'
    if low.endswith('.rc') and all(_RC_LINE.match(ln) for ln in text.splitlines() if ln.strip()):
        return 'resource', 'resource script: only ICON, BITMAP and #include lines; carries no notice'
    if low.endswith('.fbp') and data.startswith(b'<?xml') and b'<wxFormBuilder_Project>' in data[:300]:
        other = foreign_copyright(text)
        if other:
            return 'unclassified', 'wxFormBuilder project with another copyright line: %s' % other[0]
        inside = 'carries the notice only inside its text, not as a file header' if _EXACT_NOTICE.search(text) \
            else 'carries no notice'
        return 'resource', 'wxFormBuilder project (XML) the user-interface code is generated from; %s; ' \
                           'no copyright line naming anyone else' % inside
    return 'unclassified', 'no rule covers this file'


def wire_version(files):
    src = files.get('src/serialize.h', b'').decode('latin-1')
    m = re.search(r'static const int VERSION\s*=\s*(\d+)\s*;', src)
    return int(m.group(1)) if m else None


def pe_timestamp(data):
    try:
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        if data[:2] != b'MZ' or data[pe:pe + 4] != b'PE\x00\x00':
            return None
        return datetime.datetime.fromtimestamp(struct.unpack_from('<I', data, pe + 8)[0], datetime.timezone.utc)
    except (struct.error, ValueError, OverflowError, OSError):
        return None


# ---------------------------------------------------------------- genesis, from the source text alone

def _opcode_values(script_h):
    """Number the opcodetype enum the way the compiler does: explicit '= value' resets, else +1."""
    body = re.search(r'enum\s+opcodetype\s*\{(.*?)\};', script_h, re.S).group(1)
    body = re.sub(r'//[^\n]*', '', body)
    values, cur = {}, -1
    for entry in body.split(','):
        entry = entry.strip()
        if not entry:
            continue
        m = re.match(r'(\w+)\s*(?:=\s*(\w+))?$', entry)
        if not m:
            continue
        name, val = m.groups()
        if val is not None:
            cur = values[val] if val in values else int(val, 0)
        else:
            cur += 1
        values[name] = cur
    return values


def _bn_getvch(n):
    """CBigNum::getvch(): the magnitude little-endian, with a 0x00 sign byte if the top bit is set."""
    if n == 0:
        return b''
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return b[::-1]


def _push(data):
    if len(data) < 0x4c:
        return bytes([len(data)]) + data
    if len(data) <= 0xff:
        return b'\x4c' + bytes([len(data)]) + data
    return b'\x4d' + struct.pack('<H', len(data)) + data


def _varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)


def derive_genesis(files):
    """Rebuild block 0 from the constants in src/main.cpp, then check it against the two hashes the
    same file asserts (hashGenesisBlock and the merkle root) and against the proof-of-work target."""
    main = files['src/main.cpp'].decode('latin-1')
    main_h = files['src/main.h'].decode('latin-1')
    ops = _opcode_values(files['src/script.h'].decode('latin-1'))

    def grab(pattern, text=main):
        m = re.search(pattern, text, re.S)
        if not m:
            raise ValueError('pattern not found in source: ' + pattern)
        return m.group(1)

    declared = grab(r'hashGenesisBlock\("0x([0-9a-fA-F]{64})"\)').lower()
    stamp = grab(r'char\*\s*pszTimestamp\s*=\s*"([^"]*)"').encode('latin-1')
    sig_n1 = int(grab(r'scriptSig\s*=\s*CScript\(\)\s*<<\s*(\d+)\s*<<\s*CBigNum'))
    sig_n2 = int(grab(r'scriptSig\s*=\s*CScript\(\)\s*<<\s*\d+\s*<<\s*CBigNum\((\d+)\)'))
    value_coins = int(grab(r'txNew\.vout\[0\]\.nValue\s*=\s*(\d+)\s*\*\s*COIN'))
    coin = int(grab(r'static const int64 COIN\s*=\s*(\d+)\s*;', main_h))
    pubkey = int(grab(r'scriptPubKey\s*=\s*CScript\(\)\s*<<\s*CBigNum\("0x([0-9a-fA-F]+)"\)\s*<<\s*OP_CHECKSIG'), 16)
    version = int(grab(r'block\.nVersion\s*=\s*(\d+)\s*;'))
    ntime = int(grab(r'block\.nTime\s*=\s*(\d+)\s*;'))
    nbits = int(grab(r'block\.nBits\s*=\s*(0x[0-9a-fA-F]+)\s*;'), 16)
    nonce = int(grab(r'block\.nNonce\s*=\s*(\d+)\s*;'))
    merkle_declared = grab(r'assert\(block\.hashMerkleRoot\s*==\s*uint256\("0x([0-9a-fA-F]{64})"\)\)').lower()

    script_sig = _push(_bn_getvch(sig_n1)) + _push(_bn_getvch(sig_n2)) + _push(stamp)
    script_pub = _push(_bn_getvch(pubkey)) + bytes([ops['OP_CHECKSIG']])
    tx = (struct.pack('<i', 1) + _varint(1)
          + b'\x00' * 32 + struct.pack('<I', 0xffffffff) + _varint(len(script_sig)) + script_sig
          + struct.pack('<I', 0xffffffff)
          + _varint(1) + struct.pack('<q', value_coins * coin) + _varint(len(script_pub)) + script_pub
          + struct.pack('<I', 0))
    merkle = dsha256(tx)                                  # one transaction: the merkle root is its hash
    header = (struct.pack('<i', version) + b'\x00' * 32 + merkle
              + struct.pack('<III', ntime, nbits, nonce))
    block_hash = dsha256(header)[::-1].hex()
    exp, mant = nbits >> 24, nbits & 0xffffff
    target = mant * (1 << (8 * (exp - 3)))
    return {
        'timestamp': stamp.decode('latin-1'),
        'derived_block_hash': block_hash,
        'declared_hashGenesisBlock': declared,
        'derived_merkle_root': merkle[::-1].hex(),
        'declared_merkle_root': merkle_declared,
        'nTime_utc': datetime.datetime.fromtimestamp(ntime, datetime.timezone.utc).isoformat(),
        'pow_valid': int(block_hash, 16) <= target,
        'ok': block_hash == declared and merkle[::-1].hex() == merkle_declared and int(block_hash, 16) <= target,
    }


# ---------------------------------------------------------------- the gates, as one pure function

def evaluate(row, raw, files, pins, extract_error=None):
    """Every gate for one record row. raw is the archive bytes (None if not held); files its contents
    (None if not extracted). Pure: no disk or network, so each gate can be tested on made-up input."""
    res = {'row': row['path'], 'file': row['file'], 'released': row['released'].isoformat(),
           'record_bytes': row['bytes'], 'record_md5': row['md5'], 'gates': {}}
    g = res['gates']
    if raw is None:
        g['G1_bytes_match_record'] = 'NOT HELD'
        res['passes'] = False
        return res
    res['archive_sha256'] = sha256(raw)
    g['G1_bytes_match_record'] = 'PASS' if (len(raw) == row['bytes'] and hashlib.md5(raw).hexdigest() == row['md5']) \
        else 'FAIL (%d bytes, md5 %s)' % (len(raw), hashlib.md5(raw).hexdigest())
    if g['G1_bytes_match_record'] != 'PASS':
        res['passes'] = False
        return res
    if files is None:
        for k in ('G2_contents_match_label', 'G3_released_before_version_control', 'G4_binary_built_in_window',
                  'G5_every_file_classified', 'G6_source_rederives_block_0'):
            g[k] = 'FAIL (could not extract: %s)' % extract_error
        res['passes'] = False
        return res

    classes = {rel: classify(rel, data, pins) for rel, data in files.items()}
    res['files'] = [{'path': rel, 'bytes': len(files[rel]), 'sha256': sha256(files[rel]),
                     'class': c, 'reason': why} for rel, (c, why) in sorted(classes.items())]

    m = RELEASE_FILE.match(row['file'])
    expected = 100 + int(m.group(1)) if m else None
    res['wire_version'] = wire_version(files)
    g['G2_contents_match_label'] = 'PASS' if expected is not None and res['wire_version'] == expected else \
        'FAIL (serialize.h VERSION %s, label implies %s)' % (res['wire_version'], expected)

    root = datetime.datetime.fromisoformat(pins['version_control_root']['date'])
    g['G3_released_before_version_control'] = 'PASS' if row['released'] < root else \
        'FAIL (released %s, version control began %s)' % (row['released'].isoformat(), root.isoformat())

    exe = files.get('bitcoin.exe')
    ts = pe_timestamp(exe) if exe else None
    floor = datetime.datetime.fromisoformat(pins['mainnet_block_0_time'])
    res['binary_built'] = ts.isoformat() if ts else None
    g['G4_binary_built_in_window'] = 'PASS' if ts and floor <= ts <= row['released'] else \
        'FAIL (bitcoin.exe built %s; must lie between block 0 time %s and the release time)' % (
            res['binary_built'], floor.isoformat())

    unclassified = sorted(rel for rel, (c, _) in classes.items() if c == 'unclassified')
    code_not_work = sorted(rel for rel, (c, _) in classes.items()
                           if rel.endswith(('.cpp', '.h')) and c not in ('work', 'third-party'))
    gate_inputs = sorted(rel for rel in READ_BY_GATES if classes.get(rel, ('missing',))[0] != 'work')
    has_work = any(c == 'work' for c, _ in classes.values())
    g['G5_every_file_classified'] = 'PASS' if has_work and not unclassified and not code_not_work and not gate_inputs \
        else 'FAIL (unclassified %s; code not work %s; files read by G2/G6 not work %s)' % (
            unclassified, code_not_work, gate_inputs)

    try:
        res['genesis'] = derive_genesis(files)
        ok = res['genesis']['ok'] and res['genesis']['derived_block_hash'] == pins['mainnet_block_0']
        g['G6_source_rederives_block_0'] = 'PASS' if ok else 'FAIL (derived %s)' % res['genesis']['derived_block_hash']
    except Exception as e:                                # a missing constant is a failure, not a crash
        g['G6_source_rederives_block_0'] = 'FAIL (%s)' % e
    res['passes'] = all(v == 'PASS' for v in g.values())
    return res


def manifest_lines(name, sel):
    lines = ['# %s: every file in %s (sha256 %s)\n' % (name, sel['file'], sel['archive_sha256']),
             '# path\tbytes\tsha256\tclass\treason\n']
    return lines + ['%s\t%d\t%s\t%s\t%s\n' % (f['path'], f['bytes'], f['sha256'], f['class'], f['reason'])
                    for f in sel['files']]


def read_tree(folder):
    held = {}
    if os.path.isdir(folder):
        for base, _, names in os.walk(folder):
            for n in names:
                p = os.path.join(base, n)
                held[os.path.relpath(p, folder).replace(os.sep, '/')] = read_bytes(p)
    return held


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--artifacts', default=os.path.join(ROOT, 'artifacts'))
    ap.add_argument('--7z', dest='sevenzip')
    ap.add_argument('--export', action='store_true')
    ap.add_argument('--json')
    a = ap.parse_args()

    pins = load_pins()
    rows = read_record(pins)
    check_version_control_root(pins)
    sevenzip = find_7z(a.sevenzip)
    if not sevenzip:
        raise SystemExit('7-Zip not found: install it (with its RAR codec) or pass --7z PATH')
    rar_rows = [r for r in rows if RELEASE_FILE.match(r['file'])]
    print('record: %d file rows; %d are release archives; not release archives: %s'
          % (len(rows), len(rar_rows), ', '.join(r['file'] for r in rows if r not in rar_rows) or 'none'))

    work = tempfile.mkdtemp(prefix='verify-')
    report, held_files = {'record_sha256': pins['record']['sha256'], 'rows': []}, {}
    try:
        for row in sorted(rar_rows, key=lambda r: r['released']):
            path = os.path.join(a.artifacts, row['file'])
            raw = read_bytes(path) if os.path.isfile(path) else None
            files = err = None
            if raw is not None and len(raw) == row['bytes'] and hashlib.md5(raw).hexdigest() == row['md5']:
                try:
                    files = extract(path, sevenzip, tempfile.mkdtemp(dir=work))
                except RuntimeError as e:
                    err = str(e)
            res = evaluate(row, raw, files, pins, err)
            report['rows'].append(res)
            if files is not None:
                held_files[row['path']] = files
            print('\n%s  released %s' % (row['file'], row['released'].strftime('%Y-%m-%d %H:%M:%S UTC')))
            for k, v in res['gates'].items():
                print('   %-38s %s' % (k, v))

        passing = [r for r in report['rows'] if r['passes']]
        if not passing:
            print('\nNO RELEASE PASSES EVERY GATE')
            report['selected'] = None
            return 1
        sel = max(passing, key=lambda r: r['released'])
        name = 'v0.1.' + RELEASE_FILE.match(sel['file']).group(1)
        report['selected'] = {'version': name, 'row': sel['row'], 'archive_sha256': sel['archive_sha256']}
        files = held_files[sel['row']]
        work_files = {f['path']: files[f['path']] for f in sel['files'] if f['class'] == 'work'}
        counts = {}
        for f in sel['files']:
            counts[f['class']] = counts.get(f['class'], 0) + 1
        print('\nSELECTED: %s (the latest release passing every gate)' % name)
        print('   archive sha256      %s' % sel['archive_sha256'])
        print('   block 0 from source %s' % sel['genesis']['derived_block_hash'])
        print('   files by class      %s' % ', '.join('%s %d' % kv for kv in sorted(counts.items())))

        rel_dir = os.path.join(ROOT, 'release', name)
        manifest = os.path.join(ROOT, 'evidence', 'manifest-%s.tsv' % name)
        lines = manifest_lines(name, sel)
        if a.export:
            if os.path.isdir(rel_dir):
                shutil.rmtree(rel_dir)
            for rel, data in work_files.items():
                p = os.path.join(rel_dir, *rel.split('/'))
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, 'wb') as w:
                    w.write(data)
            with open(manifest, 'w', encoding='utf-8', newline='\n') as w:
                w.writelines(lines)
            print('   exported            %d files to release/%s/, manifest to evidence/' % (len(work_files), name))

        # the repository copy must equal the archive's work files, byte for byte, no more, no fewer
        same = read_tree(rel_dir) == work_files
        man_ok = os.path.isfile(manifest) and read_bytes(manifest).decode('utf-8') == ''.join(lines)
        report['repository_copy_matches_archive'] = same
        report['manifest_matches_archive'] = man_ok
        print('   release/%s/ == archive work files: %s' % (name, 'PASS' if same else 'FAIL'))
        print('   evidence/manifest-%s.tsv matches:   %s' % (name, 'PASS' if man_ok else 'FAIL'))
        return 0 if same and man_ok else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if a.json:
            destination = os.path.realpath(a.json)
            with tempfile.TemporaryDirectory(
                prefix='.verify-report-', dir=os.path.dirname(destination),
            ) as output_dir:
                staged = os.path.join(output_dir, 'report.json')
                with open(staged, 'w', encoding='utf-8', newline='\n') as w:
                    json.dump(report, w, indent=1, default=str)
                if os.path.isfile(destination):
                    shutil.copymode(destination, staged)
                os.replace(staged, destination)


if __name__ == '__main__':
    sys.exit(main())
