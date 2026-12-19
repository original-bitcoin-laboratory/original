#!/usr/bin/env python3
"""Stage the release's own program for a chain B node: bitcoin.exe, libeay32.dll and mingwm10.dll,
extracted from artifacts/bitcoin-0.1.3.rar and checked byte for byte against
evidence/manifest-v0.1.3.tsv.

    python mining/stage.py OUT        OUT must not exist; needs artifacts/ from tools/fetch.py

The nodes have no network to fetch anything with, so the three files are staged here and copied in.
Each node checks them again against the same manifest every time it starts (node/start_node.sh).
"""
import os
import sys
from tempfile import TemporaryDirectory

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import verify  # noqa: E402

BINARIES = ('bitcoin.exe', 'libeay32.dll', 'mingwm10.dll')
VERSION = 'v0.1.3'


def pins():
    manifest = os.path.join(ROOT, 'evidence', 'manifest-%s.tsv' % VERSION)
    out = {}
    for line in verify.read_bytes(manifest).decode('utf-8').splitlines():
        if line and not line.startswith('#'):
            path, _, digest, _, _ = line.split('\t')
            out[path] = digest
    return out


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    out = sys.argv[1]
    if os.path.lexists(out):
        raise SystemExit('refusing: %s already exists' % out)
    pinned = pins()
    archive = os.path.join(ROOT, 'artifacts', 'bitcoin-%s.rar' % VERSION.lstrip('v'))
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, exist_ok=True)
    with TemporaryDirectory(dir=parent, prefix='.stage-') as work:
        files = verify.extract(archive, verify.find_7z(), os.path.join(work, 'extracted'))
        staged = os.path.join(work, 'verified')
        os.mkdir(staged)
        for name in BINARIES:
            if name not in files:
                raise SystemExit('%s is missing from the archive' % name)
            if verify.sha256(files[name]) != pinned[name]:
                raise SystemExit('%s does not match the manifest' % name)
            with open(os.path.join(staged, name), 'wb') as w:
                w.write(files[name])
        if os.path.lexists(out):
            raise SystemExit('refusing: %s already exists' % out)
        # Publish the directory only after all three files have been verified and written.
        os.rename(staged, out)
    for name in BINARIES:
        print('%s  %s' % (pinned[name], name))
    print('staged in %s, checked against evidence/manifest-%s.tsv' % (out, VERSION))


if __name__ == '__main__':
    main()
