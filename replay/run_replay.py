#!/usr/bin/env python3
"""Replay the real 2009 chain into the selected release's own program, then analyse the result.

1. Extract the selected archive and check bitcoin.exe, libeay32.dll and mingwm10.dll against
   evidence/manifest-<version>.tsv: the program run is the program released, byte for byte.
2. Run replay/run_isolated.sh (directly on Linux; through WSL on Windows).
3. Analyse the program's own block file and log (replay/analyse.py) and write replay/RESULT.json.

    python replay/run_replay.py          needs artifacts/ from tools/fetch.py and replay/fetch_chain.py
"""
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import verify  # noqa: E402

BINARIES = ('bitcoin.exe', 'libeay32.dll', 'mingwm10.dll')


def wsl_path(p):
    p = os.path.abspath(p)
    drive, rest = os.path.splitdrive(p)
    return '/mnt/%s%s' % (drive[0].lower(), rest.replace('\\', '/'))


def main():
    versions = sorted(os.listdir(os.path.join(ROOT, 'release')),
                      key=lambda v: tuple(int(x) for x in v.lstrip('v').split('.')))
    version = versions[-1]
    manifest = os.path.join(ROOT, 'evidence', 'manifest-%s.tsv' % version)
    pinned = {}
    for line in verify.read_bytes(manifest).decode('utf-8').splitlines():
        if not line.startswith('#'):
            path, _, digest, _, _ = line.split('\t')
            pinned[path] = digest
    archive = os.path.join(ROOT, 'artifacts', 'bitcoin-%s.rar' % version.lstrip('v'))
    blocks = os.path.join(ROOT, 'artifacts', 'chain', 'blocks-2009.dat')
    chain = json.loads(verify.read_bytes(os.path.join(ROOT, 'replay', 'CHAIN.json')).decode('utf-8'))
    if verify.sha256(verify.read_bytes(blocks)) != chain['blocks_file_sha256']:
        raise SystemExit('artifacts/chain/blocks-2009.dat does not match replay/CHAIN.json')

    stage = tempfile.mkdtemp(prefix='stage-', dir=os.path.join(ROOT, 'artifacts'))
    files = verify.extract(archive, verify.find_7z(), os.path.join(stage, 'x'))
    for name in BINARIES:
        if verify.sha256(files[name]) != pinned[name]:
            raise SystemExit('%s does not match the manifest' % name)
        with open(os.path.join(stage, name), 'wb') as w:
            w.write(files[name])
    shutil.rmtree(os.path.join(stage, 'x'))
    print('program staged: %s, checked against %s' % (', '.join(BINARIES), os.path.basename(manifest)), flush=True)

    out = os.path.join(ROOT, 'artifacts', 'replay-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    script = os.path.join(ROOT, 'replay', 'run_isolated.sh')
    if os.name == 'nt':
        cmd = ['wsl.exe', '-e', 'bash', wsl_path(script), wsl_path(stage), wsl_path(blocks), wsl_path(out)]
    else:
        cmd = ['bash', script, stage, blocks, out]
    rc = subprocess.call(cmd)
    shutil.rmtree(stage, ignore_errors=True)
    print('isolated run exit status %d' % rc, flush=True)
    if rc:
        return rc
    if not os.path.isdir(out):
        return 1
    return subprocess.call([sys.executable, os.path.join(ROOT, 'replay', 'analyse.py'), out, '--blocks', blocks,
                            '--manifest', manifest, '--chain', os.path.join(ROOT, 'replay', 'CHAIN.json'),
                            '--write', os.path.join(ROOT, 'replay', 'RESULT.json')])


if __name__ == '__main__':
    sys.exit(main())
