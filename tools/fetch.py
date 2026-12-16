#!/usr/bin/env python3
"""Download the release archives listed in the 2009 SourceForge record, and re-check the pinned evidence.

An archive is kept only if its byte size and MD5 equal a row of the record. Where it came from does not
matter: the record decides, not the host. Rows that list the same bytes under different names are
fetched once and saved under every name. Sources tried, in order:
  1. the hosts in PINS.json "archive_sources";
  2. every Wayback Machine capture of the file under the SourceForge download paths in PINS.json.

    python tools/fetch.py                  fetch every release archive not yet held in artifacts/
    python tools/fetch.py --only bitcoin-0.1.5.rar
    python tools/fetch.py --recheck        re-fetch the record and the version-control root and compare
                                           them with the pinned copies

Exit status: 0 every release archive held; 1 some not found after a complete search;
2 some not found and the search was incomplete (a source was unavailable), or --only names an
archive absent from the pinned record; --recheck: 0 both match.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify  # noqa: E402  (same folder)
from verify import read_bytes  # noqa: E402

UA = 'archive-verification/1.0'      # a plain client name: some archives answer browser-like agents with a bot check
ROOT = verify.ROOT
_wayback = {'up': None, 'complete': True, 'captures': None}


def get(url, timeout=120):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(), r.headers.get('Content-Type', '')


def matches(body, row):
    return len(body) == row['bytes'] and hashlib.md5(body).hexdigest() == row['md5']


def wayback_captures(pins):
    """Every 200 capture under the listed SourceForge paths, gathered once per run: {file name: [urls]}."""
    if _wayback['captures'] is not None:
        return _wayback['captures']
    found = {}
    _wayback['captures'] = found
    prefixes = [p.format(host=h) for h in pins['wayback_mirror_hosts'] for p in pins['wayback_mirror_paths']]
    prefixes += pins['wayback_other_prefixes']
    for prefix in prefixes:
        q = 'https://web.archive.org/cdx/search/cdx?' + urllib.parse.urlencode(
            {'url': prefix, 'matchType': 'prefix', 'output': 'json', 'filter': 'statuscode:200'})
        try:
            for attempt in range(4):                      # the index answers slowly and drops some queries
                try:
                    body, ctype = get(q, timeout=120)
                    break
                except urllib.error.HTTPError as e:
                    if e.code not in (502, 503, 504) or attempt == 3:
                        raise
                    time.sleep(20 * (attempt + 1))
            if 'json' not in ctype and body.lstrip()[:1] not in (b'[', b''):
                raise ValueError('not JSON (%s)' % ctype)
            rows = json.loads(body or b'[]')
        except urllib.error.HTTPError as e:
            _wayback['complete'] = False
            if e.code in (502, 503, 504):                 # still failing after retries: an outage, stop asking
                print('   the Wayback Machine answered %d: its captures are skipped this run' % e.code)
                return found
            print('   cdx %s: %s' % (prefix, repr(e)[:80]))
            continue
        except Exception as e:
            print('   cdx %s: %s' % (prefix, repr(e)[:80]))
            _wayback['complete'] = False
            continue
        for r in rows[1:]:
            ts, original = r[1], r[2]
            for name in rar_names_in(original):
                found.setdefault(name, []).append('https://web.archive.org/web/%sid_/%s' % (ts, original))
        time.sleep(1)
    return found


def rar_names_in(url):
    """The .rar file names in a URL's path, query string ignored: '/x/bitcoin-0.1.5.rar/download' names one."""
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
    return sorted({part for part in path.split('/') if part.endswith('.rar')})


def group_rows(rows):
    """Release rows grouped by (bytes, md5): the record lists some bytes under more than one name."""
    groups = {}
    for r in rows:
        if verify.RELEASE_FILE.match(r['file']):
            groups.setdefault((r['bytes'], r['md5']), []).append(r)
    return groups


def save(body, names, artifacts):
    os.makedirs(artifacts, exist_ok=True)
    for n in names:
        dest = os.path.join(artifacts, n)
        with open(dest + '.part', 'wb') as w:
            w.write(body)
        os.replace(dest + '.part', dest)


def fetch_group(rows, pins, artifacts):
    """rows: record rows with the same bytes and MD5. Returns True when held under every name."""
    names = sorted({r['file'] for r in rows})
    row = rows[0]
    print('%s: %d bytes, md5 %s' % (' = '.join(names), row['bytes'], row['md5']))
    for n in names:
        p = os.path.join(artifacts, n)
        if os.path.isfile(p) and matches(read_bytes(p), row):
            save(read_bytes(p), names, artifacts)
            print('   held as %s, matches the record%s' % (n, '; saved under every name' if len(names) > 1 else ''))
            return True

    def urls():                                         # lazy: the Wayback index is asked only if needed
        for n in names:
            for s in pins['archive_sources']:
                yield s.format(file=n)
        caps = wayback_captures(pins)
        for n in names:
            yield from caps.get(n, [])

    for url in urls():
        try:
            body, _ = get(url)
        except Exception as e:
            print('   %s -> %s' % (url, repr(e)[:80]))
            if not (isinstance(e, urllib.error.HTTPError) and e.code in (404, 410)):
                _wayback['complete'] = False              # a source that is down is not a source that lacks the file
            continue
        if matches(body, row):
            save(body, names, artifacts)
            print('   %s -> MATCH, saved as %s (sha256 %s)' % (url, ', '.join(names), hashlib.sha256(body).hexdigest()))
            return True
        print('   %s -> %d bytes, md5 %s: not the recorded bytes' % (url, len(body), hashlib.md5(body).hexdigest()))
    print('   not found')
    return False


def recheck(pins):
    ok = True
    rec = pins['record']
    try:
        body, _ = get(rec['refetch'])
        same = hashlib.sha256(body).hexdigest() == rec['sha256']
        print('record re-fetched from the Wayback Machine: %s' % ('identical to the pinned copy' if same else
              'DIFFERS from the pinned copy (%d bytes, sha256 %s)' % (len(body), hashlib.sha256(body).hexdigest())))
        ok &= same
    except Exception as e:
        print('record re-fetch failed: %s' % repr(e)[:120])
        ok = False
    vc = pins['version_control_root']
    try:
        body, ctype = get(vc['refetch'])
        if 'json' not in ctype:
            raise ValueError('Software Heritage answered with %s, not JSON (a bot check?)' % ctype)
        r = json.loads(body)
        hdr = dict(r.get('extra_headers') or [])
        checks = {
            'id': r.get('id') == vc['swh_revision'],
            'no parent': r.get('parents') == [],
            'svn revision 1': hdr.get('svn_revision') == vc['svn_revision'],
            'repo uuid': hdr.get('svn_repo_uuid') == vc['svn_repo_uuid'],
            'date': r.get('date') == vc['date'],
            'author': (r.get('author') or {}).get('name') == vc['author'],
        }
        print('version-control root re-fetched from Software Heritage: %s' %
              ', '.join('%s %s' % (k, 'ok' if v else 'MISMATCH') for k, v in checks.items()))
        ok &= all(checks.values())
    except Exception as e:
        print('version-control root re-fetch failed: %s' % repr(e)[:160])
        ok = False
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--artifacts', default=os.path.join(ROOT, 'artifacts'))
    ap.add_argument('--only')
    ap.add_argument('--recheck', action='store_true')
    a = ap.parse_args()
    pins = verify.load_pins()
    if a.recheck:
        return 0 if recheck(pins) else 1
    groups = group_rows(verify.read_record(pins)).values()
    if a.only is not None:
        groups = [rows for rows in groups if any(row['file'] == a.only for row in rows)]
        if not groups:
            ap.error(f"--only: {a.only!r} is not a release archive in the pinned record")

    missing = []
    for rows in sorted(groups, key=lambda group: min(row['released'] for row in group)):
        if not fetch_group(rows, pins, a.artifacts):
            missing += sorted({r['file'] for r in rows})
    print('\nnot held: %s' % (', '.join(missing) if missing else 'none'))
    if missing and not _wayback['complete']:
        print('the search was incomplete (a source was unavailable): run again later')
        return 2
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main())
