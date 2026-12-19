# Replay: the original program, given the real blocks of 2009

**The original v0.1.3 program, unmodified, accepts every real Bitcoin block of 2009.**

On 13 December 2026 the release's own `bitcoin.exe` was given the real chain from block 0 to block 32,489, the
last block of 2009. Its own block file holds exactly those 32,490 blocks, each once, byte for byte. Its log names
the real block at every height from 0 to 32,489. The full verdict is in [`RESULT.json`](RESULT.json), and the chain it
was given is described in [`CHAIN.json`](CHAIN.json).

```
program        bitcoin.exe   sha256 72906601a2ca1de16b3b1cf2760f37969397781f6d46e3b767832d27470040ee  (built 2009-01-12 05:20:24 UTC)
               with libeay32.dll (OpenSSL 0.9.8h) and mingwm10.dll from the same archive, as listed in evidence/manifest-v0.1.3.tsv
blocks given   heights 0..32489   last 00000000827b23e7fcdd7fd189c7c61224542d98921e5f6a28e9e5b777b9db69  (2009-12-31 23:44:29 UTC)
block file     datadir/blk0001.dat   32,490 records, all real, none altered   sha256 e724014e…
log            32,490 'new best' lines, heights 0..32489, all naming the real block   sha256 1b78d613…
time           about 20 minutes under Wine 9.0
```

The program's only error lines are its own address lookups: it tries 70.86.96.218 and 208.78.68.70, then the
loopback address its hosts file gives for their names, and none of them answer.

## How it is done

1. **The chain** (`fetch_chain.py`). The blocks come from the Bitcoin network itself.
   - From full-node peers, every block header from block 0 to the tip (979,984 at the time) is downloaded and checked
     here:
     - each links to its parent;
     - each hash meets its target;
     - each target follows the difficulty rule (a retarget every 2016 blocks, with the original off-by-one);
     - each time exceeds the median of the 11 before it.
   - Two more peers from the same DNS seeds confirmed that their best chain and this one coincide.
   - The bodies of the 2009 blocks are then downloaded: heights 0 to N, where N+1 is the first block stamped 2010
     or later. Each body must carry its checked header, list no transaction twice, and rebuild its merkle root.
   - `fetch_chain.py --check-only` repeats every check on the saved files, offline.
2. **The run** (`run_replay.py`, `run_isolated.sh`, `inside_namespace.sh`, `feed_v01.py`).
   - The release's `bitcoin.exe`, `libeay32.dll` and `mingwm10.dll` are extracted from the archive and checked
     against `evidence/manifest-v0.1.3.tsv`.
   - They run under Wine, byte for byte as released, inside Linux namespaces: user, network, mount, hostname and
     process.
   - The program starts only once each of these is verified and recorded in `isolation.txt`:
     - only loopback exists, with no route;
     - outside names do not resolve and an outside address is unreachable;
     - empty `/run` and `/tmp` replace the host's.
   - The run's hosts file points the four names the program looks up at loopback: its own name,
     `chat.freenode.net`, `www.ipaddressworld.com` and `checkip.dyndns.org`.
   - `feed_v01.py` connects to the program and speaks its January 2009 protocol, read from the release's own
     source. It answers the program's `getblocks` with the list of blocks, and its `getdata` with the blocks.
3. **The verdict** (`analyse.py`). The answer is "yes" only when:
   - the program's block file holds exactly the real blocks, each once and byte-identical;
   - its log reaches every height, naming only real blocks;
   - the binaries and blocks were the checked ones;
   - isolation was verified;
   - the feed completed.

   The log shows only the first 14 hex digits of each hash, so the block file is the decisive check.

Scope: one program and one feeder, on Wine, given these blocks.

The first attempt on the same day stopped at height 3,408, when the feeder's send timed out while the program was
busy. Sends now wait for the program; the second attempt is the one recorded.

## Run it yourself

You need:
- Linux or WSL, with unprivileged user namespaces allowed;
- Wine with 32-bit support, Xvfb, Python 3, `unshare` (util-linux) and `ip` (iproute2);
- 7-Zip with its RAR codec, to stage the program from the archive.

Some distributions restrict unprivileged user namespaces by default; Ubuntu 24.04 does through AppArmor. On
WSL with Ubuntu:

```bash
sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install -y wine wine32:i386 xvfb
```

Then, from the repository root (on Windows the scripts call WSL themselves):

```bash
python tools/fetch.py                   # the release archive
python replay/fetch_chain.py            # the chain; writes artifacts/chain/ and replay/CHAIN.json
python replay/fetch_chain.py --check-only
python replay/run_replay.py             # the run and the verdict; writes replay/RESULT.json
python replay/test_replay.py            # tests that need neither Wine nor the network
```

`ISOLATION_ONLY=1` makes `inside_namespace.sh` stop after the isolation checks and print them.

Each run keeps its evidence in `artifacts/replay-<time>/`: the program's `debug.log` and `datadir/`, the feeder's
log, `isolation.txt`, `environment.txt` and `inputs.sha256`.
The driver analyses the evidence and writes `replay/RESULT.json` only after the isolated command succeeds.
A failed command keeps its exit status and any evidence already copied to the run directory.
