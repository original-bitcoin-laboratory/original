# Mining: the original program, making new blocks from 2009's block 0

**Chain B** is the chain the release's own `bitcoin.exe` mines when it starts from Bitcoin's block 0
(`000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`) on a closed network. Replay
([`../replay/`](../replay/)) gave the program the blocks of 2009; here it makes new ones.

```
program     bitcoin.exe, libeay32.dll, mingwm10.dll from bitcoin-0.1.3.rar, byte for byte
            (evidence/manifest-v0.1.3.tsv), checked again every time a node starts
nodes       b-node-1 172.16.0.11, b-node-2 172.16.0.12        each started with /gen /datadir=...
peers       found the way the program found them in 2009: over IRC, #bitcoin, at b-irc 172.16.0.2
network     a VirtualBox internal network, obl-b: no route out, no host access
```

## How the program finds its peer, unchanged

The program has no option to name a peer and no list of seed addresses. It finds peers over IRC
(`src/irc.cpp`): it looks up `chat.freenode.net`, connects to port 6667, waits for the server's
hostname-lookup notice, registers with its own address encoded in its nick, joins `#bitcoin` and reads
the other nodes' addresses from their nicks.

| the program | chain B |
|---|---|
| looks up `chat.freenode.net` (irc.cpp 164) | each node's hosts file gives b-irc's address |
| waits for `Found your hostname` / `Couldn't look up your hostname` (irc.cpp 175) | b-irc runs ircd-hybrid, whose notices use those words |
| nick = `u` + its address in Base58Check, 15 characters (irc.cpp 186) | b-irc allows 16 ([`irc/ircd.conf`](irc/ircd.conf)) |
| announces itself only if its address is routable: not 10/8, 192.168/16, 127/8 or 0/8 (net.h 263) | the network is 172.16.0.0/24 |
| takes its address from its own host name (net.cpp 939) | each node's name resolves to its 172.16 address |
| asks two web services for its outside address (net.cpp 148–170) | those names resolve to 127.0.0.1; the lookups fail and the local address stands |
| mines when started with `/gen` (ui.cpp 3021) | each node is started with `/gen` |

## Run it

On the host, with VirtualBox and an Ubuntu Server 24.04 ISO:

```bash
bash mining/vm/create_vms.sh create ubuntu-24.04-live-server-amd64.iso
```

In each guest, while it still has its install-time NAT adapter:

```bash
git clone https://github.com/original-bitcoin-laboratory/original && cd original
sudo bash mining/vm/guest_setup.sh irc        # on b-irc;  node1 on b-node-1, node2 on b-node-2
```

Power the three off, then on the host:

```bash
bash mining/vm/create_vms.sh seal             # removes the NAT adapters; obl-b is all that is left
```

Start b-irc, then each node, and on each node:

```bash
bash ~/original/mining/node/start_node.sh ~/b-node-1        # b-node-2 on the other
```

`start_node.sh` refuses to start unless the three files match the manifest, there is no default route,
an outside address is unreachable, and the four names the program looks up resolve as above. It records
those checks and a binding record (which file is running, as which process, since when) in
`~/b-node-N/runs/<time>/`.

## Records

From the `original` checkout on each guest, capture the node while it is running. This example
is for b-node-1. Use `b-node-2` and `capture-2` on the second guest.

```bash
bash mining/node/capture.sh "$HOME/b-node-1" "$HOME/b-captures/capture-1"
```

A capture holds a fresh binding record, the data directory, `debug.log` and the program's window. It
includes the node's wallet, so captures are kept in private storage; what is published here is the
verifier's report and hashes.

To stop the node after the capture, run `bash mining/node/stop_node.sh "$HOME/b-node-1"` on its guest.

On the verification machine, place the two capture directories under `$HOME/b-captures/` in
private storage. From the `original` checkout, compare the two captures:

```bash
python3 mining/verify_b.py "$HOME/b-captures/capture-1" "$HOME/b-captures/capture-2"
```

To check whether a node only appended blocks since an earlier capture of that same node, give
`--prev` the earlier block file. Here the earlier capture is named `previous-capture-1`:

```bash
python3 mining/verify_b.py "$HOME/b-captures/capture-1" \
  --prev "$HOME/b-captures/previous-capture-1/datadir/blk0001.dat"
```

`verify_b.py` checks, from the bytes: block 0 is 2009's; every hash meets its target; every merkle root
rebuilds; nBits follows the program's own retarget rule (every 2016 blocks, from blocks h−2016 to h−1,
clamped to ×¼…×4, capped at `0x1d00ffff`); and every block's time is after the median of the 11 before it.
It also checks the bound files against the release and reports whether the same process ran from start
to capture. With two captures it compares their chains. With `--prev` it checks that the bytes of the
earlier block file form a prefix of the current file. Its tests
([`test_verify_b.py`](test_verify_b.py)) pass the whole real 2009 chain, including its first difficulty
change at height 32,256, and fail each altered control.

## Rehearsal

[`rehearse/rehearse.sh`](rehearse/rehearse.sh) runs the same node scripts on one Linux machine or WSL:
b-irc and two nodes, each in its own network, hostname, mount and process namespaces, on a private
172.16.0.0/24 bridge with no route anywhere else. It passes only if the nodes find each other over IRC and
connect, one mines a block and the other receives it, each node is captured with `node/capture.sh`, and
`verify_b.py` passes both captures.

Rehearsed on 14 December 2026 under WSL (Ubuntu 24.04, Wine 9.0, ircd-hybrid 8.2.43): the nodes found each
other 33 seconds after starting; b-node-1 mined block 1 (`000000001796e03603c8c1c1747747fdbbfbbe3334592bccb01f4abac8e4d943`)
13 minutes later and b-node-2 accepted it; both captures passed every check, each node still the process it
started as.
