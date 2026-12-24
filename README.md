# epochnet

An experimental alternative to IP addresses, built on **epoch keys**.

On IP, an address is a number someone hands you: an ISP, DHCP, a registry. On epochnet, nobody assigns addresses. A node derives its own from its key and the current time window (the *epoch*), so the address changes every epoch, and every address can be checked: it's backed by a signature from the key that owns it. To reach someone you need their **card** (their public key), not their address. The network works out where that card lives right now.

This is a playground for a different way of addressing and routing, not an anonymity network. It runs over UDP, or directly on Ethernet with no IP at all.

## The core idea

| | IP address | Epoch address |
|---|---|---|
| Who hands it out | ISP / DHCP / registry | Nobody: derived from your key |
| How long it lasts | Until reassigned | One epoch (5 min by default) |
| What it's tied to | Where you plug in | Your key and the clock |
| Spoofing | Possible without extra layers | Not possible: every address has a signed cert |
| Encryption | A separate layer (TLS, IPsec) | Built in: the address comes with a key |
| How you find someone | DNS name → IP | Name or card → this epoch's address → Kademlia lookup |
| Names | Registrars, one owner per name | A decentralized registry: one holder per name, leases, release, anti-squatting costs |

## How it works

**Identity.** Each node has one long-lived Ed25519 key. The public half is its **card**, which you share like a phone number.

**Epoch.** `epoch = floor(unix_time / epoch_secs)`. Every node with a roughly right clock agrees on it.

**Address.** `addr = BLAKE3-derive("epochnet v1 address", card ‖ epoch)`, truncated to 128 bits and written `ek1:xxxx.xxxx…`. It's a pure function, so anyone with the card can compute it.

**Epoch keys.** Each epoch also gets its own X25519 key, from a one-way chain (`seed[e+1] = BLAKE3(seed[e])`). Old seeds are overwritten as the chain moves forward. So a node compromised today hasn't given away last epoch's traffic keys.

**Epoch cert.** The node signs "this card holds this epoch key for epoch E". It announces both this epoch's cert and the next one's ahead of time, so the network is ready before the boundary.

**Packets** are sealed end to end with ChaCha20-Poly1305, using a key from X25519 between the two ends' epoch keys. The header is authenticated except for the TTL (hop limit), which relays decrement. Relays can route a packet but can't read or change it.

## Routing: a Kademlia-style table

Each node has two identifiers, derived from its card:

| | Routing ID | Epoch address |
|---|---|---|
| Derived from | the card | the card and the epoch |
| Changes | never | every epoch |
| Used for | your place in the routing table, and envelopes between cables | addressing and sealing the traffic itself |

The split gives you the best of both. The network's shape is stable: neighbors, routes and the nodes storing a name don't move. Meanwhile the traffic keeps everything epoch keys give you: fresh keys and addresses each epoch, and old keys deleted.

- **Distance** between two routing IDs is their XOR.
- **Table:** 128 buckets, sorted by how many leading bits a contact shares with you. Each holds at most **8** contacts. You know a few nodes in each far region and everyone in your immediate neighborhood, so the table grows with log(network size).
- **Old contacts win.** A full bucket keeps its long-lived contacts unless the oldest goes quiet (classic Kademlia).
- **Lookup:** to reach a card, compute its routing ID. Ask the 3 contacts you know closest to it, "who do you know near X?". Each answers with up to 8 signed certs and how to reach them. Keep asking the closest ones you haven't asked yet. Once you have X's cert, talk to it **directly**.
- **Joining:** say hello to one bootstrap peer (retried every second until it answers). Look up your own routing ID to find your neighbors. Then **refresh every farther bucket** with a lookup for a random address in its range, so you know someone in every region.
- **Introductions:** when you hear about a contact that fits in a bucket with room, you say hello. Neighborhoods fill quickly instead of waiting for the periodic refresh.
- **Widening:** if a lookup gets stuck among nodes that don't know the target's region, it asks the next-closest contacts it hasn't tried (up to 2 extra rounds). A miss also triggers a refresh of that part of the table.
- **First contact:** the target of a lookup usually hasn't heard of you, so the first packets carry your signed cert. The receiver can then decrypt and answer.
- **Epoch change:** traffic addresses and keys change, but routing IDs don't, so the table keeps its shape. Contacts announced next epoch's keys in advance, so nothing needs looking up again. The only contacts dropped are ones that didn't announce. (Before the routing-ID split, every epoch change reshuffled every table in the network.)
- **Forwarding:** an envelope with no known route goes to the contact XOR-closest to its destination's routing ID, provided that contact is closer than you, so every hop makes progress.
- **Split horizon:** a node never offers "reach X via me" when its own route to X leads back toward the asker, and never forwards an envelope back out the port it came in on. Without this, two routers can bounce a packet between them until its hop limit runs out; that happened in testing.

```
epochnet demo 200

200 nodes. Each one is told only the seed's UDP address.
200/200 joined
joined in 7.9s: tables avg 26.1, max 45 contacts (of 199 other nodes)
node 1's buckets (shared prefix bits : contacts): 0:8  1:8  2:3  3:2  4:2  5:2
  -> 8 picked from each big far-away region, everyone in the small nearby ones

epoch 499408: 10 sends between random nodes, by card only
  10/10 delivered (10 direct); 6 lookups needed, 10.2 queries each on average

epoch 499409: every address changed, routing IDs didn't. Tables kept 5638 of 5638 contacts, no reshuffle.
  lookup queries in the moments after the change: 0 across all 200 nodes
  10/10 delivered (10 direct); 9 lookups needed, 10.6 queries each on average
```

## Streams: reliable data of any size

Datagrams are single packets. For anything bigger there are **streams**: reliable, ordered byte streams between two cards.

- **Tied to cards, not addresses.** A transfer keeps going straight through an epoch change (tested with 3 MB flipping epochs mid-stream).
- **Chunking and acks:** data goes out in 1,100-byte chunks. The receiver acks "next chunk I need" plus a 64-bit bitmap of the chunks it already has past that (selective ack), so only the missing chunks are resent.
- **Congestion control,** TCP-style: slow start, then +1 chunk per round trip, halving on loss. A chunk is resent when three later chunks are acked (fast retransmit), or on a timeout with backoff. A stream gives up after 10 tries and reports a reset.
- **Tested** with 15% packet loss in each direction (250 KB delivered intact), 600 KB between far nodes found by lookup, and 2 MB to a name in the 200-node demo.

Using it: `send_bulk(card, bytes)` for one-shot transfers, or `open_stream` / `stream_write` / `stream_finish` with events (`Opened`, `Data`, `Finished`, `Delivered`, `Reset`). The CLI sends long messages as streams automatically, and `/send <who> <file>` transfers files.

## Names: a decentralized registry without squatting

Names like `alice.ek` work like domains: **one holder per name**, nobody can take it while it's held, and the holder can give it up for someone else.

**The rules** (every operation is signed by the card it concerns):

| Operation | Who | What happens |
|---|---|---|
| **Claim** | anyone, *only if nobody holds the name* | registered for one lease (288 epochs, about a day) |
| **Renew** | only the holder | lease extended; your node does this automatically at half-life |
| **Release** | only the holder | the name is free for anyone, immediately |
| *(expiry)* | nobody | an unrenewed lease runs out and the name frees itself |

**Against squatting.** Holding a name you use is cheap. Hoarding names is a continuous cost:

- **Short leases.** Holding a name means being online at least about once a day. Abandoned names come back.
- **Renewals must come from the holder's own live node.** Storers accept claims and renewals only over an authenticated link from that exact card, never forwarded. A list of signed renewals sitting on a server doesn't keep names alive.
- **Every claim and renewal costs proof-of-work:** about a second for a claim (0.6s measured in the demo) and about a sixteenth of that for a renewal, on a normal name. Thousands of names means burning CPU around the clock.
- **Short names cost more,** 4× per character under 6. `x.ek` is about 1,000× harder to take and keep than `alice.ek`, so the most desirable names are the most expensive to sit on.

**Against spoofing:**

- **Signatures** mean nobody can forge a claim, renewal or release for another card. A dishonest node can only lie by omission ("never heard of it").
- **Storers enforce one holder.** The nodes nearest the name's key refuse any claim while it's held. A modified node that skips the "is it free?" check is still refused, and told it lost.
- **Majority everywhere.** A lookup asks 5 storers and goes with the majority, flagging any disagreement. At each epoch change storers hand registrations to the new storers, which settle by vote. A storer replaces the registration it holds only if a competitor has strictly more votes, so a single liar can't flip a name, even with a backdated claim.
- **Positions can't be chosen.** A node's address is a hash of its key and the epoch, and it changes every epoch. To control a name's storers at a hand-over, an attacker needs a large share of the whole network, not a few well-placed nodes.
- **Pinning** remains the last line. The first card you see for a name is pinned. If the name later points at another card (say it was released and someone else claimed it), you're warned and nothing is sent until you accept the change.

**The honest limit.** Perfect "first come, first served" ordering, with no possible dispute, needs a global ledger like Namecoin or ENS. This registry makes hijacking expensive and visible rather than impossible: an attacker controlling a large fraction of the network could still win a dispute. If that ever matters, a ledger could slot in underneath the same rules.

```
carol$ epochnet node --udp ... --name carol
  you hold carol.ek (lease ends in about 24h, renewed automatically while you run)

dave> /claim carol
! carol.ek is taken by 8a543951 (lease ends in about 24h)

alice> @carol.ek hi carol, found you by name
  carol.ek is 8a543951 (pinned; lease ends in about 24h)

carol> /release carol
  released carol.ek; anyone can claim it now

dave> /claim carol
  you hold carol.ek (lease ends in about 24h, renewed automatically while you run)
```

(A real run: four processes, alice on raw Ethernet only, the others on UDP, bob bridging.)

## Apps that run natively on epochnet (no IP anywhere)

These programs talk to epochnet directly, so they work straight over an Ethernet cable with `--raw` and no IP stack involved at all. If the machine's daemon is running (next section), they use it. Otherwise, or given any network option (`--raw`, `--udp`, `--peer`, `--key`, or `--own-node`), each runs a node of its own. "Who" is a name like `files.ek` or a full card.

| Command | What it does |
|---|---|
| `epochnet ping <who>` | Round-trip times and loss. Every node answers, like a machine answering ping (`--count`, `--size`). |
| `epochnet speed --serve` / `epochnet speed <who>` | A throughput test over a reliable stream, in MB/s and Mbit/s (`--mb N`). |
| `epochnet share <folder> --name files` / `epochnet get <who> [file]` | A small file server: list a share, download from it (`--out dir`). Files of any size stream to and from disk in pieces (a 700 MB file transfers with about 60 MB of memory on each end); a download goes to a `.part` file and is renamed once every byte has arrived. Only plain top-level files are served; paths and hidden files are refused. |
| `epochnet irc-server --name chat` / `epochnet irc --server chat.ek --nick you` | IRC chat: channels, private messages, topics, names, whois. Every user's host is the start of their card, so nobody can pretend to be someone else. |
| `epochnet irc --server chat.ek --bridge 127.0.0.1:6667` | Use a normal IRC app (irssi, HexChat, WeeChat) over epochnet: connect it to that local address. |

A real run: every program on its own virtual Ethernet port, all plugged into one virtual switch (a Linux bridge), raw Ethernet only:

```
$ epochnet ping chat.ek --raw x4
56 bytes from chat.ek: seq=0 time=2.35 ms hops=0
...
4 sent, 4 received, 0% loss    rtt min/avg/max = 2.22/2.89/3.55 ms

$ epochnet get files.ek --raw x5
files on files.ek:
       3000000  photo.bin
            21  readme.txt
$ epochnet get files.ek photo.bin --out dl --raw x6
saved dl/photo.bin (3000000 bytes in 0.59s, 5.1 MB/s)          # checksum matched

$ epochnet speed speed.ek --mb 30 --raw x7
30 MB delivered and acknowledged in 4.69s = 6.4 MB/s (51 Mbit/s)

alice (irc client)                                 bob (irc client)
* alice (ffca3684.card) joined #epoch              * alice (ffca3684.card) joined #epoch
[#epoch] <alice> hello bob, this is alice ...      [#epoch] <alice> hello bob, this is alice ...
[#epoch] <hexuser> hi from a plain IRC client,     -> *alice* hi alice, private reply from bob
          bridged over epochnet                    * alice quit (bye)
*bob* hi alice, private reply from bob
```

`hexuser` was a plain IRC connection through `--bridge`, doing exactly what irssi or HexChat does. Those speeds come from a virtual switch on a shared two-core test machine; real hardware should do better.

## One node per machine: the daemon and service ports

Like TCP and UDP, epochnet has **ports**: every stream starts with the 16-bit port it's for, and datagrams can carry a port too, so one node can run many services. The built-in apps use 21 (files), 5201 (speed), 6667 (IRC), and 0 for `epochnet node`'s chat and `/send`. A stream to a port nobody serves is refused.

`epochnet daemon` runs the machine's node in the background (same network options as `epochnet node`) and listens on a Unix socket, `$XDG_RUNTIME_DIR/epochnet.sock` or `/tmp/epochnet-<uid>.sock`, readable only by you. Programs connect to it instead of running their own node, so they all share one identity, one routing table and one set of names:

```
epochnet daemon --peer 203.0.113.5:7700        # or --raw all, --udp ..., from the config's [daemon] section
epochnet share ~/Public --name files           # these now go through the daemon:
epochnet irc-server --name chat                #   one card, both names, two services
epochnet get files.ek photo.jpg
```

A program `listen`s on the ports it serves and gets only the streams and datagrams for those ports; one program per port. When it exits, its streams are reset, its ports are freed, and the names it claimed are released. A real run: two daemons standing in for two machines. A file share, an IRC server and a speed server shared one daemon's node. Through the other daemon, a 50 MB download (checksum matched), ping, a speed test and IRC chat all worked.

**Writing your own program.** Code against the `epochnet::net::Net` trait. `epochnet::daemon::Client::connect(&default_socket())` gives you one that uses the daemon, and `epochnet::net::Local::new(node)` one with its own node. Both offer the same calls: `listen`, `reach` (a name or card), `open`, `write`, `finish`, `reset`, `backlog`, `send_dgram`, `ping`, `claim`, `release`, and events for streams, datagrams, echoes and claims. The socket protocol is documented at the top of `src/daemon.rs`, so programs in other languages can speak it directly.

## Virtual network interface: ordinary programs over epochnet

`--tun ek0` (Linux, root) creates a network interface, so programs that know nothing about epochnet use it anyway: ping, ssh, web browsers, games, file sharing.

- **IP addresses exist only here.** Without `--tun` a node has no IP addresses at all and doesn't show any; with it, every card has fixed IP addresses, derived from its routing ID: an IPv6 address in `fdec::/16`, and an IPv4 address in `100.64.0.0/10` for programs and systems without IPv6. Both ranges are private, so they don't clash with the internet.
- **Packets to those addresses travel over epochnet,** sealed end to end. They can cross UDP, raw Ethernet, or both through routers.
- **No faking addresses.** A packet is delivered only if its source address belongs to the card that actually sent it.
- **Unknown addresses are looked up.** Addresses come from routing IDs, so a lookup finds the owner of an address you've never seen, like ARP but across the whole network. Packets wait briefly meanwhile.
- **Full-size packets.** IPv6 needs 1,280-byte packets; ones that don't fit in a single epochnet packet are sent in pieces and reassembled.
- **Names in DNS.** A built-in DNS server answers `alice.ek` with Alice's address, from the registry and your pins. If a name has moved to a card other than the one you pinned, it refuses rather than redirecting you quietly. The default is `127.0.0.1:5353`, set with `--dns`. On systemd systems, `resolvectl dns ek0 127.0.0.1:5353` plus `resolvectl domain ek0 '~ek'` should send `.ek` lookups to it; I haven't been able to test those two commands here.

A real run: two network namespaces (separate network stacks, like two computers) joined only by a virtual Ethernet cable running epochnet in raw mode, so there's no IP on the wire at all:

```
alice$ ping bob.ek
PING bob.ek (100.86.25.66) 56(84) bytes of data.
3 packets transmitted, 3 received, 0% packet loss
rtt min/avg/max/mdev = 4.667/5.538/6.232/0.651 ms

alice$ curl http://bob.ek:8080/          # stock python3 -m http.server on bob's side
<h1>hello from bob, over epochnet</h1>

alice$ curl -o got.bin http://bob.ek:8080/big.bin
2000000 bytes in 0.293879s               # checksum matched
```

That run used IPv4, because this test machine's kernel has IPv6 switched off at boot. The IPv6 path, including full-size packets, the spoofing check and lookup by address, is covered by the test suite, but hasn't run with real programs yet.

## Behind home routers: NAT hole punching

Over UDP across the internet, most machines sit behind a home router that drops packets they didn't ask for. So two home machines can't just send to each other, even when a lookup gives each the other's public address. epochnet punches through:

1. A finds B at the public address a mutual contact R reported (usually a public seed), but hasn't heard from B itself.
2. A asks R to tell B "A is trying to reach you, from here". R fills in A's public address as R sees it.
3. B greets that address. B's router now lets A in, and A's own packets have already opened A's router for B. From then on they talk directly.
4. If that hasn't worked within 3 seconds (some routers make it impossible), A sends through R instead, and stays on that relayed route until B is heard from directly.

Tested two ways. In a simulated internet in the test suite, the stream arrives directly through "cone" routers. Through symmetric routers it arrives through the seed. With punching switched off, the cone case fails outright. Then on real Linux NAT (`iptables MASQUERADE` with a normal home-router firewall, in network namespaces), a 5 MB download between two machines behind separate routers went directly between the routers in 1.2 s. The seed carried about 30 control packets. With punching switched off, the same download only went direct after about 7 s, when B happened to look A up on its own.

## Routers, gateways and mixed media

A node can run several transports at once: any mix of Ethernet ports and UDP. Such a node is automatically a **router** between them.

- **Announcements stay on their own cable,** like ARP: each node's table holds only the neighbors it can reach directly.
- **Everything else crosses routers in envelopes.** A packet for a node on another cable is wrapped in a routed envelope (`[ttl][destination][source][packet]`), and routers forward it by destination.
- **Routers learn the way back from each envelope's source,** the way a switch learns MAC addresses, so answers find their way home.
- **When the way onward runs through another router, envelopes nest,** and each router unwraps one layer.
- **Lookups work across cables:** a node asks nodes on other cables through envelopes, so finding a card or a name doesn't depend on any router happening to know the answer.
- **"Via me":** when a lookup reply mentions a node the asker can't reach on its own medium, the replying node offers itself as the way through.

**Tested** in two ways:

- **In the test suite,** with an in-memory Ethernet switch (no root needed): messages, a 200 KB stream and a name registration across 2 routers and 3 cables, and a message across 4 routers and 5 cables.
- **With real processes on three virtual Ethernet cables:**

```
alice ─cable1─ R1 ─cable2─ R2 ─cable3─ carol      (no IP or UDP anywhere)

alice> @carol.ek hi carol, two routers and no IP in between
  carol.ek is 3f09e140 (pinned; lease ends in about 24h)
alice> /send carol.ek blob.bin
  blob.bin delivered to carol.ek in 0.6s (880 KB/s)

carol: [a568a16f 2 hops] hi carol, two routers and no IP in between
carol: [a568a16f] sent you blob.bin (500000 bytes), saved to recv/blob.bin
```

Both routers forwarded about 1,040 packets each, with zero drops, and the file's checksum matched. A gateway between raw Ethernet and UDP works the same way. Tested earlier: a raw-only node and a UDP-only node exchanged messages and files through one.

## Raw Ethernet (optional): no IP at all

UDP is the everyday transport, since internet providers only carry IP. Raw Ethernet is the option for networks you wire yourself.

`--raw <iface>` puts epochnet frames straight onto the cable, with EtherType `0x88B5` (IEEE's local experimental type). There is no IP header and no UDP. MAC addresses handle the single link; epoch addresses handle everything above it. Repeat `--raw` for several ports, or use `--raw all` for every wired Ethernet port that's up.

- **Zero config** on a LAN: announcements go to the broadcast MAC.
- Needs Linux and root or `CAP_NET_RAW` (`sudo setcap cap_net_raw+ep target/release/epochnet`).
- Frames don't cross ordinary IP routers; an epochnet node with two ports routes between cables instead, and a node with a port plus UDP links your cable to the internet. Some Wi-Fi access points drop unknown EtherTypes, so wired is the safe choice.
- **Tested on Linux virtual Ethernet cables (veth pairs).** They carry real Ethernet frames, but I haven't tried two physical machines and a switch yet.

On the wire, it's Ethernet with nothing in between:

```
32:da:f6:6a:ac:fc > ff:ff:ff:ff:ff:ff, ethertype Unknown (0x88b5), length 153:
  0x0000:  0201 00ae c30a 190c ...     <- epochnet version, announce, cert...
```

## Tested (`cargo test`, 86 tests)

- **Kademlia:** bucket placement, XOR ordering, full buckets keep live contacts, refresh addresses land in the right bucket. Bounded tables in a 60-node network. Lookup then direct delivery across 40 nodes (stress-run 30× without a miss). Join retries until a late seed appears. Greedy XOR forwarding. Tables survive an epoch change. Unsolicited replies are ignored.
- **Streams:** clean transfer, a dropped frame every 5, 15% real packet loss each way, 600 KB to a node found by lookup, 3 MB across an epoch change, unreachable peers reset, no writes after finish.
- **Name registry:**
  - Claim then resolve then send.
  - A taken name can't be claimed.
  - A squatter skipping the free-check is refused and told it lost.
  - Forged, relayed, and thief-signed operations are refused.
  - A release frees the name for someone else.
  - The name survives its owner going offline across an epoch change.
  - An abandoned name expires and can be claimed.
  - The owner renews automatically.
  - One backdated liar can't flip a registration.
  - A claim made before joining completes after.
  - Plus: name rules, short-name pricing, claims without enough work, replays and backdating, the majority/live settle rule, and pin logic.
- **Routing IDs:** stay the same while epoch addresses change; after an epoch change tables keep at least 90% of contacts with the same bucket shape, and no neighbor search is needed. Greedy forwarding of envelopes toward a routing ID.
- **Routing across cables** (in-memory Ethernet switch): announcements stay on their cable; message and reply across 2 routers; 200 KB stream across cables; a name registered on one cable is resolved, and refused to a second claimant, on another; a message across 4 routers and 5 cables.
- **Virtual interface:** addresses from cards (IPv6 and IPv4); a full-size 1,280-byte IPv6 packet crosses in pieces and reassembles intact; IPv4 packets likewise; spoofed source addresses are dropped (both families); the owner of an unknown address is found by lookup; DNS query parsing and A/AAAA answers.
- **Apps:** every node answers ping; a reply after the request has finished (request/response over one stream); IRC protocol (registration, nickname rules, channels, private messages and errors, topic/list/who/whois, quit and nick-change announcements, the handshake standard IRC apps use); a full chat over a real epochnet network (register, join, message tagged with the sender's card, quit).
- **Security basics:** tampered packets, replays, stale epochs, expired TTLs and strangers trying to read are all rejected.
- **Config:** sections apply only to their command; keys load from hex or a file; key files are created owner-only and never overwritten.
- **Fuzzing:** a structure-aware fuzzer builds valid packets of every kind (signed announcements, lookup replies matching real queries, payloads sealed with the real session key, nested envelopes, name operations, stream frames, IP pieces), mutates them and feeds them to a node, plus the IRC server. About half get past authentication, so the parsers behind the crypto are exercised too. 3 million cases ran without a panic; CI runs another 300,000 with a new seed on every push. Run it yourself with `epochnet fuzz [cases] [seed]`.

The exact byte layout of every packet is written down in [PROTOCOL.md](PROTOCOL.md).
- **Daemon and ports:** two programs on one daemon can't take the same port; a stream to a port nobody serves is refused; streams both ways between a daemon program and a standalone node; a datagram reaches the program on its port with the sender's port; ping through the daemon; a name claimed by a program resolves to the daemon's card; ports are freed when a program exits; a second daemon on the same socket is refused; the socket is removed on exit. The IRC test runs over the same `Net` interface.
- **NAT traversal:** a simulated internet with home routers (unsolicited packets dropped, cone or symmetric port mapping). Through cone routers a stream crosses and ends up direct; through symmetric ones it crosses via a relay. With punching off, the cone case fails (the control).

## Watching it in Wireshark

`wireshark/epochnet.lua` decodes epochnet both on raw Ethernet (EtherType 0x88B5) and over UDP (port 7700, and any other port it recognises). Copy it into your Wireshark plugins folder (`~/.local/lib/wireshark/plugins/` on Linux, `%APPDATA%\Wireshark\plugins\` on Windows) and filter on `epochnet`. You see announcements, lookups and their replies, contacts with their links, name records, routed envelopes with the packet inside, and the epoch addresses on sealed packets. Payloads stay encrypted.

```
ANNOUNCE 7eef728c… epoch 5993758
FIND_NAME c1b08dab… (query 90fc7ff5)
NAMES files.ek
DATA ek1:5bdf.77eb → ek1:58d7.6fa6, 132 sealed bytes, ttl 8
ROUTED 6be58b25…→c78cdced… [FIND 6be58b25… (query 7d3b0fe2)]
```

Tested with tshark 4.2 on captures of real traffic over UDP and over three raw Ethernet cables joined by two routers. Wireshark won't run Lua plugins when started as root, so capture as root if you need to (or with `dumpcap`) and open the file as your normal user.

## Download

Ready-made static binaries for Linux (x86_64, Raspberry Pi 64-bit `arm64`, Raspberry Pi 32-bit `armv7`) are on the [Releases](../../releases) page. They have no glibc dependency, so they run on any Linux distribution of that architecture. Each one is built by GitHub Actions whenever a version tag is pushed; every push also runs the full test suite and clippy.

## Usage

```
cargo run --release -- init                   # a key and a starter config in ~/.config/epochnet
cargo run --release -- keygen [--save [file]] # new identity: secret + card (or save it to a key file)
cargo run --release -- addr <card> [secs]     # a card's address for last/this/next epoch
cargo run --release -- demo [nodes]           # Kademlia network demo (default 200)
cargo test
```

Running real nodes:

```
# seed
epochnet node --udp 0.0.0.0:7700
# anyone else, joining through the seed
epochnet node --udp 0.0.0.0:7700 --peer <seed-ip>:7700
# optional: a machine on a cable with no IP at all
sudo epochnet node --raw eth0
# a router between two cables
sudo epochnet node --raw eth0 --raw eth1        # or: --raw all
# a node with a virtual interface: ping / ssh / curl alice.ek
sudo epochnet node --udp 0.0.0.0:7700 --peer <seed-ip>:7700 --tun ek0
# a gateway from a cable to the UDP network
sudo epochnet node --raw eth0 --udp 0.0.0.0:7700 --peer <seed-ip>:7700
```

Start with `--tun ek0` for the virtual interface (and `--dns` to choose where `.ek` names are answered), `--name alice` to register a name once joined, `--names pins.txt` to remember names between runs, and `--recv <dir>` to choose where received files go (default `./received`).

Inside a node, *who* is a name (`carol.ek`), a full card, or a few hex characters of a card you already know:

- `@<who> message` sends a message; long ones go as a stream automatically
- `/send <who> <file>` sends a file (saved on the other side under its base name, never overwriting)
- `/claim <name>` registers a name if it's free (and says who holds it if not); `/release <name>` gives it up
- `/whois <name>` shows the holder and lease; `/pin <name> <who>`, `/unpin <name>` and `/names` manage what names mean to you
- `/ip <who>` shows anyone's IPv6 and IPv4 addresses (only with `--tun`)
- `/find <card>`, `/table`, `/routes`, `/card`, `/addr`, `/stats` and `/quit`

Every node must use the same `--epoch` (default 300s). Use `--key` (the secret's hex, or a key file) to keep your identity across restarts.

### Config file

`epochnet init` writes a key file (readable only by you) and a starter config to `~/.config/epochnet/` (or `$XDG_CONFIG_HOME/epochnet/`). The config holds command-line options, one per line, without the dashes. Lines before any `[section]` apply to every command, and `[node]`, `[share]`, `[irc]`... apply only to that command. Options typed on the command line come after the file's: a single-value option you type wins, repeatable ones add up. `--config <file>` uses another file and `--no-config` skips it.

```
epoch 300
peer 203.0.113.5:7700

[node]
key ~/.config/epochnet/key
udp 0.0.0.0:7700
name alice
names ~/.config/epochnet/pins
```

With that, plain `epochnet node` starts with your identity and settings. Apps get a fresh identity each run unless their own section gives them a key; two programs must never use the same key at the same time.

As a library:

```rust
let mut node = Node::udp(Identity::generate(), Clock::new(300), "0.0.0.0:7700")?;
node.add_peer(Link::Udp("203.0.113.5:7700".parse()?));
node.announce()?;
node.send(&friend_card, b"hi")?;            // looks them up if needed
node.send_bulk(&friend_card, &big_file)?;   // reliable stream, any size
node.claim_name("me")?;                      // outcome in take_claim_results(); renewed automatically
node.release_name("me")?;                    // free for anyone again
node.resolve_name("alice")?;                 // holder arrives in take_name_results()
loop {
    node.tick()?;                            // epochs, announces, table refresh
    for msg in node.poll()? { /* msg.from is a verified card */ }
    for card in node.take_failed() { /* nobody could find them */ }
}
```

## Trade-offs and open problems

- **Right after a mass join** (all 200 demo nodes switching on in the same instant), an occasional lookup in the first seconds comes back empty, until neighborhoods fill in; it's fine in every later round. **Tables can also have gaps right after joining.** In a mass join some middle buckets can stay empty for a while. Lookups still succeed (widening routes around the gap), and the periodic refresh every 30s fills it. The demo only waits a few seconds, so you may see an empty bucket or two in its output.
- **IPv4 addresses can collide.** Only 22 bits of a routing ID fit in an IPv4 address, so in a network of a few thousand nodes two cards can share one. epochnet then refuses to guess, and you use the IPv6 address or a name. IPv6 addresses carry 112 bits and don't collide.
- **The IRC server is a minimal one:** no channel operators, bans or modes, and no message history.
- **The virtual interface is Linux-only** for now, and needs root (or CAP_NET_ADMIN) and the `ip` command. macOS and Windows have their own tunnel APIs.
- **Routing IDs are stable, so they're trackable.** Anyone who sees envelopes between cables can follow one node's routing ID over time, the way IP addresses can be followed. Traffic on a single cable uses epoch addresses only. This is a deliberate trade for a stable network, in line with epochnet being an addressing layer rather than an anonymity network.
- **Routes through other cables are re-learned each epoch.** Relayed contacts don't pre-announce their next-epoch keys, so the first message to one after an epoch change needs a lookup.
- **Clock agreement.** Nodes more than one epoch apart can't reach each other.
- **Hole punching needs a mutual contact that both sides reach directly** (a public seed is the usual one), and it fails through routers that pick a new public port per destination ("symmetric NAT", common on mobile networks). It also fails through routers that answer unsolicited packets themselves instead of dropping them. In all those cases traffic relays through the mutual contact, which costs that node's bandwidth.
- **Sybil and eclipse attacks.** Anyone can make keys, so a lot of fake nodes can crowd a region of the table. Certs stop them from impersonating real cards, but not from dropping lookups. S/Kademlia-style disjoint lookup paths would help.
- **The route cache** (certs picked up while answering lookups) is capped at 4,096 entries and cleared each epoch. The table itself stays small.
- **Single packets top out** around 1,300 bytes; anything larger should go as a stream. The CLI does this automatically.
- **`epochnet node`'s `/send` keeps a whole incoming file in memory** until it finishes. `share`/`get` stream to disk; use them for big files.
- **The daemon has no `--tun` yet.** Run `epochnet node --tun` for the virtual interface. That's a second node with its own card next to the daemon.
- **Protocol version 3** (ports) doesn't talk to version 2 builds; update every machine together.
- **Streams have no receiver-driven flow control** beyond a 4,096-chunk buffer (about 4.5 MB). A fast sender to a slow app can fill it.
- **Names: the first look-up is trust on first use.** Pins protect you after that. A brand-new name in the seconds after it's claimed is the easiest to dispute, because fewer storers have it yet.
- **Leases are counted in epochs** (288), so with a longer `--epoch` a lease lasts longer. Claim and renewal work are constants in `names.rs` (`CLAIM_BITS`, `RENEW_BITS`), tuned for one desktop CPU.
- **No per-person name limit.** A decentralized network can't see all the names one card holds, and anyone can make new cards. Cost scales per name instead.
- **Return paths are learned, not authenticated.** A node can send envelopes with a fake source and misdirect a router's replies for that address. Contents stay sealed, so this lets someone drop traffic, not read it.
- **Envelopes nest once per router** whose own way onward runs through another router. Each layer costs 35 bytes, so very deep detours eventually exceed the packet size limit and are refused.
- Not audited.

## License

MIT. See [LICENSE](LICENSE).
