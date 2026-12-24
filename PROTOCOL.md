# epochnet wire protocol, version 3

This describes every byte epochnet puts on the wire, precisely enough to write
another implementation or a packet decoder. The Rust code in `src/` is the
reference. Where this document and the code disagree, the code wins and this
document has a bug.

All integers are **big-endian**. Sizes are in bytes. `‖` means concatenation.

## 1. Carriers

An epochnet packet is carried as one of these:

| Carrier | How | Max packet |
|---|---|---|
| UDP | one packet per datagram, any port (7700 is customary) | 1400 |
| Raw Ethernet | one packet per frame, EtherType **0x88B5**, no IP. Sent to the destination MAC, or to `ff:ff:ff:ff:ff:ff` for announcements | 1400 (fits a 1500 MTU) |

The packet starts directly after the UDP header or the Ethernet header. There
is no extra framing.

## 2. Names for things

| Term | Size | Definition |
|---|---|---|
| card | 32 | An Ed25519 public key: a node's permanent identity |
| epoch | 8 (u64) | `floor(unix_seconds / epoch_secs)`. `epoch_secs` defaults to 300 and every node on a network must use the same value |
| epoch address | 16 | `BLAKE3-derive_key("epochnet v1 address", card ‖ epoch_be8)[0..16]`. Changes every epoch. Shown as `ek1:` followed by 8 groups of 4 hex digits joined with `.` |
| routing ID (rid) | 16 | `BLAKE3-derive_key("epochnet v1 routing id", card)[0..16]`. Never changes. Used for the Kademlia table position and for routed envelopes |
| name key | 16 | `BLAKE3-derive_key("epochnet v2 name key", name)[0..16]`. Where in the table a name is stored |

`BLAKE3-derive_key(context, material)` is BLAKE3's key-derivation mode with
the context string given.

**Epoch window.** A packet for epoch `e` is accepted when
`now − 1 ≤ e ≤ now + 1` (GRACE = 1).

### 2.1 Epoch keys

Each node keeps a ratchet seed `s[e]` (32 random bytes when it starts) and
moves it forward every epoch:

```
s[e+1]  = BLAKE3-derive_key("epochnet v1 ratchet", s[e])
dh[e]   = X25519 secret  BLAKE3-derive_key("epochnet v1 dh", s[e])
```

Old seeds are erased, so past epoch keys can't be recomputed: this is what
gives forward secrecy.

### 2.2 Epoch certificate (136 bytes)

```
 0   32  card
32    8  epoch
40   32  X25519 public key for that epoch
72   64  Ed25519 signature by card over
         "epochnet v1 cert" ‖ card ‖ epoch_be8 ‖ dh_public
```

The address a cert speaks for is `epoch_address(card, epoch)`. A receiver must
check the signature before using a cert.

### 2.3 Session key and sealing

For a packet from source address `src` to destination address `dst` in epoch
`e`:

```
shared = X25519(my dh[e], their dh_public from their cert for e)
key    = BLAKE3-derive_key("epochnet v1 session",
                           shared ‖ e_be8 ‖ min(src,dst) ‖ max(src,dst))
```

`min` and `max` compare the 16-byte addresses as byte strings, so both sides
get the same key. Payloads are sealed with **ChaCha20-Poly1305** under that
key. The nonce is 12 random bytes. The associated data is the packet header
(§4.2) with the ttl byte set to 0, so relays can lower the ttl without
breaking the tag. Receivers drop any (epoch, nonce) pair they have already
accepted, checking only after the tag verifies.

## 3. Common header

Every packet starts with:

```
0  1  version   = 3
1  1  type
```

Most types then have a ttl byte at offset 2. A receiver drops packets whose
version isn't 3, and packets shorter than 3 bytes.

| type | Name | Section |
|---|---|---|
| 0x01 | ANNOUNCE | 4.1 |
| 0x02 | DATA | 4.2 |
| 0x03 | FIND | 4.3 |
| 0x04 | NODES | 4.4 |
| 0x05 | DATA_CERT | 4.2 |
| 0x06 | FIND_NAME | 4.3 |
| 0x07 | NAMES | 4.5 |
| 0x09 | ROUTED | 4.6 |
| 0x0a | PUNCH_REQ | 4.8 |
| 0x0b | PUNCH | 4.8 |

`MAX_HOPS` = 8.

## 4. Packets

### 4.1 ANNOUNCE (0x01): "I'm here, on this segment"

```
0    1  version
1    1  type = 0x01
2    1  ttl = 0 (announcements never leave their segment)
3  136  epoch cert
```

Sent every 10 s, for the current epoch and for the next one (so peers can
seal to us the moment the epoch changes). On Ethernet it goes to the
broadcast MAC; over UDP, to known peers. Hearing an announcement directly
makes the sender a direct contact. A receiver drops announcements with ttl ≠ 0
and ones that arrived inside an envelope.

### 4.2 DATA (0x02) and DATA_CERT (0x05): sealed payloads

```
 0   1  version
 1   1  type: 0x02, or 0x05 when a cert follows the header
 2   1  ttl, starts at MAX_HOPS; relays lower it by one
 3   8  epoch
11  16  dst epoch address
27  16  src epoch address
43  12  nonce
55 136  (DATA_CERT only) the sender's cert for this epoch
 …   n  ciphertext of the inner payload (§5)
 …  16  Poly1305 tag
```

The header is bytes 0–54, or 0–190 for DATA_CERT. With the ttl byte zeroed,
it is the AEAD associated data.

DATA_CERT is used when the receiver may not know the sender yet (first
contact after a lookup, or a relayed path). The receiver checks that the cert
verifies and that its address and epoch match `src` and `epoch`.

A node that isn't `dst` relays a DATA packet only along a route it knows, and
only if ttl > 1. Anything that must cross unknown territory goes in a ROUTED
envelope instead.

### 4.3 FIND (0x03) and FIND_NAME (0x06): lookups

```
 0    1  version
 1    1  type: 0x03 (find nodes near target), 0x06 (find a name's record)
 2    8  query ID (random; ties the reply to the query)
10   16  target: a routing ID, or a name key for FIND_NAME
26  136  the asker's current cert
```

Total length is exactly 162 bytes. Answering teaches the responder about the
asker, as in Kademlia. A FIND_NAME for a key the responder stores is answered
with NAMES (§4.5); otherwise it is answered like FIND, with NODES.

### 4.4 NODES (0x04): "these are the nodes I know closest to that"

```
 0  1  version
 1  1  type = 0x04
 2  8  query ID copied from the FIND
10  1  count (≤ 8)
11  …  count entries
```

Each entry is:

```
0    1  kind: 0 = reach it directly at the link that follows
             1 = reach it through me (not reachable on your medium)
1  136  its cert (same epoch as the asker's)
…    …  kind 0 only: a link (§4.7)
```

The responder leaves out routes that lead back toward the asker (split
horizon) and stops adding entries before the reply would exceed the link MTU.
The asker drops replies that don't match an outstanding query to that link.

### 4.5 NAMES (0x07): a name's record

```
 0  1  version
 1  1  type = 0x07
 2  8  query ID
10  …  name state (§6.2)
```

The asker checks the record's signatures and work, and that its name hashes to
the key it asked for. It collects answers from up to 5 storers and settles
between them (see the README).

### 4.6 ROUTED (0x09): envelopes, forwarded by routing ID

```
 0  1  version
 1  1  type = 0x09
 2  1  ttl, starts at MAX_HOPS
 3 16  dst routing ID
19 16  src routing ID (whoever wrapped it)
35  …  a complete inner epochnet packet (any type, including another ROUTED)
```

A router forwards an envelope towards `dst`: along its exact route if it has
one, else back the way envelopes from `dst` arrived, else to the table contact
closest to `dst` by XOR distance (never back where it came from). It drops the
envelope when ttl ≤ 1. Routers also remember `src → (link it arrived on,
hops)`, which is how replies find their way back.

When the envelope reaches `dst`, the inner packet is processed as if it had
arrived on the virtual link "routed from `src`". If the inner packet is DATA,
DATA_CERT or ROUTED, the hops the envelope used (`MAX_HOPS − ttl + 1`) are
subtracted from its ttl, never going below 1. That keeps hop counts and the
loop guard true end to end. Envelopes can nest, up to MAX_HOPS deep.

### 4.7 Link encoding (inside NODES)

| first byte | Then | Total |
|---|---|---|
| 1 | IPv4 address (4) ‖ UDP port (2) | 7 |
| 2 | IPv6 address (16) ‖ UDP port (2) | 19 |
| 3 | MAC address (6), on the segment the reply arrived on | 7 |

A link of a medium other than the one the reply came over is ignored.

### 4.8 PUNCH_REQ (0x0a) and PUNCH (0x0b): NAT hole punching

Two machines behind home routers can't send to each other unasked. When A
wants to reach B at a UDP link that a responder R offered in NODES, and A
hasn't heard from B directly, A asks R to pass a message on:

```
PUNCH_REQ, A → R
 0    1  version
 1    1  type = 0x0a
 2    1  ttl = 0
 3   16  B's routing ID
19  136  A's cert
```

R checks the cert and that it reaches B directly over UDP. It then tells B
where A's packets come from, as R sees them:

```
PUNCH, R → B
 0    1  version
 1    1  type = 0x0b
 2    1  ttl = 0
 3  136  A's cert
139   …  A's link (§4.7), as R saw it
```

B accepts PUNCH only from a link it talks to directly. It answers by greeting
that link with its announcements (§4.1). That opens B's router to A, while
A's own packets to B have opened A's router to B. A re-asks every 0.7 s. If A
hasn't heard from B directly after 3 s, it gives up and sends through R as a
relayed route (hops 1), and keeps doing so for that card until it hears from
B directly. Nodes act on at most 20 of each kind per second, and B greets a
given card at most once per 0.35 s.

## 5. Inner payloads (inside DATA / DATA_CERT)

The first byte of the decrypted payload says what it is:

| byte | Name | Rest |
|---|---|---|
| 0x00 | DGRAM | application datagram bytes (to the default port, 0) |
| 0x01 | PDGRAM | dst port u16 ‖ src port u16 ‖ datagram bytes: a datagram to a service port |
| 0x10 | STREAM | a stream frame (§5.1) |
| 0x20 | NAME_OP | a name operation (§6.1), which must come from the card it names |
| 0x21 | REPLICA | a name state (§6.2): a storer handing a record over at the epoch change |
| 0x30 | IP | a piece of an IP packet (§5.2), for `--tun` |
| 0x40 | ECHO | u32 id ‖ padding. Every node answers it |
| 0x41 | ECHO_REPLY | the ECHO payload sent back unchanged |

Unknown inner types are dropped.


### 5.1 Stream frames

Streams are reliable, ordered byte streams. Each one is identified by
(peer card, u32 stream id), and data is sent in chunks of up to 1000 bytes.

**Ports.** The first two bytes of every stream are the service port it is
for (u16), the way a TCP connection names a port. The receiving node takes
them off and hands the stream to whatever listens on that port, or resets it
if nothing does. Well-known ports: 0 (default: `epochnet node` chat and
files), 21 (files), 5201 (speed test), 6667 (IRC). Version 2 had no port
header, which is why the version number went up.

```
DATA  0x01 (| 0x80 if this chunk ends the stream)
      0  1  0x01 or 0x81
      1  4  stream id
      5  4  chunk sequence number (starts at 0)
      9  …  up to 1000 bytes of data (empty for a bare finish)

ACK   0  1  0x02
      1  4  stream id
      5  4  next chunk expected (everything below it arrived)
      9  8  selective ack: bit i set = chunk (next + 1 + i) arrived
```

```
RST   0  1  0x03
      1  4  stream id
```

The sender keeps a congestion window (starts at 10 chunks, at most 512),
retransmits after an RTO of 200 ms–4 s, and fast-retransmits after selective
acks show a gap. A receiver accepts chunks up to 4096 past the next expected.
A stream ends when both directions have finished and their finishes have been
acknowledged. A peer that stays silent for 30 s, after the maximum number of
retries, gets the stream reset.

### 5.2 IP pieces

```
0  4  packet id (per sender)
4  1  piece index
5  1  piece count (1–255)
6  …  up to 900 bytes of the IP packet
```

Pieces are reassembled for up to 5 s. The receiver checks that the packet's
source address is the sender's own: `fdec:` ‖ rid[0..14] for IPv6, or
`100.64.0.0/10` with the low 22 bits taken from rid's top 22 bits for IPv4.
Anything else is dropped. These addresses exist only on nodes running with
`--tun`.

## 6. Names

Names are 1–32 characters from `a-z`, `0-9` and `-`, not starting or ending with `-`. They are shown with `.ek`
after them.

### 6.1 Name operation

```
0       1  op: 1 = claim, 2 = renew, 3 = release
1       1  name length n
2       n  name
2+n    32  card (the holder)
34+n    4  seq: increases with each op on one registration
38+n    8  epoch the op was made in
46+n    8  lease end epoch (claims and renewals; ≤ epoch + 288)
54+n    8  nonce for the proof-of-work
62+n   64  Ed25519 signature by card
```

The signature, and the proof-of-work, cover:

```
body = "epochnet v2 name op" ‖ op ‖ n ‖ name ‖ card ‖ seq_be4 ‖ epoch_be8 ‖ expires_be8 ‖ nonce_be8
work = number of leading zero bits of BLAKE3-derive_key("epochnet v2 name work", body)[0..16]
```

An op is valid only if `work ≥ required bits`:

| op | Required bits |
|---|---|
| claim | 20 + 2 × max(0, 6 − len(name)) |
| renew | 16 + 2 × max(0, 6 − len(name)) |
| release | 0 |

So short names cost more to take. Leases last 288 epochs (a day at 300 s) and
must be renewed by the holder, who has to be online to do it. A release frees
the name at once.

### 6.2 Name state

```
…  claim op (§6.1)
1  0 = nothing follows, 1 = the latest op on this registration follows
…  (if 1) that op: a renewal or a release with a higher seq
```

Storers apply only ops that continue the registration they hold, or a claim
for a name that is free (released or expired). One holder at a time. How
storers and resolvers settle disagreements is described in the README.

## 7. Timers and limits (informative)

| | Value |
|---|---|
| Announce interval | 10 s |
| Contact considered stale | 35 s without hearing from it |
| Table | 128 buckets of K = 8, XOR distance on routing IDs |
| Lookup parallelism | ALPHA = 3; a query times out after 0.8 s, a lookup after 4 s |
| Name replies listened to | 5 |
| Names handed over | at every epoch change, to the K closest nodes to the name key |
