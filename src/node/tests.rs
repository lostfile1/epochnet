use super::*;
use std::thread::sleep;

const HOUR: Clock = Clock { epoch_secs: 3600, offset: 0 };

fn node() -> Node {
    Node::udp(Identity::generate(), HOUR, "127.0.0.1:0").unwrap()
}

fn pump(nodes: &mut [Node], rounds: usize) -> Vec<Vec<Received>> {
    let mut got: Vec<Vec<Received>> = nodes.iter().map(|_| Vec::new()).collect();
    for _ in 0..rounds {
        for (i, n) in nodes.iter_mut().enumerate() {
            n.tick().unwrap();
            got[i].extend(n.poll().unwrap());
        }
        sleep(Duration::from_millis(3));
    }
    got
}

/// n nodes that all bootstrap from node 0 and nothing else.
fn network(n: usize) -> Vec<Node> {
    let mut v: Vec<Node> = (0..n).map(|_| node()).collect();
    let seed = v[0].underlay();
    for x in v.iter_mut().skip(1) {
        x.add_peer(seed);
        x.announce().unwrap();
    }
    pump(&mut v, 300); // ~1s: neighbor lookups, then far-bucket refreshes
    v
}

#[test]
fn address_is_deterministic_and_rotates() {
    let id = Identity::generate().public();
    assert_eq!(epoch_address(&id, 7), epoch_address(&id, 7));
    assert_ne!(epoch_address(&id, 7), epoch_address(&id, 8));
    let a = epoch_address(&id, 7);
    assert_eq!(a.to_string().parse::<EpochAddr>().unwrap(), a);
}

#[test]
fn ratchet_cannot_go_back() {
    let mut r = EpochRatchet::new(10);
    let k11 = r.secret_for(11).unwrap();
    r.advance_to(11);
    assert!(r.secret_for(10).is_none());
    assert_eq!(r.secret_for(11).unwrap().to_bytes(), k11.to_bytes());
}

#[test]
fn forged_cert_rejected() {
    let id = Identity::generate();
    let mut c = EpochCert::issue(&id, 5, &DhPublic::from([9u8; 32]));
    c.dh[0] ^= 1;
    assert!(c.verify().is_err());
}

#[test]
fn tables_fill_but_stay_bounded() {
    let v = network(60);
    let sizes: Vec<usize> = v.iter().map(|n| n.table_size()).collect();
    assert!(sizes.iter().all(|&s| s > 0), "everyone has contacts: {sizes:?}");
    let avg = sizes.iter().sum::<usize>() as f64 / sizes.len() as f64;
    assert!(avg < 50.0, "nobody needs the whole network: avg {avg}");
    for n in &v {
        assert!(n.bucket_sizes().iter().all(|&(_, s)| s <= K));
    }
}

#[test]
fn lookup_then_direct_delivery() {
    let mut v = network(40);
    let mut delivered = 0;
    for (s, d) in [(5, 39), (12, 3), (30, 17), (39, 1), (8, 22)] {
        let target = v[d].public();
        v[s].send(&target, b"found you").unwrap();
        let got = pump(&mut v, 60);
        if let Some(m) = got[d].first() {
            assert_eq!(m.data, b"found you");
            assert_eq!(m.from, v[s].public());
            assert_eq!(m.hops, 0, "after lookup, delivery is direct");
            delivered += 1;
        }
    }
    assert_eq!(delivered, 5);
    let lookups: Vec<LookupResult> =
        v.iter_mut().flat_map(|n| n.take_lookups()).filter(|l| l.kind == LookupKind::Find).collect();
    assert!(lookups.iter().all(|l| l.found));
}

#[test]
fn join_retries_until_seed_appears() {
    // reserve a port, then start a node that bootstraps from it before the seed exists
    let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut late = node();
    late.add_peer(Link::Udp(format!("127.0.0.1:{port}").parse().unwrap()));
    late.announce().unwrap(); // lost: nobody listening
    sleep(Duration::from_millis(50));
    let seed = Node::udp(Identity::generate(), HOUR, &format!("127.0.0.1:{port}")).unwrap();
    let mut v = vec![late, seed];
    pump(&mut v, 450); // > JOIN_RETRY
    assert!(v[0].table_size() > 0, "joined once the seed came up");
}

#[test]
fn unknown_identity_fails_cleanly() {
    let mut v = network(10);
    let ghost = Identity::generate().public();
    v[3].send(&ghost, b"anyone?").unwrap();
    pump(&mut v, 100);
    assert_eq!(v[3].take_failed(), vec![ghost]);
}

#[test]
fn unsolicited_nodes_reply_ignored() {
    let mut v = network(3);
    let mut pkt = vec![VERSION, T_NODES];
    pkt.extend_from_slice(&12345u64.to_be_bytes());
    pkt.push(0);
    let from = v[1].underlay();
    assert!(matches!(v[0].handle(&pkt, from), Err(Error::UnknownPeer)));
}

#[test]
fn greedy_forwarding_of_envelopes() {
    let mut v = network(20);
    let (s, d) = (2, 15);
    let target = v[d].public();
    v[s].send(&target, b"warmup").unwrap();
    pump(&mut v, 60);
    let dst = v[s].resolve(&target).unwrap();
    let (inner, _) = v[s].seal(&dst, b"greedy").unwrap();
    let drid = v[d].routing_id();
    let mut env = vec![VERSION, T_ROUTED, MAX_HOPS];
    env.extend_from_slice(&drid.0);
    env.extend_from_slice(&v[s].routing_id().0);
    env.extend_from_slice(&inner);
    // a relay that has never heard of d
    let m = (0..20).find(|&i| i != s && i != d).unwrap();
    v[m].forget(&dst);
    v[m].back_routes.remove(&drid);
    let from = v[s].underlay();
    let me = v[m].routing_id();
    let next = v[m]
        .table
        .closest(&drid, K)
        .into_iter()
        .filter(|c| kad::distance(c, &drid) < kad::distance(&me, &drid))
        .find(|c| v[m].route_by_rid(c).is_some_and(|r| r.via != from));
    let res = v[m].handle(&env, from);
    match next {
        Some(_) => {
            assert!(res.unwrap().is_none());
            assert_eq!(v[m].stats.forwarded, 1);
            let got = pump(&mut v, 60);
            assert!(got[d].iter().any(|r| r.data == b"greedy"), "arrived by XOR steps toward d's routing ID");
        }
        None => assert!(matches!(res, Err(Error::NoRoute))),
    }
}

#[test]
fn routing_id_is_stable_and_epoch_address_is_not() {
    let mut n = node();
    let (rid, addr) = (n.routing_id(), n.address());
    n.clock.offset = 3600;
    n.tick().unwrap();
    assert_eq!(n.routing_id(), rid, "same place in the table");
    assert_ne!(n.address(), addr, "new address for traffic");
}

#[test]
fn epoch_change_keeps_the_table() {
    let mut v = network(25);
    let before: Vec<Vec<(usize, usize)>> = v.iter().map(|n| n.bucket_sizes()).collect();
    let sizes: usize = v.iter().map(|n| n.table_size()).sum();
    for n in v.iter_mut() {
        n.take_lookups();
        n.clock.offset = 3600;
        n.tick().unwrap();
    }
    let after: usize = v.iter().map(|n| n.table_size()).sum();
    assert!(after * 10 >= sizes * 9, "kept at least 90% of contacts: {after} of {sizes}");
    let same_shape = v.iter().zip(&before).filter(|(n, b)| n.bucket_sizes() == **b).count();
    assert!(same_shape * 10 >= v.len() * 8, "tables keep their shape: {same_shape}/{}", v.len());
    pump(&mut v, 50);
    let reshuffles =
        v.iter_mut().flat_map(|n| n.take_lookups()).filter(|l| l.kind == LookupKind::Neighbors).count();
    assert_eq!(reshuffles, 0, "no neighbor search needed after the epoch change");
}

#[test]
fn table_survives_rotation() {
    let mut v = network(12);
    for n in v.iter_mut() {
        n.clock.offset = 3600;
        n.tick().unwrap();
    }
    assert!(v.iter().all(|n| n.table_size() > 0), "rebuilt from pre-announced certs");
    let target = v[11].public();
    v[4].send(&target, b"new epoch").unwrap();
    let got = pump(&mut v, 60);
    assert_eq!(got[11][0].data, b"new epoch");
    assert_eq!(got[11][0].epoch, v[4].epoch());
}

// ------------------------------------------------------ stream tests

/// Pump until `done` says stop (or rounds run out); collect stream events per node.
fn pump_streams(v: &mut [Node], rounds: usize, mut done: impl FnMut(&[Vec<StreamEvent>]) -> bool) -> Vec<Vec<StreamEvent>> {
    let mut ev: Vec<Vec<StreamEvent>> = v.iter().map(|_| Vec::new()).collect();
    for _ in 0..rounds {
        for (i, n) in v.iter_mut().enumerate() {
            n.tick().unwrap();
            n.poll().unwrap();
            ev[i].extend(n.take_stream_events());
        }
        if done(&ev) {
            break;
        }
        sleep(Duration::from_millis(2));
    }
    ev
}

fn received_bytes(ev: &[StreamEvent]) -> Vec<u8> {
    ev.iter()
        .filter_map(|e| if let StreamEvent::Data { data, .. } = e { Some(data.as_slice()) } else { None })
        .flatten()
        .copied()
        .collect()
}

fn delivered(ev: &[StreamEvent]) -> bool {
    ev.iter().any(|e| matches!(e, StreamEvent::Delivered { .. }))
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 253) as u8).collect()
}

#[test]
fn bulk_transfer_between_far_nodes() {
    let mut v = network(30);
    let (s, d) = (4, 27);
    let peer = v[d].public();
    let data = payload(600_000);
    v[s].send_bulk(&peer, &data).unwrap(); // d may need looking up first
    let ev = pump_streams(&mut v, 3000, |ev| delivered(&ev[s]));
    assert!(delivered(&ev[s]), "sender saw everything acknowledged");
    assert_eq!(received_bytes(&ev[d]), data);
    assert!(ev[d].iter().any(|e| matches!(e, StreamEvent::Finished { .. })));
}

#[test]
fn stream_survives_epoch_change() {
    let mut v = network(8);
    let peer = v[7].public();
    let data = payload(3_000_000);
    v[1].send_bulk(&peer, &data).unwrap();
    let mut ev = pump_streams(&mut v, 4, |_| false); // part-way
    assert!(!delivered(&ev[1]), "still in flight when the epoch flips");
    for n in v.iter_mut() {
        n.clock.offset = 3600;
        n.tick().unwrap();
    }
    let rest = pump_streams(&mut v, 3000, |ev| delivered(&ev[1]));
    for (a, b) in ev.iter_mut().zip(rest) {
        a.extend(b);
    }
    assert!(delivered(&ev[1]));
    assert_eq!(received_bytes(&ev[7]), data, "same stream, new addresses, nothing lost");
}

/// UDP that throws away a share of outgoing packets.
struct Lossy {
    inner: UdpTransport,
    drop_pct: u32,
}
impl Transport for Lossy {
    fn send(&self, to: &Link, pkt: &[u8]) -> std::io::Result<()> {
        if OsRng.next_u32() % 100 < self.drop_pct { Ok(()) } else { self.inner.send(to, pkt) }
    }
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<Option<(usize, Link)>> {
        self.inner.recv(buf)
    }
    fn local(&self) -> Link {
        self.inner.local()
    }
    fn owns(&self, l: &Link) -> bool {
        self.inner.owns(l)
    }
    fn mtu(&self) -> usize {
        self.inner.mtu()
    }
}

#[test]
fn stream_through_packet_loss() {
    let mk = || {
        let mut n = Node::new(Identity::generate(), HOUR);
        n.add_transport(Box::new(Lossy { inner: UdpTransport::bind("127.0.0.1:0").unwrap(), drop_pct: 15 }));
        n
    };
    let mut v = vec![mk(), mk()];
    let seed = v[0].underlay();
    v[1].add_peer(seed);
    v[1].announce().unwrap();
    // join retries ride out the loss; wait until both sides really know each other
    for _ in 0..20 {
        if v.iter().all(|n| n.table_size() > 0) {
            break;
        }
        pump(&mut v, 150);
    }
    assert!(v.iter().all(|n| n.table_size() > 0), "joined despite loss");
    let peer = v[0].public();
    let data = payload(250_000);
    v[1].send_bulk(&peer, &data).unwrap();
    let ev = pump_streams(&mut v, 20_000, |ev| delivered(&ev[1]));
    assert!(delivered(&ev[1]), "15% loss each way, still delivered");
    assert_eq!(received_bytes(&ev[0]), data);
}

// -------------------------------------------------------- name tests

fn resolve(v: &mut [Node], who: usize, name: &str) -> NameResult {
    v[who].resolve_name(name).unwrap();
    for _ in 0..600 {
        for n in v.iter_mut() {
            n.tick().unwrap();
            n.poll().unwrap();
        }
        if let Some(r) = v[who].take_name_results().pop() {
            return r;
        }
        sleep(Duration::from_millis(2));
    }
    panic!("no answer for {name}");
}

/// Ask `who` to claim `name`; return how it ended (Held / Taken / Lost).
fn claim(v: &mut [Node], who: usize, name: &str) -> ClaimResult {
    v[who].claim_name(name).unwrap();
    for _ in 0..800 {
        for n in v.iter_mut() {
            n.tick().unwrap();
            n.poll().unwrap();
        }
        let r = v[who].take_claim_results();
        if let Some(r) = r.into_iter().find(|r| !matches!(r, ClaimResult::Released { .. })) {
            pump(v, 30); // let the hand-off to storers settle
            return r;
        }
        sleep(Duration::from_millis(2));
    }
    panic!("no claim result for {name}");
}

fn jump(v: &mut [Node], epochs: u64) {
    for n in v.iter_mut() {
        n.clock.offset += (epochs * 3600) as i64;
        n.tick().unwrap();
    }
    pump(v, 450); // rejoin, hand-overs, renewals
}

#[test]
fn claim_and_resolve_a_name() {
    let mut v = network(30);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    let r = resolve(&mut v, 22, "alice");
    assert_eq!(r.holder, Some(v[3].public()));
    assert!(!r.disputed);
    let card = r.unique().unwrap();
    v[22].send(&card, b"hi alice").unwrap();
    let got = pump(&mut v, 100);
    assert_eq!(got[3][0].data, b"hi alice");
}

#[test]
fn taken_name_cannot_be_claimed() {
    let mut v = network(25);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    let r = claim(&mut v, 9, "alice");
    assert_eq!(
        std::mem::discriminant(&r),
        std::mem::discriminant(&ClaimResult::Taken { name: String::new(), holder: v[3].public(), expires: 0 })
    );
    if let ClaimResult::Taken { holder, .. } = r {
        assert_eq!(holder, v[3].public());
    }
    assert_eq!(resolve(&mut v, 15, "alice").holder, Some(v[3].public()));
}

#[test]
fn squatter_skipping_the_check_is_refused() {
    let mut v = network(25);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    // a modified node pushes its own claim without asking first
    v[9].claim_now("alice");
    let mut lost = false;
    for _ in 0..800 {
        for n in v.iter_mut() {
            n.tick().unwrap();
            n.poll().unwrap();
        }
        if v[9].take_claim_results().iter().any(|r| matches!(r, ClaimResult::Lost { .. })) {
            lost = true;
            break;
        }
        sleep(Duration::from_millis(2));
    }
    assert!(lost, "the storers refused it and the squatter is told so");
    assert_eq!(resolve(&mut v, 15, "alice").holder, Some(v[3].public()));
}

#[test]
fn relayed_or_forged_ops_refused() {
    let mut v = network(4);
    let now = v[0].epoch();
    let victim = Identity::generate();
    let op = NameOp::make(&victim, Op::Claim, "bobby", 0, now, now + LEASE).unwrap();
    // arriving from someone other than the card it is about: refused
    let sender = v[1].public();
    assert!(v[0].on_name_op(&sender, &op.encode()).is_err());
    assert!(v[0].name_store.is_empty());
    // a forged replica (card swapped after signing) is refused too
    let mut st = NameState { claim: op, last: None };
    st.claim.card = v[2].public();
    assert!(v[0].on_replica(&sender, &st.encode()).is_err());
}

#[test]
fn only_the_holder_can_release() {
    let mut v = network(20);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    let now = v[0].epoch();
    let thief = v[9].identity.public();
    let rel = NameOp::make(&v[9].identity, Op::Release, "alice", 99, now, 0).unwrap();
    for n in v.iter_mut() {
        let _ = n.on_name_op(&thief, &rel.encode());
    }
    assert_eq!(resolve(&mut v, 15, "alice").holder, Some(v[3].public()));
}

#[test]
fn release_frees_the_name_for_someone_else() {
    let mut v = network(25);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    v[3].release_name("alice").unwrap();
    pump(&mut v, 100);
    assert_eq!(resolve(&mut v, 15, "alice").holder, None, "free right away");
    assert!(matches!(claim(&mut v, 9, "alice"), ClaimResult::Held { .. }));
    assert_eq!(resolve(&mut v, 20, "alice").holder, Some(v[9].public()));
}

#[test]
fn name_survives_owner_going_offline() {
    let mut v = network(20);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    let owner = v.remove(3).public(); // gone
    jump(&mut v, 1); // new epoch: storers hand it over without the owner
    assert_eq!(resolve(&mut v, 10, "alice").holder, Some(owner));
}

#[test]
fn abandoned_name_expires() {
    let mut v = network(20);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    v.remove(3); // never renews
    jump(&mut v, LEASE + 1);
    assert_eq!(resolve(&mut v, 10, "alice").holder, None, "lease ran out");
    assert!(matches!(claim(&mut v, 8, "alice"), ClaimResult::Held { .. }));
}

#[test]
fn owner_renews_automatically() {
    let mut v = network(20);
    let ClaimResult::Held { expires: first, .. } = claim(&mut v, 3, "alice") else { panic!() };
    jump(&mut v, LEASE / 2 + 1); // past half the lease: the owner renews
    let r = resolve(&mut v, 10, "alice");
    assert_eq!(r.holder, Some(v[3].public()));
    assert!(r.expires.unwrap() > first, "lease extended");
}

#[test]
fn one_liar_cannot_flip_a_registration() {
    let mut v = network(20);
    assert!(matches!(claim(&mut v, 3, "alice"), ClaimResult::Held { .. }));
    // the liar makes its own valid (backdated!) claim and votes for it everywhere
    let now = v[9].epoch();
    let fake = NameOp::make(&v[9].identity, Op::Claim, "alice", 0, now - 1, now - 1 + LEASE).unwrap();
    let fake = NameState { claim: fake, last: None };
    let liar = v[9].public();
    for n in v.iter_mut() {
        let _ = n.on_replica(&liar, &fake.encode());
    }
    assert_eq!(resolve(&mut v, 15, "alice").holder, Some(v[3].public()));
}

#[test]
fn claim_before_joining_happens_after() {
    let mut lonely = node();
    lonely.claim_name("early").unwrap(); // no contacts yet
    let mut v = network(10);
    let seed = v[0].underlay();
    lonely.add_peer(seed);
    lonely.announce().unwrap();
    let card = lonely.public();
    v.push(lonely);
    let last = v.len() - 1;
    let mut held = false;
    for _ in 0..800 {
        for n in v.iter_mut() {
            n.tick().unwrap();
            n.poll().unwrap();
        }
        if v[last].take_claim_results().iter().any(|r| matches!(r, ClaimResult::Held { .. })) {
            held = true;
            break;
        }
        sleep(Duration::from_millis(2));
    }
    assert!(held);
    pump(&mut v, 30);
    assert_eq!(resolve(&mut v, 4, "early").holder, Some(card));
}

#[test]
fn bad_names_refused() {
    let mut n = node();
    assert!(matches!(n.claim_name("Not Valid"), Err(Error::BadName)));
    assert!(matches!(n.resolve_name(""), Err(Error::BadName)));
    assert!(matches!(n.release_name("not-mine"), Err(Error::BadName)));
}

// ------------------------------------------- routing across segments

use crate::transport::mem::{MemEth, Wire, wire};

fn eth_node(wires: &[&Wire]) -> Node {
    let mut n = Node::new(Identity::generate(), HOUR);
    for w in wires {
        n.add_transport(Box::new(MemEth::attach(w)));
    }
    n
}

/// Cable A: a1 a2 R1 | cable B: R1 b1 R2 | cable C: R2 c1 c2.
/// Returns nodes in order [a1, a2, r1, b1, r2, c1, c2].
fn three_cables() -> Vec<Node> {
    let (a, b, c) = (wire(1), wire(2), wire(3));
    let mut v = vec![
        eth_node(&[&a]),
        eth_node(&[&a]),
        eth_node(&[&a, &b]),
        eth_node(&[&b]),
        eth_node(&[&b, &c]),
        eth_node(&[&c]),
        eth_node(&[&c]),
    ];
    for n in v.iter_mut() {
        n.announce().unwrap(); // broadcast: no configuration at all
    }
    pump(&mut v, 300);
    v
}

#[test]
fn announcements_stay_on_their_cable() {
    let v = three_cables();
    let c1 = v[5].routing_id();
    // a1 can hear a2 and R1 only; c1 is two routers away
    assert!(v[0].table_size() <= 2, "only its own cable in the table");
    assert!(!v[0].table.contains(&c1));
}

#[test]
fn message_across_two_routers() {
    let mut v = three_cables();
    let (a1, c1) = (v[0].public(), v[5].public());
    v[0].send(&c1, b"from cable A to cable C").unwrap();
    let got = pump(&mut v, 300);
    let m = got[5].iter().find(|m| m.from == a1).expect("arrived across two routers");
    assert_eq!(m.data, b"from cable A to cable C");
    v[5].send(&a1, b"and back").unwrap();
    let got = pump(&mut v, 300);
    assert!(got[0].iter().any(|m| m.data == b"and back"));
}

#[test]
fn stream_across_cables() {
    let mut v = three_cables();
    let peer = v[6].public();
    let data = payload(200_000);
    v[1].send_bulk(&peer, &data).unwrap();
    let ev = pump_streams(&mut v, 5000, |ev| delivered(&ev[1]));
    assert!(delivered(&ev[1]));
    assert_eq!(received_bytes(&ev[6]), data);
}

#[test]
fn name_registered_on_one_cable_resolves_on_another() {
    let mut v = three_cables();
    assert!(matches!(claim(&mut v, 5, "carol-c"), ClaimResult::Held { .. }));
    let r = resolve(&mut v, 0, "carol-c");
    assert_eq!(r.holder, Some(v[5].public()));
    assert!(matches!(claim(&mut v, 1, "carol-c"), ClaimResult::Taken { .. }), "taken, seen from cable A too");
}

#[test]
fn five_cables_in_a_row() {
    // w0: x0 | r01 | w1: r12 ... each router joins two neighbouring cables
    let w: Vec<Wire> = (10..15).map(wire).collect();
    let mut v = vec![eth_node(&[&w[0]])];
    for i in 0..4 {
        v.push(eth_node(&[&w[i], &w[i + 1]]));
    }
    v.push(eth_node(&[&w[4]]));
    for n in v.iter_mut() {
        n.announce().unwrap();
    }
    pump(&mut v, 400);
    let last = v.len() - 1;
    let (first, end) = (v[0].public(), v[last].public());
    v[0].send(&end, b"four routers").unwrap();
    let got = pump(&mut v, 400);
    assert!(got[last].iter().any(|m| m.from == first && m.data == b"four routers"));
}

// ------------------------------------------------------------- IP tests

/// A minimal IPv6 packet: header plus `len` bytes of payload.
fn ipv6_packet(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, len: usize) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(len as u16).to_be_bytes());
    p.push(59); // no next header
    p.push(64);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend((0..len).map(|i| (i % 251) as u8));
    p
}

#[test]
fn ip_addresses_come_from_cards() {
    let (a, b) = (Identity::generate().public(), Identity::generate().public());
    let ip = ipv6_of(&a);
    assert_eq!(ip.octets()[..2], [0xfd, 0xec]);
    assert_ne!(ip, ipv6_of(&b));
    assert_eq!(ipv6_rid_prefix(&ip).unwrap()[..], routing_id(&a).0[..14]);
    assert!(ipv6_rid_prefix(&"2001:db8::1".parse().unwrap()).is_none());
}

#[test]
fn full_size_ip_packet_crosses_in_pieces() {
    let mut v = network(6);
    let (a, b) = (v[1].public(), v[4].public());
    v[1].send(&b, b"hello").unwrap(); // get a route first
    pump(&mut v, 80);
    let pkt = ipv6_packet(ipv6_of(&a), ipv6_of(&b), 1240); // 1280 bytes: IPv6's minimum MTU
    v[1].send_ip(&b, &pkt).unwrap();
    pump(&mut v, 40);
    let got = v[4].take_ip();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, a);
    assert_eq!(got[0].1, pkt, "reassembled intact");
}

#[test]
fn spoofed_ip_source_dropped() {
    let mut v = network(4);
    let (b, stranger) = (v[2].public(), Identity::generate().public());
    v[1].send(&b, b"hello").unwrap();
    pump(&mut v, 80);
    let fake = ipv6_packet(ipv6_of(&stranger), ipv6_of(&b), 100);
    v[1].send_ip(&b, &fake).unwrap();
    pump(&mut v, 40);
    assert!(v[2].take_ip().is_empty(), "source address isn't the sender's own");
}

fn ipv4_packet(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, len: usize) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + len) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, 253, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend((0..len).map(|i| (i % 251) as u8));
    p
}

#[test]
fn ipv4_addresses_and_packets() {
    let a = Identity::generate().public();
    let ip = ipv4_of(&a);
    assert_eq!(u32::from(ip) & 0xffc0_0000, 0x6440_0000, "inside 100.64.0.0/10");
    let (p, bits) = ip_rid_bits(&std::net::IpAddr::V4(ip)).unwrap();
    assert_eq!(bits, 22);
    assert!(rid_matches(&routing_id(&a), &p, bits));

    let mut v = network(5);
    let (s, d) = (v[1].public(), v[3].public());
    v[1].send(&d, b"hi").unwrap();
    pump(&mut v, 80);
    let pkt = ipv4_packet(ipv4_of(&s), ipv4_of(&d), 1200);
    v[1].send_ip(&d, &pkt).unwrap();
    let fake = ipv4_packet(ipv4_of(&Identity::generate().public()), ipv4_of(&d), 50);
    v[1].send_ip(&d, &fake).unwrap();
    pump(&mut v, 40);
    let got = v[3].take_ip();
    assert_eq!(got.len(), 1, "the spoofed one is dropped");
    assert_eq!(got[0].1, pkt);
}

#[test]
fn find_owner_of_an_ip_address() {
    let mut v = network(25);
    let target = v[21].public();
    let ip = std::net::IpAddr::V6(ipv6_of(&target));
    v[3].find_ip(&ip);
    pump(&mut v, 150);
    assert_eq!(v[3].card_for_ip(&ip), Some(target));
    assert!(v[3].resolve(&target).is_some(), "and we can reach it");
}

#[test]
fn every_node_answers_ping() {
    let mut v = network(5);
    let target = v[3].public();
    v[1].send(&target, b"hello").unwrap();
    pump(&mut v, 60);
    for id in 0..3 {
        v[1].ping(&target, id, 64).unwrap();
    }
    pump(&mut v, 30);
    let r = v[1].take_echo_replies();
    assert_eq!(r.len(), 3);
    assert!(r.iter().all(|e| e.from == target && e.bytes >= 64));
}

fn pair() -> (Node, Node) {
    let mut v = network(2);
    let b = v.pop().unwrap();
    (v.pop().unwrap(), b)
}

#[test]
fn ttl_change_does_not_break_auth() {
    let (a, mut b) = pair();
    let dst = b.address();
    let (mut pkt, _) = a.seal(&dst, b"hi").unwrap();
    pkt[2] = 3;
    assert!(b.handle(&pkt, a.underlay()).unwrap().is_some());
}

#[test]
fn replay_and_tamper_rejected() {
    let (a, mut b) = pair();
    let dst = b.address();
    let (pkt, _) = a.seal(&dst, b"once").unwrap();
    let from = a.underlay();
    assert!(b.handle(&pkt, from).unwrap().is_some());
    assert!(matches!(b.handle(&pkt, from), Err(Error::Replay)));
    let (mut p2, _) = a.seal(&dst, b"x").unwrap();
    let last = p2.len() - 1;
    p2[last] ^= 1;
    assert!(matches!(b.handle(&p2, from), Err(Error::DecryptFailed)));
    let (mut p3, _) = a.seal(&dst, b"x").unwrap();
    p3[30] ^= 1;
    assert!(b.handle(&p3, from).is_err());
}

#[test]
fn ttl_expires() {
    let mut v = network(3);
    let dst = v[0].address();
    let (mut pkt, _) = v[1].seal(&dst, b"x").unwrap();
    pkt[2] = 1;
    let from = v[1].underlay();
    assert!(matches!(v[2].handle(&pkt, from), Err(Error::TtlExpired)));
}

#[test]
fn stale_epoch_rejected_after_rotation() {
    let (a, mut b) = pair();
    let (pkt, _) = a.seal(&b.address(), b"old").unwrap();
    b.clock.offset = 3 * 3600;
    b.tick().unwrap();
    assert!(matches!(b.handle(&pkt, a.underlay()), Err(Error::EpochOutOfWindow)));
    assert_eq!(b.route_count(), 0);
}

#[test]
fn stranger_cannot_read() {
    let (a, b) = pair();
    let mut eve = node();
    let (pkt, _) = a.seal(&b.address(), b"secret").unwrap();
    assert!(eve.handle(&pkt, a.underlay()).is_err());
}

// ------------------------------------------------------------------ fuzzing

#[test]
fn fuzz_packets_never_panic() {
    for seed in 0..4 {
        let mut h = super::fuzz::Harness::new(seed);
        let s = h.run(6_000);
        // the harness must actually get packets past authentication
        assert!(s.accepted > s.cases / 20, "only {} of {} accepted", s.accepted, s.cases);
    }
}

#[test]
fn fuzz_irc_never_panics() {
    super::fuzz::fuzz_irc(7, 20_000);
}

// ------------------------------------------------------------ NAT traversal

/// A public seed and two machines behind home routers. Returns (seed, a, b).
fn nat_world(symmetric: bool) -> (Node, Node, Node, crate::transport::mem::Internet) {
    use crate::transport::mem::{MemUdp, internet};
    let net = internet();
    let clock = Clock::new(3600);
    let sa: SocketAddr = "198.51.100.1:7700".parse().unwrap();
    let mut s = Node::new(Identity::generate(), clock);
    s.add_transport(Box::new(MemUdp::public(&net, sa)));
    let mut a = Node::new(Identity::generate(), clock);
    a.add_transport(Box::new(MemUdp::behind_nat(&net, "10.0.0.2:5000".parse().unwrap(), "203.0.113.10".parse().unwrap(), symmetric)));
    let mut b = Node::new(Identity::generate(), clock);
    b.add_transport(Box::new(MemUdp::behind_nat(&net, "10.0.1.2:5000".parse().unwrap(), "203.0.113.20".parse().unwrap(), symmetric)));
    // b joins and settles first; a arrives later, so b has never heard of a
    // (as in a big network) and nothing opens b's router for it by chance
    let step = |nodes: &mut [&mut Node]| {
        for n in nodes.iter_mut() {
            n.tick().unwrap();
            n.poll().unwrap();
        }
    };
    b.add_peer(Link::Udp(sa));
    b.announce().unwrap();
    for _ in 0..200 {
        step(&mut [&mut s, &mut b]);
    }
    a.add_peer(Link::Udp(sa));
    a.announce().unwrap();
    for _ in 0..300 {
        step(&mut [&mut s, &mut a, &mut b]);
        if a.table_size() > 0 && s.table_size() >= 2 {
            break;
        }
    }
    assert!(b.resolve(&a.public()).is_none(), "b doesn't know a yet");
    (s, a, b, net)
}

/// a sends a stream to b; returns what b got and how a ended up reaching b.
fn send_across_nat(symmetric: bool) -> (Vec<u8>, Route, Link, usize) {
    let (mut s, mut a, mut b, net) = nat_world(symmetric);
    // the seed as a knows it
    let seed_link = a.routes.values().find(|r| r.cert.identity == s.public()).map(|r| r.via);
    let data: Vec<u8> = (0..30_000u32).map(|i| (i % 253) as u8).collect();
    let id = a.send_bulk(&b.public(), &data).unwrap();
    let mut got = Vec::new();
    let t = Instant::now();
    let mut done = false;
    while t.elapsed() < Duration::from_secs(20) && !done {
        for n in [&mut s, &mut a, &mut b] {
            n.tick().unwrap();
            n.poll().unwrap();
        }
        for e in b.take_stream_events() {
            match e {
                StreamEvent::Data { data, .. } => got.extend(data),
                StreamEvent::Finished { .. } => done = true,
                _ => {}
            }
        }
        a.take_stream_events();
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = id;
    let r = a.routes.get(&epoch_address(&b.public(), a.current)).expect("a has a route to b");
    let route = Route { cert: r.cert.clone(), via: r.via, hops: r.hops, verified: r.verified, last_seen: r.last_seen };
    let dropped = net.lock().unwrap().dropped;
    (got, route, seed_link.unwrap(), dropped)
}

#[test]
fn hole_punching_through_home_routers() {
    let (got, route, _, dropped) = send_across_nat(false);
    assert_eq!(got.len(), 30_000, "b got the whole stream");
    assert!(route.verified && route.hops == 0, "a talks to b directly: {:?} hops {}", route.via, route.hops);
    // b's router dropped a's first packets: that's what the punch got around
    assert!(dropped > 0);
}

#[test]
fn symmetric_nat_falls_back_to_a_relay() {
    let (got, route, seed, _) = send_across_nat(true);
    assert_eq!(got.len(), 30_000, "b got the whole stream anyway");
    assert_eq!((route.via, route.hops), (seed, 1), "through the seed, since no hole could be punched");
}
