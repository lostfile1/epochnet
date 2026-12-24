//! A structure-aware fuzzer for everything that parses bytes from the
//! network.
//!
//! Random bytes alone mostly die at the first length check or fail
//! authentication, so this builds *valid* packets of every kind (signed
//! announcements, lookups and replies that match a real query, payloads
//! sealed with the real session key, routed envelopes, name operations,
//! stream frames, IP pieces) and then mutates them: flipped bits, cut or
//! grown lengths, boundary values, spliced pieces. Inner payloads are mostly
//! mutated *before* sealing, so they get past authentication and reach the
//! parsers behind it.
//!
//! The only thing checked is that nothing panics or hangs; errors are the
//! expected answer to garbage. `cargo test` runs a short round, and
//! `epochnet fuzz [iterations] [seed]` runs as long as you like.

use super::*;
use crate::names::{NameOp, NameState, Op};
use crate::transport::Transport;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::io;

/// Swallows everything a node sends.
struct Sink(Link);
impl Transport for Sink {
    fn send(&self, _: &Link, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn recv(&self, _: &mut [u8]) -> io::Result<Option<(usize, Link)>> {
        Ok(None)
    }
    fn local(&self) -> Link {
        self.0
    }
    fn owns(&self, l: &Link) -> bool {
        matches!((l, &self.0), (Link::Udp(_), Link::Udp(_)) | (Link::Eth { .. }, Link::Eth { .. }))
    }
    fn broadcast(&self) -> Option<Link> {
        None
    }
    fn mtu(&self) -> usize {
        1400
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FuzzStats {
    pub cases: u64,
    /// Cases the receiving node accepted without an error.
    pub accepted: u64,
}

pub struct Harness {
    rng: StdRng,
    a: Node,
    b: Node,
    la: Link,
    names: Vec<NameState>,
    corpus: Vec<Vec<u8>>,
}

fn udp(port: u16) -> Link {
    Link::Udp(SocketAddr::from(([10, 0, 0, 1], port)))
}

impl Harness {
    pub fn new(seed: u64) -> Self {
        let clock = Clock::new(3600);
        let mut a = Node::new(Identity::generate(), clock);
        let mut b = Node::new(Identity::generate(), clock);
        let (la, lb) = (udp(1), udp(2));
        a.add_transport(Box::new(Sink(la)));
        b.add_transport(Box::new(Sink(lb)));
        // introduce them to each other, as their announcements would
        let ca = Node::announce_packet(&a.cert(a.current));
        let cb = Node::announce_packet(&b.cert(b.current));
        let _ = b.handle(&ca, la);
        let _ = a.handle(&cb, lb);
        // a few signed registrations to hand around (proof-of-work done once)
        let now = a.current;
        let mut names = Vec::new();
        for (i, n) in ["fuzz", "alice"].iter().enumerate() {
            if let Ok(c) = NameOp::make(&a.identity, Op::Claim, n, 0, now, now + crate::names::LEASE) {
                let last = if i == 1 { NameOp::make(&a.identity, Op::Release, n, 1, now, 0).ok() } else { None };
                names.push(NameState { claim: c, last });
            }
        }
        Harness { rng: StdRng::seed_from_u64(seed), a, b, la, names, corpus: Vec::new() }
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = self.rng.gen_range(0..=max);
        (0..n).map(|_| self.rng.r#gen()).collect()
    }

    /// Damage a packet in one of several ways, usually a little.
    fn mutate(&mut self, mut p: Vec<u8>) -> Vec<u8> {
        let rounds = if self.rng.gen_bool(0.7) { 1 } else { self.rng.gen_range(2..8) };
        for _ in 0..rounds {
            match self.rng.gen_range(0..9) {
                0 if !p.is_empty() => {
                    let i = self.rng.gen_range(0..p.len());
                    p[i] ^= 1 << self.rng.gen_range(0..8);
                }
                1 if !p.is_empty() => {
                    let i = self.rng.gen_range(0..p.len());
                    p[i] = [0, 1, 0x7f, 0x80, 0xfe, 0xff][self.rng.gen_range(0..6)];
                }
                2 => {
                    let n = self.rng.gen_range(0..=p.len());
                    p.truncate(n);
                }
                3 => {
                    let extra = self.bytes(64);
                    p.extend(extra);
                }
                4 if p.len() > 1 => {
                    let i = self.rng.gen_range(0..p.len());
                    let n = self.rng.gen_range(1..=(p.len() - i).min(32));
                    p.drain(i..i + n);
                }
                5 if !p.is_empty() => {
                    let i = self.rng.gen_range(0..=p.len());
                    let n = self.rng.gen_range(1..32);
                    let v: u8 = self.rng.r#gen();
                    p.splice(i..i, std::iter::repeat_n(v, n));
                }
                6 if !self.corpus.is_empty() => {
                    // splice in part of another case
                    let other = self.corpus[self.rng.gen_range(0..self.corpus.len())].clone();
                    if !other.is_empty() && !p.is_empty() {
                        let at = self.rng.gen_range(0..p.len());
                        let from = self.rng.gen_range(0..other.len());
                        let n = (other.len() - from).min(self.rng.gen_range(1..64));
                        p.truncate(at);
                        p.extend_from_slice(&other[from..from + n]);
                    }
                }
                7 if p.len() >= 2 => {
                    // a length-ish byte or word set to something extreme
                    let i = self.rng.gen_range(0..p.len() - 1);
                    let v = [0u16, 1, 255, 256, 0x7fff, 0xffff][self.rng.gen_range(0..6)];
                    p[i..i + 2].copy_from_slice(&v.to_be_bytes());
                }
                _ => {}
            }
        }
        p
    }

    fn maybe_mutate(&mut self, p: Vec<u8>, chance: f64) -> Vec<u8> {
        if self.rng.gen_bool(chance) { self.mutate(p) } else { p }
    }

    fn link_bytes(&mut self) -> Vec<u8> {
        match self.rng.gen_range(0..4) {
            0 => vec![1, 10, 0, 0, self.rng.r#gen(), 0x1e, 0x14],
            1 => {
                let mut v = vec![2];
                v.extend(self.bytes(16).into_iter().chain(std::iter::repeat(0)).take(18));
                v
            }
            2 => {
                let mut v = vec![3];
                v.extend((0..6).map(|_| self.rng.r#gen::<u8>()));
                v
            }
            _ => vec![self.rng.r#gen()],
        }
    }

    fn some_cert(&mut self) -> EpochCert {
        let who = if self.rng.gen_bool(0.5) { &self.a } else { &self.b };
        let e = who.current + self.rng.gen_range(0..2);
        who.cert(e)
    }

    /// A payload as it would sit inside a sealed packet.
    fn inner(&mut self) -> Vec<u8> {
        let mut p = Vec::new();
        match self.rng.gen_range(0..9) {
            0 => {
                p.push(if self.rng.gen_bool(0.5) { INNER_DGRAM } else { INNER_PDGRAM });
                p.extend(self.bytes(200));
            }
            1 => {
                p.push(INNER_STREAM);
                let kind = [0x01u8, 0x81, 0x02, 0x03, self.rng.r#gen()][self.rng.gen_range(0..5)];
                p.push(kind);
                p.extend_from_slice(&self.rng.gen_range(0u32..4).to_be_bytes());
                p.extend_from_slice(&self.rng.gen_range(0u32..70).to_be_bytes());
                let more = self.bytes(80);
                p.extend(more);
            }
            2 if !self.names.is_empty() => {
                p.push(INNER_NAME_OP);
                let st = &self.names[self.rng.gen_range(0..self.names.len())];
                let op = if self.rng.gen_bool(0.5) { &st.claim } else { st.last.as_ref().unwrap_or(&st.claim) };
                p.extend(op.encode());
            }
            3 if !self.names.is_empty() => {
                p.push(INNER_REPLICA);
                p.extend(self.names[self.rng.gen_range(0..self.names.len())].encode());
            }
            4 => {
                // a piece of an IP packet, sometimes the whole of a valid one
                p.push(INNER_IP);
                p.extend_from_slice(&self.rng.gen_range(0u32..3).to_be_bytes());
                let count = self.rng.gen_range(0u8..4);
                p.push(self.rng.gen_range(0..=count));
                p.push(count);
                let mut ip = vec![0x45u8; 20];
                ip[12..16].copy_from_slice(&ipv4_of(&self.a.identity.public()).octets());
                if self.rng.gen_bool(0.5) {
                    ip = vec![0x60u8; 40];
                    ip[8..24].copy_from_slice(&ipv6_of(&self.a.identity.public()).octets());
                }
                p.extend(ip);
            }
            5 => {
                p.push(INNER_ECHO);
                p.extend(self.bytes(64));
            }
            6 => {
                p.push(INNER_ECHO_REPLY);
                p.extend(self.bytes(64));
            }
            _ => p.extend(self.bytes(64)),
        }
        p
    }

    /// A packet from a's side of the wire to b.
    fn packet(&mut self) -> Vec<u8> {
        match self.rng.gen_range(0..10) {
            0 => {
                let c = self.some_cert();
                let p = Node::announce_packet(&c);
                self.maybe_mutate(p, 0.8)
            }
            1 => {
                let target = EpochAddr(self.rng.r#gen());
                let kind = if self.rng.gen_bool(0.5) { LookupKind::Find } else { LookupKind::Name };
                let p = self.a.find_packet(self.rng.r#gen(), &target, kind);
                self.maybe_mutate(p, 0.6)
            }
            2 | 3 => {
                // a reply to one of b's real lookups
                let qid = self.b.lookups.values().next().map(|l| l.qid).unwrap_or_else(|| self.rng.r#gen());
                let names = self.rng.gen_bool(0.3) && !self.names.is_empty();
                let mut p = vec![VERSION, if names { T_NAMES } else { T_NODES }];
                p.extend_from_slice(&qid.to_be_bytes());
                if names {
                    p.extend(self.names[self.rng.gen_range(0..self.names.len())].encode());
                } else {
                    let n = self.rng.gen_range(0..10u8);
                    p.push(n);
                    for _ in 0..n {
                        let direct = self.rng.gen_bool(0.5);
                        p.push(if direct { 0 } else { 1 });
                        p.extend(self.some_cert().encode());
                        if direct {
                            let l = self.link_bytes();
                            p.extend(l);
                        }
                    }
                }
                self.maybe_mutate(p, 0.5)
            }
            4..=7 => {
                // sealed with the real key: mutate the payload, rarely the packet
                let inner = self.inner();
                let inner = self.maybe_mutate(inner, 0.5);
                let to = self.b.address();
                match self.a.seal(&to, &inner) {
                    Ok((p, _)) => self.maybe_mutate(p, 0.1),
                    Err(_) => inner,
                }
            }
            9 if self.rng.gen_bool(0.3) => {
                // hole punch request and relay
                let mut p = vec![VERSION, if self.rng.gen_bool(0.5) { T_PUNCH_REQ } else { T_PUNCH }, 0];
                if p[1] == T_PUNCH_REQ {
                    p.extend_from_slice(&self.b.routing_id().0);
                    p.extend(self.some_cert().encode());
                } else {
                    p.extend(self.some_cert().encode());
                    let l = self.link_bytes();
                    p.extend(l);
                }
                self.maybe_mutate(p, 0.5)
            }
            8 => {
                // routed envelopes, possibly nested, around something else
                let mut p = self.packet();
                for _ in 0..self.rng.gen_range(1..4) {
                    let dst = if self.rng.gen_bool(0.7) { self.b.routing_id() } else { EpochAddr(self.rng.r#gen()) };
                    let mut env = vec![VERSION, T_ROUTED, self.rng.gen_range(0..=MAX_HOPS)];
                    env.extend_from_slice(&dst.0);
                    env.extend_from_slice(&self.a.routing_id().0);
                    env.extend(p);
                    p = env;
                }
                self.maybe_mutate(p, 0.3)
            }
            _ => {
                let mut p = vec![VERSION, self.rng.gen_range(0..12)];
                p.extend(self.bytes(300));
                p
            }
        }
    }

    /// Feed one case to b (and the standalone parsers). Panics are bugs.
    pub fn case(&mut self) -> bool {
        let p = self.packet();
        if self.corpus.len() < 256 {
            self.corpus.push(p.clone());
        } else {
            let i = self.rng.gen_range(0..self.corpus.len());
            self.corpus[i] = p.clone();
        }
        // sometimes from an unknown link, or as if it came out of an envelope
        let from = match self.rng.gen_range(0..10) {
            0 => udp(self.rng.r#gen()),
            1 => Link::Routed(self.a.routing_id()),
            2 => Link::Eth { ifindex: 1, mac: self.rng.r#gen() },
            _ => self.la,
        };
        let ok = self.b.handle(&p, from).is_ok();
        // the same bytes through the decoders that stand alone
        let _ = EpochCert::decode(&p);
        let _ = NameOp::decode(&p);
        let _ = NameState::decode(&p);
        let _ = crate::dns::parse_query(&p);
        let _ = self.b.streams.on_frame(self.a.identity.public(), &p, Instant::now());
        // keep the state moving: lookups to answer, timers, inboxes
        match self.rng.gen_range(0..50) {
            0 => {
                let c = Identity::generate().public();
                self.b.find(&c);
            }
            1 => {
                let _ = self.b.resolve_name("fuzz");
            }
            2 => {
                let _ = self.b.tick();
                let _ = self.b.poll();
            }
            3 => {
                self.b.take_stream_events();
                self.b.take_ip();
                self.b.take_echo_replies();
                self.b.take_name_results();
            }
            _ => {}
        }
        ok
    }

    pub fn run(&mut self, cases: u64) -> FuzzStats {
        let mut s = FuzzStats::default();
        for _ in 0..cases {
            s.cases += 1;
            if self.case() {
                s.accepted += 1;
            }
        }
        s
    }
}

/// Text protocols: the IRC server and line reader.
pub fn fuzz_irc(seed: u64, cases: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut srv: crate::irc::Server<u8> = crate::irc::Server::new("fuzz.ek");
    let mut lb = crate::irc::LineBuf::default();
    let words = [
        "NICK", "USER", "JOIN", "PART", "PRIVMSG", "NOTICE", "TOPIC", "NAMES", "WHOIS", "QUIT", "PING", "PONG", "LIST", "MODE",
        "#a", "#b", "x", ":", "::", "* 0 *", "\u{0}", "é", ",", "#a,#b",
    ];
    for c in 0..4u8 {
        srv.connect(c, &format!("{c}.card"));
    }
    for _ in 0..cases {
        let n = rng.gen_range(0..8);
        let mut line = String::new();
        for _ in 0..n {
            if rng.gen_bool(0.8) {
                line.push_str(words[rng.gen_range(0..words.len())]);
            } else {
                let len = rng.gen_range(0..600);
                line.extend((0..len).map(|_| rng.gen_range(0x20u8..0x7f) as char));
            }
            line.push(' ');
        }
        let c = rng.gen_range(0..4u8);
        let _ = srv.handle(c, &line);
        if rng.gen_bool(0.01) {
            let _ = srv.disconnect(c, "fuzz");
            srv.connect(c, &format!("{c}.card"));
        }
        let raw: Vec<u8> = (0..rng.gen_range(0..200)).map(|_| rng.r#gen()).collect();
        let _ = lb.push(&raw);
    }
}
