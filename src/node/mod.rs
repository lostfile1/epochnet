//! A node: epoch keys, a Kademlia-style table, lookups and forwarding, over
//! one or more transports.
//!
//! Finding someone: you hold their card, so you can compute their address for
//! this epoch. You ask the ALPHA contacts closest to that address "who do you
//! know near X?"; each answers with the K closest contacts it knows (signed
//! certs plus how to reach them). You keep asking the closest unasked ones
//! until you have X's cert or nobody closer is left. Then you talk directly.
//!
//! Contacts you can't reach on your own medium (e.g. a raw-Ethernet node, when
//! you're on UDP) are offered "via me" by whoever told you about them, so
//! gateways relay for you. Packets with no exact route are forwarded greedily
//! to the known contact XOR-closest to the destination.

use crate::kad::{self, ALPHA, Insert, K, KTable};
use crate::names::{LEASE, NameOp, NameResult, NameState, Op, name_key, settle, valid_name};
use crate::stream::{StreamEvent, Streams};
use crate::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::VerifyingKey;
use rand::RngCore;
use rand::rngs::OsRng;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey as DhPublic, StaticSecret};

#[doc(hidden)]
pub mod fuzz;
mod ip;
mod lookups;
mod nat;
mod registry;
mod streams;
#[cfg(test)]
mod tests;

const T_ANNOUNCE: u8 = 0x01;
const T_DATA: u8 = 0x02;
const T_FIND: u8 = 0x03;
const T_NODES: u8 = 0x04;
/// Data packet carrying the sender's cert, for receivers that may not know us.
const T_DATA_CERT: u8 = 0x05;
/// Like FIND, but "and if you hold the registration for this name, send it".
const T_FIND_NAME: u8 = 0x06;
const T_NAMES: u8 = 0x07;

/// A packet for a node on another segment: [ver][type][ttl][dst 16][src 16][inner].
/// Routers forward it by dst and remember which way src came from.
const T_ROUTED: u8 = 0x09;
/// "Tell this node I want to reach it": asks a mutual contact to start a NAT
/// hole punch. ttl ‖ target rid ‖ asker cert.
const T_PUNCH_REQ: u8 = 0x0a;
/// "This node is trying to reach you, from here": greet that address so your
/// NAT lets its packets in. ttl ‖ asker cert ‖ asker's link as seen by us.
const T_PUNCH: u8 = 0x0b;
/// Re-ask the mutual contact this often while punching...
const PUNCH_EVERY: Duration = Duration::from_millis(700);
/// ...and after this long without hearing from the target directly, give up
/// and relay through that contact instead.
const PUNCH_GIVE_UP: Duration = Duration::from_secs(3);
/// Punch packets we act on per second (each kind), so they can't be used to
/// aim traffic at someone.
const PUNCH_RATE: u32 = 20;
const ENV_HDR: usize = 3 + 16 + 16;

/// First byte inside a sealed payload: what the rest is.
const INNER_DGRAM: u8 = 0x00;
/// A datagram to a port: dst port (u16) ‖ src port (u16) ‖ data.
const INNER_PDGRAM: u8 = 0x01;
const INNER_STREAM: u8 = 0x10;
/// A fresh registry operation, straight from the card it concerns.
const INNER_NAME_OP: u8 = 0x20;
/// A storer handing a registration over (counted as one vote per sender).
const INNER_REPLICA: u8 = 0x21;
/// An IPv6 packet for the virtual interface: [id u32][piece u8][pieces u8][bytes].
const INNER_IP: u8 = 0x30;
/// Echo request and reply (epochnet's ping): [id u32][padding].
const INNER_ECHO: u8 = 0x40;
const INNER_ECHO_REPLY: u8 = 0x41;
/// IP packets are cut into pieces this big, leaving room for a first-contact
/// cert and several routed-envelope layers in the smallest packet.
const IP_PIECE: usize = 900;
const IP_REASSEMBLY: Duration = Duration::from_secs(5);
/// Pieces of one IP packet so far, and when the first arrived.
type IpParts = (Vec<Option<Vec<u8>>>, Instant);

/// [ver][type][ttl][epoch 8][dst 16][src 16][nonce 12]
const DATA_HDR: usize = 3 + 8 + 16 + 16 + 12;
const TAG: usize = 16;
/// Hop limit for data packets.
pub const MAX_HOPS: u8 = 8;

const ANNOUNCE_EVERY: Duration = Duration::from_secs(10);
/// While we have no contacts at all, keep knocking on the bootstrap peers.
const JOIN_RETRY: Duration = Duration::from_secs(1);
const REFRESH_EVERY: Duration = Duration::from_secs(30);
const STALE_AFTER: Duration = Duration::from_secs(35);
const QUERY_TIMEOUT: Duration = Duration::from_millis(800);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
const SEND_TIMEOUT: Duration = Duration::from_secs(6);
/// Cap on cached certs (table contacts are never evicted by this).
const MAX_ROUTES: usize = 4096;

#[derive(Debug)]
pub struct Received {
    pub from: VerifyingKey,
    pub from_addr: EpochAddr,
    pub to_addr: EpochAddr,
    pub epoch: u64,
    /// Plain relays it passed through (0 = straight from the sender's link).
    pub hops: u8,
    /// It came through routers in routed envelopes (hop count not tracked).
    pub routed: bool,
    /// The port it was sent to, and the sender's port for replies (both 0
    /// for plain datagrams).
    pub port: u16,
    pub src_port: u16,
    pub data: Vec<u8>,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Stats {
    pub delivered: u64,
    pub forwarded: u64,
    pub dropped: u64,
    pub lookups: u64,
    pub queries_sent: u64,
    pub queries_answered: u64,
}

#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub addr: EpochAddr,
    pub identity: VerifyingKey,
    pub epoch: u64,
    pub via: Link,
    pub hops: u8,
    pub in_table: bool,
}

#[derive(Debug, Clone)]
pub struct LookupResult {
    pub kind: LookupKind,
    pub target: EpochAddr,
    pub found: bool,
    pub queries: u32,
    pub elapsed: Duration,
}

pub(crate) struct Route {
    cert: EpochCert,
    via: Link,
    hops: u8,
    /// We've heard from it directly on `via` (not just been told about it).
    verified: bool,
    last_seen: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LookupKind {
    /// Looking for someone we want to talk to.
    Find,
    /// Finding our own neighbors (on join, each epoch, periodically).
    Neighbors,
    /// Filling a far bucket with a random address in its range.
    Refresh,
    /// Resolving a name to its holder.
    Name,
    /// Checking a name is free before claiming it.
    Claim,
    /// Checking our claim won.
    Confirm,
    /// Delivering a registry operation to the name's storers.
    Publish,
    /// Handing a registration over to this epoch's storers.
    Replicate,
}

fn is_name_lookup(k: LookupKind) -> bool {
    matches!(k, LookupKind::Name | LookupKind::Claim | LookupKind::Confirm)
}

/// How a claim attempt ended.
#[derive(Debug, Clone, PartialEq)]
pub enum ClaimResult {
    /// The name is ours until `expires` (renewed automatically while we run).
    Held { name: String, expires: u64 },
    /// Someone else holds it.
    Taken { name: String, holder: VerifyingKey, expires: u64 },
    /// We claimed it but a competing claim won the majority.
    Lost { name: String, holder: Option<VerifyingKey> },
    Released { name: String },
}

type LookupKey = (EpochAddr, LookupKind);

pub(crate) struct Lookup {
    kind: LookupKind,
    qid: u64,
    started: Instant,
    queried: HashSet<EpochAddr>,
    inflight: HashMap<Link, (EpochAddr, Instant)>,
    queries: u32,
    /// How many times we've widened past the K closest after running dry.
    widened: u8,
    name: Option<String>,
    /// For Find: the card we're looking for (the target is its routing ID).
    card: Option<VerifyingKey>,
    /// For Find by IP address: the routing-ID bits inside the address.
    rid_prefix: Option<([u8; 16], u32)>,
    /// Registrations reported by storers, one per answering link.
    reports: Vec<(Link, NameState)>,
    value_replies: u8,
    /// What a Publish/Replicate lookup delivers to the closest nodes.
    payload: Option<Vec<u8>>,
    /// After publishing a claim, check that it won.
    confirm_after: bool,
}

/// A name lookup listens to this many storers and goes with the majority.
const NAME_REPLIES: u8 = 5;

/// Extra rounds a Find lookup may take beyond the K closest when it gets stuck.
const MAX_WIDEN: u8 = 2;

pub(crate) struct Pending {
    to: VerifyingKey,
    data: Vec<u8>,
    since: Instant,
}

pub struct Node {
    identity: Identity,
    pub clock: Clock,
    ratchet: EpochRatchet,
    past_keys: HashMap<u64, StaticSecret>,
    transports: Vec<Box<dyn Transport>>,
    bootstrap: HashSet<Link>,
    routes: HashMap<EpochAddr, Route>,
    table: KTable,
    lookups: HashMap<LookupKey, Lookup>,
    outbox: Vec<Pending>,
    failed: Vec<VerifyingKey>,
    lookup_log: Vec<LookupResult>,
    seen: HashSet<(u64, [u8; 12])>,
    /// Contacts we've already said hello to this epoch.
    introduced: HashSet<EpochAddr>,
    /// Who offered us a direct (UDP) link to a contact we haven't heard from
    /// yet: the mutual contact that can relay a hole punch request.
    told_by: HashMap<EpochAddr, Link>,
    /// Hole punches in progress: target → (first try, last try).
    punching: std::cell::RefCell<HashMap<EpochAddr, (Instant, Instant)>>,
    /// Cards we couldn't punch through to, and the contact that relays for us.
    nat_relay: HashMap<VerifyingKey, Link>,
    /// Rate limits for acting on punch packets: (window start, count) each.
    punch_budget: [(Instant, u32); 2],
    punch_seen: HashMap<VerifyingKey, Instant>,
    current: u64,
    last_announce: Instant,
    last_refresh: Instant,
    pub stats: Stats,
    streams: Streams,
    /// Incoming streams whose 2-byte port header hasn't fully arrived yet.
    stream_hdr: HashMap<(VerifyingKey, u32), Vec<u8>>,
    /// Our registrations.
    owned: HashMap<String, NameState>,
    /// Names to claim once we have contacts.
    pending_claims: Vec<String>,
    /// Registrations we store for others.
    name_store: HashMap<EpochAddr, NameState>,
    /// This epoch's hand-over votes: name key -> voter -> what it reported.
    name_votes: HashMap<EpochAddr, HashMap<VerifyingKey, NameState>>,
    name_results: Vec<NameResult>,
    claim_results: Vec<ClaimResult>,
    pins: HashMap<String, VerifyingKey>,
    /// Return paths learned from routed envelopes, like a switch learning
    /// MAC addresses: source address -> (link it came in on, hops away).
    back_routes: HashMap<EpochAddr, (Link, u8)>,
    /// Routing ID -> card, for everyone we know about.
    cards: HashMap<EpochAddr, VerifyingKey>,
    /// IP packets being put back together: (sender, id) -> pieces.
    ip_parts: HashMap<(VerifyingKey, u32), IpParts>,
    ip_inbox: Vec<(VerifyingKey, Vec<u8>)>,
    ip_next_id: u32,
    echo_replies: Vec<EchoReply>,
}

/// A reply to `ping`.
#[derive(Debug, Clone)]
pub struct EchoReply {
    pub from: VerifyingKey,
    pub id: u32,
    /// Plain relays it crossed on the way back.
    pub hops: u8,
    pub bytes: usize,
}

// ------------------------------------------------------------- link codec

fn enc_link(l: &Link, out: &mut Vec<u8>) {
    match l {
        Link::Udp(SocketAddr::V4(a)) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Link::Udp(SocketAddr::V6(a)) => {
            out.push(2);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Link::Eth { mac, .. } => {
            out.push(3);
            out.extend_from_slice(mac);
        }
        // never sent as a direct link: routed contacts are offered "via me"
        Link::Routed(_) => out.push(0),
    }
}

/// Decode a link as seen from our side of `from` (Ethernet MACs only make
/// sense on the segment the reply arrived on).
fn dec_link(b: &[u8], from: &Link) -> Option<(Link, usize)> {
    match (b.first()?, from) {
        (1, Link::Udp(_)) if b.len() >= 7 => {
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            Some((Link::Udp(SocketAddr::new(ip.into(), u16::from_be_bytes([b[5], b[6]]))), 7))
        }
        (2, Link::Udp(_)) if b.len() >= 19 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[1..17]).ok()?);
            Some((Link::Udp(SocketAddr::new(ip.into(), u16::from_be_bytes([b[17], b[18]]))), 19))
        }
        (3, Link::Eth { ifindex, .. }) if b.len() >= 7 => {
            Some((Link::Eth { ifindex: *ifindex, mac: b[1..7].try_into().ok()? }, 7))
        }
        _ => None, // wrong medium for our side of `from`
    }
}

fn link_len(kind: u8) -> Option<usize> {
    match kind {
        1 => Some(7),
        2 => Some(19),
        3 => Some(7),
        _ => None,
    }
}

fn same_medium(a: &Link, b: &Link) -> bool {
    match (a, b) {
        (Link::Udp(_), Link::Udp(_)) => true,
        (Link::Eth { ifindex: x, .. }, Link::Eth { ifindex: y, .. }) => x == y,
        _ => false,
    }
}

// ------------------------------------------------------------------- node

impl Node {
    pub fn new(identity: Identity, clock: Clock) -> Self {
        let now = clock.epoch();
        let ratchet = EpochRatchet::new(now);
        let mut past_keys = HashMap::new();
        past_keys.insert(now, ratchet.secret_for(now).unwrap());
        let me = routing_id(&identity.public());
        Node {
            identity,
            clock,
            ratchet,
            past_keys,
            transports: Vec::new(),
            bootstrap: HashSet::new(),
            routes: HashMap::new(),
            table: KTable::new(me),
            lookups: HashMap::new(),
            outbox: Vec::new(),
            failed: Vec::new(),
            lookup_log: Vec::new(),
            seen: HashSet::new(),
            introduced: HashSet::new(),
            told_by: HashMap::new(),
            punching: std::cell::RefCell::new(HashMap::new()),
            nat_relay: HashMap::new(),
            punch_budget: [(Instant::now(), 0); 2],
            punch_seen: HashMap::new(),
            current: now,
            last_announce: Instant::now(),
            last_refresh: Instant::now(),
            stats: Stats::default(),
            streams: Streams::default(),
            stream_hdr: HashMap::new(),
            owned: HashMap::new(),
            pending_claims: Vec::new(),
            name_store: HashMap::new(),
            name_votes: HashMap::new(),
            name_results: Vec::new(),
            claim_results: Vec::new(),
            pins: HashMap::new(),
            back_routes: HashMap::new(),
            cards: HashMap::new(),
            ip_parts: HashMap::new(),
            ip_inbox: Vec::new(),
            ip_next_id: 0,
            echo_replies: Vec::new(),
        }
    }

    pub fn udp(identity: Identity, clock: Clock, bind: &str) -> Result<Self, Error> {
        let mut n = Node::new(identity, clock);
        n.add_transport(Box::new(UdpTransport::bind(bind)?));
        Ok(n)
    }

    pub fn add_transport(&mut self, t: Box<dyn Transport>) {
        self.transports.push(t);
    }
    /// A bootstrap link: someone to say hello to so we can join.
    pub fn add_peer(&mut self, link: Link) {
        self.bootstrap.insert(link);
    }
    pub fn underlay(&self) -> Link {
        self.transports[0].local()
    }
    pub fn links(&self) -> Vec<Link> {
        self.transports.iter().map(|t| t.local()).collect()
    }
    pub fn card(&self) -> String {
        self.identity.card()
    }
    pub fn public(&self) -> VerifyingKey {
        self.identity.public()
    }
    pub fn epoch(&self) -> u64 {
        self.current
    }
    /// This epoch's address (what traffic is addressed to; changes every epoch).
    pub fn address(&self) -> EpochAddr {
        epoch_address(&self.identity.public(), self.current)
    }
    /// Our fixed place in the routing table (never changes).
    pub fn routing_id(&self) -> EpochAddr {
        routing_id(&self.identity.public())
    }

    /// The current-epoch route for the card with routing ID `rid`.
    pub(crate) fn route_by_rid(&self, rid: &EpochAddr) -> Option<&Route> {
        self.cards.get(rid).and_then(|c| self.routes.get(&epoch_address(c, self.current)))
    }
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }
    pub fn table_size(&self) -> usize {
        self.table.len()
    }
    pub fn bucket_sizes(&self) -> Vec<(usize, usize)> {
        self.table.bucket_sizes()
    }
    /// Messages handed to `send` that could not be delivered in time.
    pub fn take_failed(&mut self) -> Vec<VerifyingKey> {
        std::mem::take(&mut self.failed)
    }
    pub fn take_lookups(&mut self) -> Vec<LookupResult> {
        std::mem::take(&mut self.lookup_log)
    }

    /// Everything we know for the current epoch, table contacts first.
    pub fn routes(&self) -> Vec<RouteInfo> {
        let mut v: Vec<RouteInfo> = self
            .routes
            .iter()
            .filter(|(_, r)| r.cert.epoch == self.current)
            .map(|(a, r)| RouteInfo {
                addr: *a,
                identity: r.cert.identity,
                epoch: r.cert.epoch,
                via: r.via,
                hops: r.hops,
                in_table: self.table.contains(&routing_id(&r.cert.identity)),
            })
            .collect();
        let me = self.routing_id();
        v.sort_by_key(|r| (!r.in_table, r.hops, kad::distance(&routing_id(&r.identity), &me)));
        v
    }

    #[cfg(test)]
    pub(crate) fn forget(&mut self, addr: &EpochAddr) {
        if let Some(r) = self.routes.remove(addr) {
            self.table.remove(&routing_id(&r.cert.identity));
        }
    }

    // ---------------------------------------------------------- plumbing

    pub(crate) fn transport_for(&self, link: &Link) -> Result<&dyn Transport, Error> {
        self.transports.iter().find(|t| t.owns(link)).map(|t| t.as_ref()).ok_or(Error::NoRoute)
    }

    /// Largest packet we can hand to `link`. A routed link leaves room for
    /// a few envelope layers inside the smallest transport's MTU.
    pub(crate) fn link_mtu(&self, link: &Link) -> Result<usize, Error> {
        match link {
            Link::Routed(_) => {
                let min = self.transports.iter().map(|t| t.mtu()).min().ok_or(Error::NoRoute)?;
                Ok(min.saturating_sub(3 * ENV_HDR))
            }
            l => Ok(self.transport_for(l)?.mtu()),
        }
    }

    pub(crate) fn send_link(&self, link: &Link, pkt: &[u8]) -> Result<(), Error> {
        if let Link::Routed(dst) = link {
            return self.send_routed(dst, pkt, 0);
        }
        let t = self.transport_for(link)?;
        if pkt.len() > t.mtu() {
            return Err(Error::TooBig);
        }
        t.send(link, pkt)?;
        Ok(())
    }

    /// Wrap `pkt` in an envelope for `dst` and send it toward dst. If the way
    /// to dst is itself through another node, envelopes nest; each node on
    /// the way unwraps one layer.
    pub(crate) fn send_routed(&self, dst: &EpochAddr, pkt: &[u8], depth: u8) -> Result<(), Error> {
        if depth >= MAX_HOPS {
            return Err(Error::NoRoute);
        }
        let next = self.next_hop_rid(dst, None).ok_or(Error::NoRoute)?;
        let mut env = Vec::with_capacity(ENV_HDR + pkt.len());
        env.extend_from_slice(&[VERSION, T_ROUTED, MAX_HOPS]);
        env.extend_from_slice(&dst.0);
        env.extend_from_slice(&self.routing_id().0);
        env.extend_from_slice(pkt);
        match next {
            Link::Routed(d2) if d2 != *dst => self.send_routed(&d2, &env, depth + 1),
            Link::Routed(_) => Err(Error::NoRoute),
            l => self.send_link(&l, &env),
        }
    }

    /// Where to send an envelope for routing ID `dst`: our route to it, else
    /// the way its envelopes came from, else (greedy Kademlia) the table
    /// contact closest to it that is closer than we are. Never back to `from`.
    pub(crate) fn next_hop_rid(&self, dst: &EpochAddr, from: Option<&Link>) -> Option<Link> {
        // split horizon: never send it back out the way it came in, even
        // through a route that only looks different
        let not_back = |l: &Link| from.is_none() || self.first_hop(l, 0).as_ref() != from;
        if let Some(r) = self.route_by_rid(dst)
            && r.via != Link::Routed(*dst)
            && not_back(&r.via)
        {
            return Some(r.via);
        }
        if let Some((l, _)) = self.back_routes.get(dst).filter(|(l, _)| not_back(l)) {
            return Some(*l);
        }
        let me = kad::distance(&self.routing_id(), dst);
        self.table
            .closest(dst, K)
            .into_iter()
            .filter(|c| kad::distance(c, dst) < me)
            .filter_map(|c| self.route_by_rid(&c).map(|r| r.via))
            .find(|l| not_back(l) && !l.is_routed())
    }

    /// The physical link a route really leaves by, following routed hops.
    pub(crate) fn first_hop(&self, via: &Link, depth: u8) -> Option<Link> {
        match via {
            Link::Routed(r) if depth < MAX_HOPS => {
                let next = self
                    .route_by_rid(r)
                    .map(|x| x.via)
                    .filter(|v| *v != Link::Routed(*r))
                    .or_else(|| self.back_routes.get(r).map(|b| b.0))?;
                self.first_hop(&next, depth + 1)
            }
            Link::Routed(_) => None,
            l => Some(*l),
        }
    }

    pub(crate) fn secret(&self, epoch: u64) -> Option<StaticSecret> {
        self.past_keys.get(&epoch).cloned().or_else(|| self.ratchet.secret_for(epoch))
    }

    pub(crate) fn cert(&self, epoch: u64) -> EpochCert {
        let s = self.secret(epoch).expect("epoch key available");
        EpochCert::issue(&self.identity, epoch, &DhPublic::from(&s))
    }

    pub(crate) fn announce_packet(cert: &EpochCert) -> Vec<u8> {
        let mut pkt = vec![VERSION, T_ANNOUNCE, 0];
        pkt.extend_from_slice(&cert.encode());
        pkt
    }

    /// Links of contacts we have actually heard from this epoch.
    pub(crate) fn live_links(&self) -> HashSet<Link> {
        self.routes
            .values()
            .filter(|r| r.hops == 0 && r.verified && r.cert.epoch == self.current)
            .map(|r| r.via)
            .collect()
    }

    pub(crate) fn knows_link(&self, link: &Link) -> bool {
        self.routes.values().any(|r| r.hops == 0 && r.verified && r.via == *link)
    }

    /// Add or improve a route. Direct contacts we've heard from go in the table.
    pub(crate) fn learn(&mut self, cert: EpochCert, via: Link, hops: u8, verified: bool) {
        let addr = cert.address();
        let rid = routing_id(&cert.identity);
        self.cards.insert(rid, cert.identity);
        // Learning through a routed envelope: the sender itself is reached by
        // envelopes addressed to it; nodes it tells us about, through it.
        let (via, hops, verified) = match via {
            Link::Routed(a) if a == rid => match self.back_routes.get(&a) {
                Some((_, h)) => (via, (*h).max(1), false),
                None => return,
            },
            Link::Routed(a) => (via, self.route_by_rid(&a).map_or(1, |r| r.hops + 1).max(hops), false),
            _ => (via, hops, verified),
        };
        let now = Instant::now();
        if verified && hops == 0 {
            self.nat_relay.remove(&cert.identity); // heard directly: the hole is open
            self.told_by.remove(&addr);
        }
        let (replace, keep_verified) = match self.routes.get(&addr) {
            // punching failed before: an unproven direct link won't work either
            _ if !verified && hops == 0 && self.nat_relay.contains_key(&cert.identity) => {
                let relay = self.nat_relay[&cert.identity];
                if self.routes.get(&addr).is_none_or(|r| r.via != relay) {
                    self.routes.insert(addr, Route { cert: cert.clone(), via: relay, hops: 1, verified: false, last_seen: now });
                }
                return;
            }
            None => (true, false),
            // A plain multi-hop path only works if every relay on it knows the
            // destination; envelopes always find their way. Never trade one
            // for the other.
            Some(r) if r.via.is_routed() && !via.is_routed() && hops > 0 => (false, false),
            Some(r) => {
                let same = r.via == via && r.hops == hops;
                (hops < r.hops || same || (hops == r.hops && verified && !r.verified), same && r.verified)
            }
        };
        if replace {
            self.routes.insert(
                addr,
                Route { cert: cert.clone(), via, hops, verified: verified || keep_verified, last_seen: now },
            );
        }
        // Heard about a contact that would fit in our table: introduce
        // ourselves, so it learns us and confirms itself. This is what makes
        // neighborhoods complete quickly instead of waiting for a refresh.
        if !verified
            && hops == 0
            && cert.epoch == self.current
            && !self.table.contains(&rid)
            && self.table.has_room(&rid)
            && self.introduced.insert(addr)
        {
            self.greet(&via);
        }
        if verified && hops == 0 && cert.epoch == self.current {
            let was_empty = self.table.is_empty();
            if let Insert::Evicted(old) = self.table.insert(rid, now, STALE_AFTER) {
                let _ = old; // stays cached in routes; just not a table contact
            }
            if was_empty && !self.table.is_empty() {
                self.start_lookup(self.routing_id(), LookupKind::Neighbors); // first contact: find our neighbors
                // claims asked for before we knew anyone can be checked now
                for n in std::mem::take(&mut self.pending_claims) {
                    self.start_lookup_named(name_key(&n), LookupKind::Claim, Some(n));
                }
            }
        }
        self.cap_routes();
    }

    /// We heard from `from` directly: mark contacts on that link as live.
    pub(crate) fn touch(&mut self, from: &Link) {
        let now = Instant::now();
        let mut live = Vec::new();
        for r in self.routes.values_mut() {
            if r.hops == 0 && r.via == *from {
                r.verified = true;
                r.last_seen = now;
                if r.cert.epoch == self.current {
                    live.push(routing_id(&r.cert.identity));
                }
            }
        }
        for a in live {
            self.table.insert(a, now, STALE_AFTER);
        }
    }

    pub(crate) fn cap_routes(&mut self) {
        while self.routes.len() > MAX_ROUTES {
            let victim = self
                .routes
                .iter()
                .filter(|(_, r)| !self.table.contains(&routing_id(&r.cert.identity)))
                .min_by_key(|(_, r)| r.last_seen)
                .map(|(a, _)| *a);
            match victim {
                Some(a) => self.routes.remove(&a),
                None => break,
            };
        }
    }

    // ------------------------------------------------------ maintenance

    /// Housekeeping: rotate at epoch boundaries, re-announce, refresh the
    /// table. Call it regularly. Returns true if we moved to a new epoch.
    pub fn tick(&mut self) -> Result<bool, Error> {
        self.punch_timeouts();
        let now = self.clock.epoch();
        let mut rotated = false;
        if now > self.current {
            for e in self.current + 1..=now {
                self.past_keys.insert(e, self.ratchet.secret_for(e).unwrap());
            }
            self.ratchet.advance_to(now);
            self.current = now;
            self.past_keys.retain(|e, _| e + GRACE >= now);
            self.routes.retain(|_, r| in_window(r.cert.epoch, now));
            self.seen.retain(|(e, _)| e + GRACE >= now);
            self.introduced.clear();
            self.told_by.retain(|a, _| self.routes.contains_key(a));
            // Routing IDs don't change, so the table keeps its shape: we only
            // drop contacts that didn't pre-announce a cert for this epoch.
            let live: HashSet<EpochAddr> = self
                .routes
                .values()
                .filter(|r| r.hops == 0 && r.verified && r.cert.epoch == now)
                .map(|r| routing_id(&r.cert.identity))
                .collect();
            self.table.retain(|a| live.contains(a));
            let known: HashSet<VerifyingKey> = self.routes.values().map(|r| r.cert.identity).collect();
            self.cards.retain(|_, c| known.contains(c));
            self.name_votes.clear();
            // forget registrations that ended more than a lease ago
            self.name_store.retain(|_, st| st.ended(now).is_none_or(|e| e + LEASE > now));
            rotated = true;
            self.announce()?;
            self.hand_over_names();
            let wanted: Vec<VerifyingKey> = self.outbox.iter().map(|p| p.to).collect();
            for id in wanted {
                self.find(&id);
            }
        }
        self.renew_names();
        let retry = if self.table.is_empty() { JOIN_RETRY } else { ANNOUNCE_EVERY };
        if self.last_announce.elapsed() > retry {
            self.announce()?;
        }
        if self.last_refresh.elapsed() > REFRESH_EVERY && !self.table.is_empty() {
            self.last_refresh = Instant::now();
            self.start_lookup(self.routing_id(), LookupKind::Neighbors);

        }
        Ok(rotated)
    }

    /// Our certs for this epoch and the next, to bootstrap peers, live
    /// contacts, and every broadcast-capable segment.
    pub fn announce(&mut self) -> Result<(), Error> {
        let mut targets: HashSet<Link> = self.bootstrap.clone();
        targets.extend(self.live_links());
        targets.extend(self.transports.iter().filter_map(|t| t.broadcast()));
        for e in [self.current, self.current + 1] {
            let pkt = Self::announce_packet(&self.cert(e));
            for l in &targets {
                let _ = self.send_link(l, &pkt);
            }
        }
        self.last_announce = Instant::now();
        Ok(())
    }

    pub(crate) fn greet(&self, to: &Link) {
        for e in [self.current, self.current + 1] {
            let _ = self.send_link(to, &Self::announce_packet(&self.cert(e)));
        }
    }

    // -------------------------------------------------------------- send

    pub fn resolve(&self, identity: &VerifyingKey) -> Option<EpochAddr> {
        let a = epoch_address(identity, self.current);
        self.routes.contains_key(&a).then_some(a)
    }

    /// Send to an identity, looking it up first if needed. Delivery happens
    /// during later `poll` calls; failures show up in `take_failed`.
    pub fn send(&mut self, identity: &VerifyingKey, data: &[u8]) -> Result<(), Error> {
        let mut inner = Vec::with_capacity(data.len() + 1);
        inner.push(INNER_DGRAM);
        inner.extend_from_slice(data);
        self.send_inner(identity, inner)
    }

    /// Send a datagram to a service port on a card (looked up first if need
    /// be). `src_port` is where replies should go.
    pub fn send_port(&mut self, identity: &VerifyingKey, port: u16, src_port: u16, data: &[u8]) -> Result<(), Error> {
        let mut inner = Vec::with_capacity(data.len() + 5);
        inner.push(INNER_PDGRAM);
        inner.extend_from_slice(&port.to_be_bytes());
        inner.extend_from_slice(&src_port.to_be_bytes());
        inner.extend_from_slice(data);
        self.send_inner(identity, inner)
    }

    fn send_inner(&mut self, identity: &VerifyingKey, inner: Vec<u8>) -> Result<(), Error> {
        if let Some(dst) = self.resolve(identity) {
            let (pkt, via) = self.seal_raw(&dst, &inner)?;
            return self.send_link(&via, &pkt);
        }
        self.outbox.push(Pending { to: *identity, data: inner, since: Instant::now() });
        self.find(identity);
        Ok(())
    }

    pub(crate) fn flush_outbox(&mut self) {
        for p in std::mem::take(&mut self.outbox) {
            let target = epoch_address(&p.to, self.current);
            if self.routes.contains_key(&target) {
                if let Some(dst) = self.resolve(&p.to)
                    && let Ok((pkt, via)) = self.seal_raw(&dst, &p.data)
                {
                    let _ = self.send_link(&via, &pkt);
                }
            } else if p.since.elapsed() > SEND_TIMEOUT
                || !self.lookups.contains_key(&(routing_id(&p.to), LookupKind::Find))
            {
                self.failed.push(p.to); // lookup finished without finding them
            } else {
                self.outbox.push(p);
            }
        }
    }

    /// Build a sealed datagram for `dst` and return it with its first hop.
    pub fn seal(&self, dst: &EpochAddr, data: &[u8]) -> Result<(Vec<u8>, Link), Error> {
        let mut inner = Vec::with_capacity(data.len() + 1);
        inner.push(INNER_DGRAM);
        inner.extend_from_slice(data);
        self.seal_raw(dst, &inner)
    }

    pub(crate) fn seal_raw(&self, dst: &EpochAddr, data: &[u8]) -> Result<(Vec<u8>, Link), Error> {
        let route = self.routes.get(dst).ok_or(Error::UnknownPeer)?;
        let epoch = route.cert.epoch;
        let src = epoch_address(&self.identity.public(), epoch);
        let mine = self.secret(epoch).ok_or(Error::EpochOutOfWindow)?;
        let shared = mine.diffie_hellman(&DhPublic::from(route.cert.dh));
        let key = session_key(shared.as_bytes(), epoch, &src, dst);

        // If they've never heard from us directly (we found them through a
        // lookup, or reach them through a relay), introduce ourselves.
        let introduce = route.hops > 0 || !route.verified;
        if route.hops == 0 && !route.verified {
            self.maybe_punch(dst, &route.via);
        }
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let kind = if introduce { T_DATA_CERT } else { T_DATA };
        let mut pkt = vec![VERSION, kind, 0]; // ttl is zero while sealing (see aad)
        pkt.extend_from_slice(&epoch.to_be_bytes());
        pkt.extend_from_slice(&dst.0);
        pkt.extend_from_slice(&src.0);
        pkt.extend_from_slice(&nonce);
        if introduce {
            pkt.extend_from_slice(&self.cert(epoch).encode());
        }
        let ct = ChaCha20Poly1305::new(Key::from_slice(&key))
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad: &pkt })
            .map_err(|_| Error::DecryptFailed)?;
        pkt.extend_from_slice(&ct);
        pkt[2] = MAX_HOPS;
        Ok((pkt, route.via))
    }

    pub fn send_to(&self, dst: &EpochAddr, data: &[u8]) -> Result<(), Error> {
        let (pkt, via) = self.seal(dst, data)?;
        self.send_link(&via, &pkt)
    }

    /// Send now, if we already know where they are.
    pub fn send_to_identity(&self, id: &VerifyingKey, data: &[u8]) -> Result<EpochAddr, Error> {
        let dst = self.resolve(id).ok_or(Error::UnknownPeer)?;
        self.send_to(&dst, data)?;
        Ok(dst)
    }

    pub fn max_payload(&self, dst: &EpochAddr) -> Option<usize> {
        let r = self.routes.get(dst)?;
        Some(self.link_mtu(&r.via).ok()?.saturating_sub(DATA_HDR + TAG + 1))
    }

    // ----------------------------------------------------------- receive

    /// Drain every transport, then move lookups and queued sends along.
    pub fn poll(&mut self) -> Result<Vec<Received>, Error> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65536];
        for i in 0..self.transports.len() {
            while let Some((n, from)) = self.transports[i].recv(&mut buf)? {
                match self.handle(&buf[..n], from) {
                    Ok(Some(m)) => {
                        self.stats.delivered += 1;
                        out.push(m)
                    }
                    Ok(None) => {}
                    Err(_) => self.stats.dropped += 1,
                }
            }
        }
        self.advance_lookups();
        self.flush_outbox();
        for (peer, frame) in self.streams.poll_transmit(Instant::now()) {
            self.send_stream_frame(&peer, &frame);
        }
        Ok(out)
    }

    pub fn handle(&mut self, pkt: &[u8], from: Link) -> Result<Option<Received>, Error> {
        if pkt.len() < 3 || pkt[0] != VERSION {
            return Err(Error::BadPacket);
        }
        match pkt[1] {
            T_ANNOUNCE => self.on_announce(pkt, from).map(|_| None),
            T_DATA | T_DATA_CERT => self.on_data(pkt, from),
            T_FIND | T_FIND_NAME => self.on_find(pkt, from).map(|_| None),
            T_ROUTED => self.on_routed(pkt, from),
            T_NAMES => self.on_names(pkt, from).map(|_| None),
            T_NODES => self.on_nodes(pkt, from).map(|_| None),
            T_PUNCH_REQ => self.on_punch_req(pkt, from).map(|_| None),
            T_PUNCH => self.on_punch(pkt, from).map(|_| None),
            _ => Err(Error::BadPacket),
        }
    }

    pub(crate) fn checked_cert(&self, b: &[u8]) -> Result<EpochCert, Error> {
        let cert = EpochCert::decode(b)?;
        if !in_window(cert.epoch, self.current) {
            return Err(Error::EpochOutOfWindow);
        }
        cert.verify()?;
        Ok(cert)
    }

    /// An envelope: unwrap it if it's for us, else pass it toward its dst.
    pub(crate) fn on_routed(&mut self, pkt: &[u8], from: Link) -> Result<Option<Received>, Error> {
        if pkt.len() < ENV_HDR + 3 {
            return Err(Error::BadPacket);
        }
        let ttl = pkt[2];
        let dst = EpochAddr(pkt[3..19].try_into().unwrap());
        let src = EpochAddr(pkt[19..35].try_into().unwrap());
        match from {
            // an envelope inside an envelope: the inner sender is reached back
            // the same way the outer one came in (through the node that wrapped it)
            Link::Routed(outer) => {
                if let Some((l, h)) = self.back_routes.get(&outer).copied() {
                    self.back_routes.insert(src, (l, h + 1));
                }
            }
            l => {
                self.back_routes.insert(src, (l, MAX_HOPS.saturating_sub(ttl) + 1));
            }
        }
        if dst == self.routing_id() {
            // Charge the hops this envelope used to what's inside, so hop
            // counts (and the loop guard) cover the whole path.
            let mut inner = pkt[ENV_HDR..].to_vec();
            if inner.len() > 3 && matches!(inner[1], T_DATA | T_DATA_CERT | T_ROUTED) {
                let used = MAX_HOPS.saturating_sub(ttl) + 1;
                inner[2] = inner[2].saturating_sub(used).max(1);
            }
            return self.handle(&inner, Link::Routed(src)).map(|r| {
                r.map(|mut m| {
                    m.routed = true;
                    m
                })
            });
        }
        if ttl <= 1 {
            return Err(Error::TtlExpired);
        }
        let next = self.next_hop_rid(&dst, Some(&from)).ok_or(Error::NoRoute)?;
        let mut fwd = pkt.to_vec();
        fwd[2] = ttl - 1;
        self.send_link(&next, &fwd)?;
        self.stats.forwarded += 1;
        Ok(None)
    }

    pub(crate) fn on_announce(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
        if from.is_routed() {
            return Err(Error::BadPacket); // announcements never leave their segment
        }
        if pkt[2] != 0 {
            return Err(Error::BadPacket); // announcements are one hop only now
        }
        let cert = self.checked_cert(&pkt[3..])?;
        if cert.identity == self.identity.public() {
            return Ok(());
        }
        let new_link = !self.knows_link(&from);
        self.learn(cert, from, 0, true);
        if new_link {
            self.greet(&from);
        }
        Ok(())
    }

    pub(crate) fn on_data(&mut self, pkt: &[u8], from: Link) -> Result<Option<Received>, Error> {
        let hdr = if pkt[1] == T_DATA_CERT { DATA_HDR + EpochCert::LEN } else { DATA_HDR };
        if pkt.len() < hdr + TAG {
            return Err(Error::BadPacket);
        }
        let ttl = pkt[2];
        let epoch = u64::from_be_bytes(pkt[3..11].try_into().unwrap());
        let dst = EpochAddr(pkt[11..27].try_into().unwrap());
        let src = EpochAddr(pkt[27..43].try_into().unwrap());
        let nonce: [u8; 12] = pkt[43..55].try_into().unwrap();
        if !in_window(epoch, self.current) {
            return Err(Error::EpochOutOfWindow);
        }

        let me = epoch_address(&self.identity.public(), epoch);
        if dst != me {
            if ttl <= 1 {
                return Err(Error::TtlExpired);
            }
            // Plain data is relayed only along a route we know (a "via me" we
            // offered). Anything longer travels in routed envelopes, which are
            // forwarded by routing ID, greedily if need be (on_routed).
            let next = self.routes.get(&dst).map(|r| r.via).filter(|l| *l != from).ok_or(Error::NoRoute)?;
            let mut fwd = pkt.to_vec();
            fwd[2] = ttl - 1;
            self.send_link(&next, &fwd)?;
            self.stats.forwarded += 1;
            return Ok(None);
        }

        // an introduced sender: check its cert really is for this src/epoch
        let intro = if hdr > DATA_HDR {
            let c = self.checked_cert(&pkt[DATA_HDR..hdr])?;
            if c.address() != src || c.epoch != epoch {
                return Err(Error::BadSignature);
            }
            Some(c)
        } else {
            None
        };
        let (identity, their_dh) = match (&intro, self.routes.get(&src)) {
            (Some(c), _) => (c.identity, c.dh),
            (None, Some(r)) if r.cert.epoch == epoch => (r.cert.identity, r.cert.dh),
            _ => return Err(Error::UnknownPeer),
        };
        let mine = self.secret(epoch).ok_or(Error::EpochOutOfWindow)?;
        let shared = mine.diffie_hellman(&DhPublic::from(their_dh));
        let key = session_key(shared.as_bytes(), epoch, &src, &dst);
        let mut aad = pkt[..hdr].to_vec();
        aad[2] = 0;
        let data = ChaCha20Poly1305::new(Key::from_slice(&key))
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &pkt[hdr..], aad: &aad })
            .map_err(|_| Error::DecryptFailed)?;
        if !self.seen.insert((epoch, nonce)) {
            return Err(Error::Replay);
        }
        // only now, after authentication, remember the sender and how to answer:
        // directly if it came straight to us, else back through the relay
        if let Some(c) = intro {
            if ttl == MAX_HOPS {
                let new_link = !from.is_routed() && !self.knows_link(&from);
                self.learn(c, from, 0, true);
                if new_link {
                    self.greet(&from);
                }
            } else {
                self.learn(c, from, MAX_HOPS - ttl, false);
            }
        }
        if let Some(r) = self.routes.get_mut(&src) {
            r.last_seen = Instant::now();
        }
        match data.first() {
            Some(&INNER_DGRAM) => Ok(Some(Received {
                from: identity,
                from_addr: src,
                to_addr: dst,
                epoch,
                hops: MAX_HOPS - ttl,
                routed: from.is_routed(),
                port: 0,
                src_port: 0,
                data: data[1..].to_vec(),
            })),
            Some(&INNER_PDGRAM) if data.len() >= 5 => Ok(Some(Received {
                from: identity,
                from_addr: src,
                to_addr: dst,
                epoch,
                hops: MAX_HOPS - ttl,
                routed: from.is_routed(),
                port: u16::from_be_bytes([data[1], data[2]]),
                src_port: u16::from_be_bytes([data[3], data[4]]),
                data: data[5..].to_vec(),
            })),
            Some(&INNER_STREAM) => {
                for back in self.streams.on_frame(identity, &data[1..], Instant::now()) {
                    self.send_stream_frame(&identity, &back);
                }
                Ok(None)
            }
            Some(&INNER_NAME_OP) => self.on_name_op(&identity, &data[1..]).map(|_| None),
            Some(&INNER_REPLICA) => self.on_replica(&identity, &data[1..]).map(|_| None),
            Some(&INNER_IP) => self.on_ip(identity, &data[1..]).map(|_| None),
            Some(&INNER_ECHO) => {
                // every node answers ping, like a host answering ICMP echo
                if let Some(dst) = self.resolve(&identity) {
                    let mut reply = data.to_vec();
                    reply[0] = INNER_ECHO_REPLY;
                    let (pkt, via) = self.seal_raw(&dst, &reply)?;
                    self.send_link(&via, &pkt)?;
                }
                Ok(None)
            }
            Some(&INNER_ECHO_REPLY) if data.len() >= 5 => {
                self.echo_replies.push(EchoReply {
                    from: identity,
                    id: u32::from_be_bytes(data[1..5].try_into().unwrap()),
                    hops: MAX_HOPS - ttl,
                    bytes: data.len() - 1,
                });
                Ok(None)
            }
            _ => Err(Error::BadPacket),
        }
    }
}
