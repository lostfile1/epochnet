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
const ENV_HDR: usize = 3 + 16 + 16;

/// First byte inside a sealed payload: what the rest is.
const INNER_DGRAM: u8 = 0x00;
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

struct Route {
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

struct Lookup {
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

struct Pending {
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
    current: u64,
    last_announce: Instant,
    last_refresh: Instant,
    pub stats: Stats,
    streams: Streams,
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
            current: now,
            last_announce: Instant::now(),
            last_refresh: Instant::now(),
            stats: Stats::default(),
            streams: Streams::default(),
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
    fn route_by_rid(&self, rid: &EpochAddr) -> Option<&Route> {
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

    fn transport_for(&self, link: &Link) -> Result<&dyn Transport, Error> {
        self.transports.iter().find(|t| t.owns(link)).map(|t| t.as_ref()).ok_or(Error::NoRoute)
    }

    /// Largest packet we can hand to `link`. A routed link leaves room for
    /// a few envelope layers inside the smallest transport's MTU.
    fn link_mtu(&self, link: &Link) -> Result<usize, Error> {
        match link {
            Link::Routed(_) => {
                let min = self.transports.iter().map(|t| t.mtu()).min().ok_or(Error::NoRoute)?;
                Ok(min.saturating_sub(3 * ENV_HDR))
            }
            l => Ok(self.transport_for(l)?.mtu()),
        }
    }

    fn send_link(&self, link: &Link, pkt: &[u8]) -> Result<(), Error> {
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
    fn send_routed(&self, dst: &EpochAddr, pkt: &[u8], depth: u8) -> Result<(), Error> {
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
    fn next_hop_rid(&self, dst: &EpochAddr, from: Option<&Link>) -> Option<Link> {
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
    fn first_hop(&self, via: &Link, depth: u8) -> Option<Link> {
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

    fn secret(&self, epoch: u64) -> Option<StaticSecret> {
        self.past_keys.get(&epoch).cloned().or_else(|| self.ratchet.secret_for(epoch))
    }

    fn cert(&self, epoch: u64) -> EpochCert {
        let s = self.secret(epoch).expect("epoch key available");
        EpochCert::issue(&self.identity, epoch, &DhPublic::from(&s))
    }

    fn announce_packet(cert: &EpochCert) -> Vec<u8> {
        let mut pkt = vec![VERSION, T_ANNOUNCE, 0];
        pkt.extend_from_slice(&cert.encode());
        pkt
    }

    /// Links of contacts we have actually heard from this epoch.
    fn live_links(&self) -> HashSet<Link> {
        self.routes
            .values()
            .filter(|r| r.hops == 0 && r.verified && r.cert.epoch == self.current)
            .map(|r| r.via)
            .collect()
    }

    fn knows_link(&self, link: &Link) -> bool {
        self.routes.values().any(|r| r.hops == 0 && r.verified && r.via == *link)
    }

    /// Add or improve a route. Direct contacts we've heard from go in the table.
    fn learn(&mut self, cert: EpochCert, via: Link, hops: u8, verified: bool) {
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
        let (replace, keep_verified) = match self.routes.get(&addr) {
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
    fn touch(&mut self, from: &Link) {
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

    fn cap_routes(&mut self) {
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

    fn greet(&self, to: &Link) {
        for e in [self.current, self.current + 1] {
            let _ = self.send_link(to, &Self::announce_packet(&self.cert(e)));
        }
    }

    // ----------------------------------------------------------- lookups

    /// Start finding `identity` for this epoch. Results arrive through poll.
    pub fn find(&mut self, identity: &VerifyingKey) {
        let rid = routing_id(identity);
        self.cards.insert(rid, *identity);
        self.start_lookup(rid, LookupKind::Find);
        if let Some(lk) = self.lookups.get_mut(&(rid, LookupKind::Find)) {
            lk.card = Some(*identity);
        }
    }

    fn start_lookup(&mut self, target: EpochAddr, kind: LookupKind) {
        self.start_lookup_named(target, kind, None);
    }

    fn start_lookup_named(&mut self, target: EpochAddr, kind: LookupKind, name: Option<String>) {
        if self.lookups.contains_key(&(target, kind)) {
            return;
        }
        self.lookups.insert(
            (target, kind),
            Lookup {
                name,
                card: None,
                rid_prefix: None,
                reports: Vec::new(),
                value_replies: 0,
                payload: None,
                confirm_after: false,
                kind,
                qid: OsRng.next_u64(),
                started: Instant::now(),
                queried: HashSet::new(),
                inflight: HashMap::new(),
                queries: 0,
                widened: 0,
            },
        );
    }

    /// Kademlia's join step: after finding our neighbors, look up a random
    /// address in every bucket farther out than our nearest contact, so we
    /// know someone in each region of the address space, not just our own.
    fn refresh_far_buckets(&mut self) {
        let Some(nearest) = self.table.nearest_bucket() else { return };
        let full: HashSet<usize> =
            self.table.bucket_sizes().into_iter().filter(|&(_, n)| n >= K).map(|(i, _)| i).collect();
        for i in 0..nearest {
            if !full.contains(&i) {
                let mut r = [0u8; 16];
                OsRng.fill_bytes(&mut r);
                let t = self.table.random_in_bucket(i, u128::from_be_bytes(r));
                self.start_lookup(t, LookupKind::Refresh);
            }
        }
    }

    fn find_packet(&self, qid: u64, target: &EpochAddr, kind: LookupKind) -> Vec<u8> {
        let t = if is_name_lookup(kind) { T_FIND_NAME } else { T_FIND };
        let mut pkt = vec![VERSION, t];
        pkt.extend_from_slice(&qid.to_be_bytes());
        pkt.extend_from_slice(&target.0);
        pkt.extend_from_slice(&self.cert(self.current).encode());
        pkt
    }

    fn advance_lookups(&mut self) {
        let keys: Vec<LookupKey> = self.lookups.keys().copied().collect();
        let now = Instant::now();
        for key in keys {
            let t = key.0;
            let mut lk = self.lookups.remove(&key).unwrap();
            // drop queries that never came back; forget hearsay contacts that didn't answer
            let expired: Vec<Link> = lk
                .inflight
                .iter()
                .filter(|(_, (_, at))| now.duration_since(*at) > QUERY_TIMEOUT)
                .map(|(l, _)| *l)
                .collect();
            for l in expired {
                let (a, _) = lk.inflight.remove(&l).unwrap();
                if self.routes.get(&a).is_some_and(|r| !r.verified) {
                    self.routes.remove(&a);
                }
            }

            let found = match lk.kind {
                LookupKind::Find => {
                    let card = lk.card.or_else(|| lk.rid_prefix.and_then(|(p, n)| self.card_for_bits(&p, n)));
                    card.is_some_and(|c| self.routes.contains_key(&epoch_address(&c, self.current)))
                }
                k if is_name_lookup(k) => !lk.reports.is_empty(),
                _ => false,
            };
            // a name lookup keeps going until enough storers have answered
            let enough = match lk.kind {
                k if is_name_lookup(k) => lk.value_replies >= NAME_REPLIES,
                _ => found,
            };
            let timed_out = now.duration_since(lk.started) > LOOKUP_TIMEOUT;

            // the K closest contacts we know of, asked or not; ones on other
            // segments are asked through routed envelopes
            let mut close: Vec<(EpochAddr, EpochAddr)> = self
                .routes
                .iter()
                .filter(|(_, r)| r.cert.epoch == self.current)
                .map(|(a, r)| (*a, routing_id(&r.cert.identity)))
                .collect();
            close.sort_by_key(|(_, rid)| kad::distance(rid, &t));
            let close: Vec<EpochAddr> = close.into_iter().map(|(a, _)| a).collect();
            let pick = |lk: &Lookup| -> Vec<EpochAddr> {
                close
                    .iter()
                    .take(K * (1 + lk.widened as usize))
                    .filter(|a| !lk.queried.contains(a))
                    .copied()
                    .collect()
            };
            let mut unasked = pick(&lk);
            // Stuck in a cluster that doesn't know the target's region? Ask the
            // next-closest contacts we haven't tried before giving up.
            while !found
                && unasked.is_empty()
                && lk.inflight.is_empty()
                && (lk.kind == LookupKind::Find || is_name_lookup(lk.kind))
                && lk.widened < MAX_WIDEN
            {
                lk.widened += 1;
                unasked = pick(&lk);
            }

            if enough || timed_out || (unasked.is_empty() && lk.inflight.is_empty()) {
                self.stats.lookups += 1;
                self.lookup_log.push(LookupResult {
                    kind: lk.kind,
                    target: t,
                    found: found || !(lk.kind == LookupKind::Find || is_name_lookup(lk.kind)),
                    queries: lk.queries,
                    elapsed: now.duration_since(lk.started),
                });
                match lk.kind {
                    LookupKind::Neighbors => self.refresh_far_buckets(),
                    // a miss means a hole in our table around that address: patch it
                    LookupKind::Find if !found => {
                        if let Some(i) = kad::bucket_index(&self.routing_id(), &t) {
                            let mut r = [0u8; 16];
                            OsRng.fill_bytes(&mut r);
                            let a = self.table.random_in_bucket(i, u128::from_be_bytes(r));
                            self.start_lookup(a, LookupKind::Refresh);
                        }
                    }
                    k if is_name_lookup(k) => self.name_lookup_done(&t, lk),
                    LookupKind::Publish | LookupKind::Replicate => self.deliver_to_closest(&t, lk),
                    _ => {}
                }
                continue;
            }

            let pkt = self.find_packet(lk.qid, &t, lk.kind);
            for a in unasked {
                if lk.inflight.len() >= ALPHA {
                    break;
                }
                lk.queried.insert(a);
                let r = &self.routes[&a];
                let via = if r.hops == 0 { r.via } else { Link::Routed(routing_id(&r.cert.identity)) };
                if lk.inflight.contains_key(&via) {
                    continue;
                }
                if self.send_link(&via, &pkt).is_ok() {
                    lk.inflight.insert(via, (a, now));
                    lk.queries += 1;
                    self.stats.queries_sent += 1;
                }
            }
            self.lookups.insert(key, lk);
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
        if self.resolve(identity).is_some() {
            return self.send_to_identity(identity, data).map(|_| ());
        }
        self.outbox.push(Pending { to: *identity, data: data.to_vec(), since: Instant::now() });
        self.find(identity);
        Ok(())
    }

    fn flush_outbox(&mut self) {
        for p in std::mem::take(&mut self.outbox) {
            let target = epoch_address(&p.to, self.current);
            if self.routes.contains_key(&target) {
                let _ = self.send_to_identity(&p.to, &p.data);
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

    fn seal_raw(&self, dst: &EpochAddr, data: &[u8]) -> Result<(Vec<u8>, Link), Error> {
        let route = self.routes.get(dst).ok_or(Error::UnknownPeer)?;
        let epoch = route.cert.epoch;
        let src = epoch_address(&self.identity.public(), epoch);
        let mine = self.secret(epoch).ok_or(Error::EpochOutOfWindow)?;
        let shared = mine.diffie_hellman(&DhPublic::from(route.cert.dh));
        let key = session_key(shared.as_bytes(), epoch, &src, dst);

        // If they've never heard from us directly (we found them through a
        // lookup, or reach them through a relay), introduce ourselves.
        let introduce = route.hops > 0 || !route.verified;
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
            _ => Err(Error::BadPacket),
        }
    }

    fn checked_cert(&self, b: &[u8]) -> Result<EpochCert, Error> {
        let cert = EpochCert::decode(b)?;
        if !in_window(cert.epoch, self.current) {
            return Err(Error::EpochOutOfWindow);
        }
        cert.verify()?;
        Ok(cert)
    }

    /// An envelope: unwrap it if it's for us, else pass it toward its dst.
    fn on_routed(&mut self, pkt: &[u8], from: Link) -> Result<Option<Received>, Error> {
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

    fn on_announce(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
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

    fn on_find(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
        if pkt.len() != 2 + 8 + 16 + EpochCert::LEN {
            return Err(Error::BadPacket);
        }
        let qid: [u8; 8] = pkt[2..10].try_into().unwrap();
        let target = EpochAddr(pkt[10..26].try_into().unwrap());
        let asker = self.checked_cert(&pkt[26..])?;
        if asker.identity == self.identity.public() {
            return Ok(());
        }
        let asker_id = asker.identity;
        let epoch = asker.epoch;
        let wants_names = pkt[1] == T_FIND_NAME;
        let new_link = !from.is_routed() && !self.knows_link(&from);
        self.learn(asker, from, 0, true); // Kademlia: every query teaches us a contact
        if new_link {
            self.greet(&from);
        }

        // a name lookup and we hold claims for that key: hand them over
        if wants_names && let Some(st) = self.name_store.get(&target) {
            let mut reply = vec![VERSION, T_NAMES];
            reply.extend_from_slice(&qid);
            reply.extend_from_slice(&st.encode());
            self.send_link(&from, &reply)?;
            self.stats.queries_answered += 1;
            return Ok(());
        }

        // split horizon: don't offer routes that lead back toward the asker
        let asker_link = match from {
            Link::Routed(rid) => self.back_routes.get(&rid).map(|b| b.0),
            l => Some(l),
        };
        let mut close: Vec<(&EpochAddr, &Route)> = self
            .routes
            .iter()
            .filter(|(_, r)| r.cert.epoch == epoch && r.cert.identity != asker_id && r.via != from)
            .filter(|(_, r)| r.hops == 0 || asker_link.is_none() || self.first_hop(&r.via, 0) != asker_link)
            .collect();
        close.sort_by_key(|(_, r)| kad::distance(&routing_id(&r.cert.identity), &target));

        let mtu = self.link_mtu(&from)?;
        let mut reply = vec![VERSION, T_NODES];
        reply.extend_from_slice(&qid);
        reply.push(0); // count, filled in below
        let mut count = 0u8;
        for (_, r) in close.into_iter().take(K) {
            let mut entry = Vec::with_capacity(1 + EpochCert::LEN + 19);
            if r.hops == 0 && same_medium(&r.via, &from) {
                entry.push(0); // reach it directly at this link
                entry.extend_from_slice(&r.cert.encode());
                enc_link(&r.via, &mut entry);
            } else {
                entry.push(1); // not reachable on your medium: go through me
                entry.extend_from_slice(&r.cert.encode());
            }
            if reply.len() + entry.len() > mtu {
                break;
            }
            reply.extend_from_slice(&entry);
            count += 1;
        }
        reply[10] = count;
        self.send_link(&from, &reply)?;
        self.stats.queries_answered += 1;
        Ok(())
    }

    fn on_nodes(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
        if pkt.len() < 11 {
            return Err(Error::BadPacket);
        }
        let qid = u64::from_be_bytes(pkt[2..10].try_into().unwrap());
        let Some(target) = self.lookups.iter().find(|(_, l)| l.qid == qid).map(|(t, _)| *t) else {
            return Err(Error::UnknownPeer); // unsolicited: ignore, don't let it poison the table
        };
        if !self.lookups[&target].inflight.contains_key(&from) {
            return Err(Error::UnknownPeer);
        }
        self.touch(&from);
        self.lookups.get_mut(&target).unwrap().inflight.remove(&from);

        let count = pkt[10] as usize;
        let mut p = 11;
        for _ in 0..count.min(K) {
            let kind = *pkt.get(p).ok_or(Error::BadPacket)?;
            let cert_b = pkt.get(p + 1..p + 1 + EpochCert::LEN).ok_or(Error::BadPacket)?;
            p += 1 + EpochCert::LEN;
            let link = if kind == 0 {
                let lk = *pkt.get(p).ok_or(Error::BadPacket)?;
                let len = link_len(lk).ok_or(Error::BadPacket)?;
                let raw = pkt.get(p..p + len).ok_or(Error::BadPacket)?;
                p += len;
                dec_link(raw, &from).map(|(l, _)| l)
            } else {
                None
            };
            let Ok(cert) = self.checked_cert(cert_b) else { continue };
            if cert.identity == self.identity.public() {
                continue;
            }
            match (kind, link) {
                (0, Some(l)) if l != from => self.learn(cert, l, 0, false),
                (0, Some(_)) => {} // that's the responder itself
                _ => self.learn(cert, from, 1, false), // relay through the responder
            }
        }
        Ok(())
    }

    fn on_names(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
        if pkt.len() < 11 {
            return Err(Error::BadPacket);
        }
        let qid = u64::from_be_bytes(pkt[2..10].try_into().unwrap());
        let Some(key) = self
            .lookups
            .iter()
            .find(|(_, l)| l.qid == qid && is_name_lookup(l.kind) && l.inflight.contains_key(&from))
            .map(|(k, _)| *k)
        else {
            return Err(Error::UnknownPeer);
        };
        self.touch(&from);
        let st = NameState::decode(&pkt[10..])?;
        let ok = st.verify().is_ok() && name_key(st.name()) == key.0;
        let lk = self.lookups.get_mut(&key).unwrap();
        lk.inflight.remove(&from);
        if ok && !lk.reports.iter().any(|(l, _)| *l == from) {
            lk.reports.push((from, st));
            lk.value_replies = lk.value_replies.saturating_add(1);
        }
        Ok(())
    }

    /// A storer received a fresh operation. It must come from the card it is
    /// about, over an authenticated link: holding a name means being online.
    fn on_name_op(&mut self, sender: &VerifyingKey, b: &[u8]) -> Result<(), Error> {
        let (op, _) = NameOp::decode(b)?;
        if op.card != *sender {
            return Err(Error::BadSignature); // relayed or forged: not from the holder's own node
        }
        let key = name_key(&op.name);
        match NameState::apply(self.name_store.get(&key), op, self.current) {
            Ok(st) => {
                self.name_store.insert(key, st);
                Ok(())
            }
            Err(_) => Err(Error::BadPacket), // taken, not the holder, stale or invalid
        }
    }

    /// A registration handed over by another node: one vote from `sender`.
    /// What we keep is what most voters (us included) agree on.
    fn on_replica(&mut self, sender: &VerifyingKey, b: &[u8]) -> Result<(), Error> {
        let st = NameState::decode(b)?;
        st.verify()?;
        let key = name_key(st.name());
        self.name_votes.entry(key).or_default().insert(*sender, st);
        let votes = &self.name_votes[&key];
        let mut reports: Vec<(NameState, usize)> = votes.values().map(|s| (s.clone(), 1)).collect();
        let mine = self.name_store.get(&key).cloned();
        if let Some(m) = &mine {
            reports.push((m.clone(), 1));
        }
        let Some((winner, _)) = settle(&reports, self.current) else { return Ok(()) };
        // The registration we already hold is the incumbent: a different live
        // one replaces it only with strictly more votes. One liar can't flip it.
        if let Some(m) = &mine
            && m.holder(self.current).is_some()
            && winner.id() != m.id()
        {
            let count = |id: [u8; 32]| votes.values().filter(|s| s.id() == id).count();
            if count(winner.id()) <= count(m.id()) + 1 {
                return Ok(());
            }
        }
        self.name_store.insert(key, winner);
        Ok(())
    }

    fn name_lookup_done(&mut self, key: &EpochAddr, lk: Lookup) {
        let now = self.current;
        let name = lk.name.clone().unwrap_or_default();
        let mut reports: Vec<(NameState, usize)> = lk.reports.iter().map(|(_, s)| (s.clone(), 1)).collect();
        if let Some(mine) = self.name_store.get(key) {
            reports.push((mine.clone(), 1));
        }
        let settled = settle(&reports, now);
        let holder = settled.as_ref().and_then(|(s, _)| s.holder(now));
        let expires = settled.as_ref().filter(|_| holder.is_some()).map(|(s, _)| s.expires());
        let me = self.identity.public();
        match lk.kind {
            LookupKind::Name => {
                let pinned = self.pins.get(&name).copied();
                let disputed = settled.as_ref().is_some_and(|(_, d)| *d);
                self.name_results.push(NameResult { name, holder, expires, disputed, pinned });
            }
            LookupKind::Claim => match holder {
                None => self.claim_now(&name),
                Some(h) if h == me => {
                    // already ours (e.g. we restarted): keep it alive
                    let st = settled.unwrap().0;
                    self.claim_results.push(ClaimResult::Held { name: name.clone(), expires: st.expires() });
                    self.owned.insert(name, st);
                }
                Some(h) => self.claim_results.push(ClaimResult::Taken { name, holder: h, expires: expires.unwrap_or(0) }),
            },
            LookupKind::Confirm => {
                if holder == Some(me) {
                    self.claim_results.push(ClaimResult::Held { name, expires: expires.unwrap_or(0) });
                } else {
                    self.owned.remove(&name);
                    self.claim_results.push(ClaimResult::Lost { name, holder });
                }
            }
            _ => {}
        }
    }

    /// The name looked free: do the work, claim it, send it to the storers.
    fn claim_now(&mut self, name: &str) {
        let now = self.current;
        let Ok(op) = NameOp::make(&self.identity, Op::Claim, name, 0, now, now + LEASE) else { return };
        let key = name_key(name);
        if let Ok(st) = NameState::apply(self.name_store.get(&key), op.clone(), now) {
            self.name_store.insert(key, st.clone());
            self.owned.insert(name.to_string(), st);
        }
        self.publish(name, &op, true);
    }

    fn publish(&mut self, name: &str, op: &NameOp, confirm_after: bool) {
        let key = name_key(name);
        self.lookups.remove(&(key, LookupKind::Publish));
        self.start_lookup_named(key, LookupKind::Publish, Some(name.to_string()));
        if let Some(lk) = self.lookups.get_mut(&(key, LookupKind::Publish)) {
            lk.payload = Some(op.encode());
            lk.confirm_after = confirm_after;
        }
    }

    /// Send a Publish/Replicate payload to the K nodes closest to the name key,
    /// sealed, so they know exactly who sent it.
    fn deliver_to_closest(&mut self, key: &EpochAddr, lk: Lookup) {
        let Some(payload) = lk.payload else { return };
        let kind = if lk.kind == LookupKind::Publish { INNER_NAME_OP } else { INNER_REPLICA };
        let mut close: Vec<(EpochAddr, EpochAddr)> = self
            .routes
            .iter()
            .filter(|(_, r)| r.cert.epoch == self.current)
            .map(|(a, r)| (*a, routing_id(&r.cert.identity)))
            .collect();
        close.sort_by_key(|(_, rid)| kad::distance(rid, key));
        let close: Vec<EpochAddr> = close.into_iter().map(|(a, _)| a).collect();
        let mut inner = vec![kind];
        inner.extend_from_slice(&payload);
        for dst in close.into_iter().take(K) {
            if let Ok((pkt, via)) = self.seal_raw(&dst, &inner) {
                let _ = self.send_link(&via, &pkt);
            }
        }
        if lk.confirm_after
            && let Some(n) = lk.name
        {
            self.start_lookup_named(*key, LookupKind::Confirm, Some(n));
        }
    }

    /// New epoch, new storers: pass on every registration we store or own.
    fn hand_over_names(&mut self) {
        let mut out: Vec<(String, NameState)> =
            self.name_store.values().map(|s| (s.name().to_string(), s.clone())).collect();
        out.extend(self.owned.iter().map(|(n, s)| (n.clone(), s.clone())));
        for (name, st) in out {
            let key = name_key(&name);
            self.start_lookup_named(key, LookupKind::Replicate, Some(name));
            if let Some(lk) = self.lookups.get_mut(&(key, LookupKind::Replicate)) {
                lk.payload = Some(st.encode());
            }
        }
    }

    /// Renew our names when half the lease is gone.
    fn renew_names(&mut self) {
        let now = self.current;
        let me = self.identity.public();
        let due: Vec<(String, NameState)> = self
            .owned
            .iter()
            .filter(|(_, s)| s.holder(now) == Some(me) && s.expires() <= now + LEASE / 2)
            .map(|(n, s)| (n.clone(), s.clone()))
            .collect();
        for (name, st) in due {
            let Ok(op) = NameOp::make(&self.identity, Op::Renew, &name, st.seq() + 1, now, now + LEASE) else { continue };
            if let Ok(new) = NameState::apply(Some(&st), op.clone(), now) {
                self.owned.insert(name.clone(), new.clone());
                self.name_store.insert(name_key(&name), new);
            }
            self.publish(&name, &op, false);
        }
    }

    // ------------------------------------------------------------ names

    /// Claim a name. The node checks it's free, does the proof-of-work,
    /// registers it and checks the registration won; the outcome arrives in
    /// `take_claim_results`. Once held, it is renewed automatically.
    pub fn claim_name(&mut self, name: &str) -> Result<(), Error> {
        if !valid_name(name) {
            return Err(Error::BadName);
        }
        if self.table.is_empty() {
            if !self.pending_claims.iter().any(|n| n == name) {
                self.pending_claims.push(name.to_string());
            }
            return Ok(()); // checked once we've joined
        }
        self.start_lookup_named(name_key(name), LookupKind::Claim, Some(name.to_string()));
        Ok(())
    }

    /// Give a name up. It is free for anyone right away.
    pub fn release_name(&mut self, name: &str) -> Result<(), Error> {
        let st = self.owned.remove(name).ok_or(Error::BadName)?;
        let now = self.current;
        let op = NameOp::make(&self.identity, Op::Release, name, st.seq() + 1, now, 0)?;
        if let Ok(new) = NameState::apply(Some(&st), op.clone(), now) {
            self.name_store.insert(name_key(name), new);
        }
        self.publish(name, &op, false);
        self.claim_results.push(ClaimResult::Released { name: name.to_string() });
        Ok(())
    }

    /// Names we hold, with their lease ends.
    pub fn owned_names(&self) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self.owned.iter().map(|(n, s)| (n.clone(), s.expires())).collect();
        v.sort();
        v
    }

    pub fn take_claim_results(&mut self) -> Vec<ClaimResult> {
        std::mem::take(&mut self.claim_results)
    }

    /// Look up who holds `name`. The answer arrives in `take_name_results`.
    pub fn resolve_name(&mut self, name: &str) -> Result<(), Error> {
        if !valid_name(name) {
            return Err(Error::BadName);
        }
        self.start_lookup_named(name_key(name), LookupKind::Name, Some(name.to_string()));
        Ok(())
    }

    pub fn take_name_results(&mut self) -> Vec<NameResult> {
        std::mem::take(&mut self.name_results)
    }

    /// Remember that `name` means `card` (trust on first use).
    pub fn pin(&mut self, name: &str, card: VerifyingKey) {
        self.pins.insert(name.to_string(), card);
    }
    pub fn unpin(&mut self, name: &str) {
        self.pins.remove(name);
    }
    pub fn pins(&self) -> &HashMap<String, VerifyingKey> {
        &self.pins
    }

    // -------------------------------------------------------------- ping

    /// Send an echo request (`size` bytes) to a card we can reach. Replies
    /// arrive in `take_echo_replies`.
    pub fn ping(&mut self, card: &VerifyingKey, id: u32, size: usize) -> Result<(), Error> {
        let dst = self.resolve(card).ok_or(Error::UnknownPeer)?;
        let mut inner = vec![INNER_ECHO];
        inner.extend_from_slice(&id.to_be_bytes());
        inner.resize(5 + size.saturating_sub(4).min(IP_PIECE), 0);
        let (pkt, via) = self.seal_raw(&dst, &inner)?;
        self.send_link(&via, &pkt)
    }

    pub fn take_echo_replies(&mut self) -> Vec<EchoReply> {
        std::mem::take(&mut self.echo_replies)
    }

    // --------------------------------------------------------------- IP

    /// The one known card whose routing ID starts with these bits (None if
    /// nobody, or if it's ambiguous: then we refuse to guess).
    fn card_for_bits(&self, p: &[u8; 16], bits: u32) -> Option<VerifyingKey> {
        let mut m = self.cards.iter().filter(|(rid, _)| rid_matches(rid, p, bits)).map(|(_, c)| *c);
        let first = m.next()?;
        m.all(|c| c == first).then_some(first)
    }

    /// The card that owns an epochnet IP address (IPv6 or IPv4), if we know it.
    pub fn card_for_ip(&self, ip: &std::net::IpAddr) -> Option<VerifyingKey> {
        let (p, bits) = ip_rid_bits(ip)?;
        self.card_for_bits(&p, bits)
    }

    /// Look up whoever owns an epochnet IP address. Addresses come from
    /// routing IDs, so this is an ordinary Kademlia lookup toward that prefix.
    pub fn find_ip(&mut self, ip: &std::net::IpAddr) {
        if let Some(card) = self.card_for_ip(ip) {
            return self.find(&card);
        }
        let Some((p, bits)) = ip_rid_bits(ip) else { return };
        let target = EpochAddr(p);
        self.start_lookup(target, LookupKind::Find);
        if let Some(lk) = self.lookups.get_mut(&(target, LookupKind::Find)) {
            lk.rid_prefix = Some((p, bits));
        }
    }

    /// Send an IP packet (v4 or v6) to a card. It must be reachable already:
    /// check `resolve` and `find` first. Big packets go in pieces.
    pub fn send_ip(&mut self, card: &VerifyingKey, packet: &[u8]) -> Result<(), Error> {
        let dst = self.resolve(card).ok_or(Error::UnknownPeer)?;
        let pieces: Vec<&[u8]> = packet.chunks(IP_PIECE).collect();
        if pieces.is_empty() || pieces.len() > 255 {
            return Err(Error::TooBig);
        }
        let id = self.ip_next_id;
        self.ip_next_id = self.ip_next_id.wrapping_add(1);
        for (i, piece) in pieces.iter().enumerate() {
            let mut inner = Vec::with_capacity(7 + piece.len());
            inner.push(INNER_IP);
            inner.extend_from_slice(&id.to_be_bytes());
            inner.push(i as u8);
            inner.push(pieces.len() as u8);
            inner.extend_from_slice(piece);
            let (pkt, via) = self.seal_raw(&dst, &inner)?;
            self.send_link(&via, &pkt)?;
        }
        Ok(())
    }

    /// IP packets that arrived, with the card each came from.
    pub fn take_ip(&mut self) -> Vec<(VerifyingKey, Vec<u8>)> {
        std::mem::take(&mut self.ip_inbox)
    }

    fn on_ip(&mut self, from: VerifyingKey, b: &[u8]) -> Result<(), Error> {
        if b.len() < 6 {
            return Err(Error::BadPacket);
        }
        let id = u32::from_be_bytes(b[0..4].try_into().unwrap());
        let (idx, count) = (b[4] as usize, b[5] as usize);
        if count == 0 || idx >= count {
            return Err(Error::BadPacket);
        }
        let now = Instant::now();
        self.ip_parts.retain(|_, (_, t)| now.duration_since(*t) < IP_REASSEMBLY);
        let entry = self.ip_parts.entry((from, id)).or_insert_with(|| (vec![None; count], now));
        if entry.0.len() != count {
            return Err(Error::BadPacket);
        }
        entry.0[idx] = Some(b[6..].to_vec());
        if entry.0.iter().any(|p| p.is_none()) {
            return Ok(());
        }
        let (parts, _) = self.ip_parts.remove(&(from, id)).unwrap();
        let packet: Vec<u8> = parts.into_iter().flatten().flatten().collect();
        // The source address must be the sender's own: nobody can put
        // someone else's address on what they send.
        let own = match packet.first().map(|b| b >> 4) {
            Some(6) if packet.len() >= 40 => packet[8..24] == ipv6_of(&from).octets(),
            Some(4) if packet.len() >= 20 => packet[12..16] == ipv4_of(&from).octets(),
            _ => return Err(Error::BadPacket),
        };
        if !own {
            return Err(Error::BadSignature);
        }
        self.ip_inbox.push((from, packet));
        Ok(())
    }

    // ---------------------------------------------------------- streams

    /// Open a reliable stream to a card (looked up if needed).
    pub fn open_stream(&mut self, peer: &VerifyingKey) -> u32 {
        if self.resolve(peer).is_none() {
            self.find(peer);
        }
        self.streams.open(*peer)
    }

    pub fn stream_write(&mut self, peer: &VerifyingKey, id: u32, data: &[u8]) -> Result<(), Error> {
        self.streams.write(peer, id, data).map_err(Error::Stream)
    }

    /// No more data from our side. The peer gets `Finished` once it has it all.
    pub fn stream_finish(&mut self, peer: &VerifyingKey, id: u32) -> Result<(), Error> {
        self.streams.finish(peer, id).map_err(Error::Stream)
    }

    pub fn stream_reset(&mut self, peer: &VerifyingKey, id: u32) {
        if let Some(f) = self.streams.reset(peer, id) {
            self.send_stream_frame(peer, &f);
        }
    }

    /// (chunks acknowledged, chunks written) for our side of a stream.
    pub fn stream_progress(&self, peer: &VerifyingKey, id: u32) -> Option<(u32, u32)> {
        self.streams.progress(peer, id)
    }

    /// Send any amount of data reliably: opens a stream, writes, finishes.
    pub fn send_bulk(&mut self, peer: &VerifyingKey, data: &[u8]) -> Result<u32, Error> {
        let id = self.open_stream(peer);
        self.stream_write(peer, id, data)?;
        self.stream_finish(peer, id)?;
        Ok(id)
    }

    pub fn take_stream_events(&mut self) -> Vec<StreamEvent> {
        self.streams.take_events()
    }

    fn send_stream_frame(&mut self, peer: &VerifyingKey, frame: &[u8]) {
        let Some(dst) = self.resolve(peer) else {
            self.find(peer); // the retransmit timer will try again once we know where they are
            return;
        };
        let mut inner = Vec::with_capacity(frame.len() + 1);
        inner.push(INNER_STREAM);
        inner.extend_from_slice(frame);
        if let Ok((pkt, via)) = self.seal_raw(&dst, &inner) {
            let _ = self.send_link(&via, &pkt);
        }
    }

    fn on_data(&mut self, pkt: &[u8], from: Link) -> Result<Option<Received>, Error> {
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
                data: data[1..].to_vec(),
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

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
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
        for i in 0..v.len() {
            let _ = v[i].on_name_op(&thief, &rel.encode());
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
        for i in 0..v.len() {
            let _ = v[i].on_replica(&liar, &fake.encode());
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
}


