//! A decentralized name registry: one holder per name, no squatting.
//!
//! A name is held by one card at a time. The rules:
//! - **Claim**: allowed only while nobody holds the name. Costs proof-of-work.
//! - **Renew**: only the holder. Extends a short lease. Also costs work.
//! - **Release**: only the holder. The name is free again at once.
//! - **Expiry**: a lease that isn't renewed runs out and frees the name.
//!
//! Against squatting: leases are short (about a day at the default epoch
//! length), renewals must come from the holder's live node (the network side
//! checks that), every claim and renewal costs CPU, and short names cost far
//! more. Holding a name you use is cheap; hoarding thousands is a permanent
//! CPU bill.
//!
//! Every operation is signed by the card it concerns, so nobody can forge a
//! renewal or release for someone else's name. What the network can't do
//! without a global ledger is order two competing claims perfectly; storers
//! and resolvers settle that by majority (see node.rs).

use crate::{EpochAddr, Error, Identity, in_window};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;

pub const MAX_NAME: usize = 32;

/// Lease length in epochs: 288 x 5 min = 1 day with the default epoch.
pub const LEASE: u64 = 288;

/// Proof-of-work (leading zero bits) for a claim and a renewal of a long name.
#[cfg(not(test))]
pub const CLAIM_BITS: u32 = 20; // ~1M hashes: about a second
#[cfg(not(test))]
pub const RENEW_BITS: u32 = 16; // ~65k hashes: a few ms
#[cfg(test)]
pub const CLAIM_BITS: u32 = 4;
#[cfg(test)]
pub const RENEW_BITS: u32 = 2;

const CTX_KEY: &str = "epochnet v2 name key";
const CTX_POW: &str = "epochnet v2 name work";
const TAG: &[u8] = b"epochnet v2 name op";

/// Lowercase letters, digits and '-', 1..=32 chars, not starting or ending in '-'.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !n.starts_with('-')
        && !n.ends_with('-')
}

/// Short names are scarce, so they cost more: +2 bits (4x) for every
/// character under 6. A one-letter name costs 1024x a six-letter one.
pub fn premium_bits(name: &str) -> u32 {
    2 * 6u32.saturating_sub(name.len() as u32)
}

/// Where a name's registration is stored. Stable across epochs; the nodes
/// nearest to it change each epoch and hand records over (node.rs).
pub fn name_key(name: &str) -> EpochAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&blake3::derive_key(CTX_KEY, name.as_bytes())[..16]);
    EpochAddr(a)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Claim = 1,
    Renew = 2,
    Release = 3,
}

impl Op {
    fn from_u8(b: u8) -> Option<Op> {
        match b {
            1 => Some(Op::Claim),
            2 => Some(Op::Renew),
            3 => Some(Op::Release),
            _ => None,
        }
    }
}

/// Work an operation must carry.
pub fn required_bits(op: Op, name: &str) -> u32 {
    match op {
        Op::Claim => CLAIM_BITS + premium_bits(name),
        Op::Renew => RENEW_BITS + premium_bits(name),
        Op::Release => 0,
    }
}

/// One signed registry operation.
#[derive(Clone, Debug, PartialEq)]
pub struct NameOp {
    pub op: Op,
    pub name: String,
    pub card: VerifyingKey,
    /// Increases with each op on one registration; stops replays.
    pub seq: u32,
    /// Epoch the op was made in.
    pub epoch: u64,
    /// Lease end (claims and renewals).
    pub expires: u64,
    pub nonce: u64,
    pub sig: Signature,
}

#[allow(clippy::too_many_arguments)]
fn body(op: Op, name: &str, card: &VerifyingKey, seq: u32, epoch: u64, expires: u64, nonce: u64) -> Vec<u8> {
    let mut m = TAG.to_vec();
    m.push(op as u8);
    m.push(name.len() as u8);
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(card.as_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&expires.to_be_bytes());
    m.extend_from_slice(&nonce.to_be_bytes());
    m
}

fn work_of(b: &[u8]) -> u32 {
    let h = blake3::derive_key(CTX_POW, b);
    u128::from_be_bytes(h[..16].try_into().unwrap()).leading_zeros()
}

impl NameOp {
    /// Make and sign an op, doing the proof-of-work it needs.
    pub fn make(id: &Identity, op: Op, name: &str, seq: u32, epoch: u64, expires: u64) -> Result<Self, Error> {
        if !valid_name(name) {
            return Err(Error::BadName);
        }
        let card = id.public();
        let need = required_bits(op, name);
        let mut nonce = OsRng.next_u64();
        while work_of(&body(op, name, &card, seq, epoch, expires, nonce)) < need {
            nonce = nonce.wrapping_add(1);
        }
        let sig = id.sign(&body(op, name, &card, seq, epoch, expires, nonce));
        Ok(NameOp { op, name: name.to_string(), card, seq, epoch, expires, nonce, sig })
    }

    fn bytes(&self) -> Vec<u8> {
        body(self.op, &self.name, &self.card, self.seq, self.epoch, self.expires, self.nonce)
    }

    pub fn work(&self) -> u32 {
        work_of(&self.bytes())
    }

    /// Signature, name rules, lease limit and proof-of-work.
    pub fn verify(&self) -> Result<(), Error> {
        if !valid_name(&self.name) {
            return Err(Error::BadName);
        }
        if self.op != Op::Release && self.expires > self.epoch + LEASE {
            return Err(Error::BadPacket); // nobody gets a longer lease than LEASE
        }
        if self.work() < required_bits(self.op, &self.name) {
            return Err(Error::BadPacket);
        }
        self.card.verify(&self.bytes(), &self.sig).map_err(|_| Error::BadSignature)
    }

    pub fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.encode()).as_bytes()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![self.op as u8, self.name.len() as u8];
        b.extend_from_slice(self.name.as_bytes());
        b.extend_from_slice(self.card.as_bytes());
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b.extend_from_slice(&self.expires.to_be_bytes());
        b.extend_from_slice(&self.nonce.to_be_bytes());
        b.extend_from_slice(&self.sig.to_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<(Self, usize), Error> {
        let op = Op::from_u8(*b.first().ok_or(Error::BadPacket)?).ok_or(Error::BadPacket)?;
        let n = *b.get(1).ok_or(Error::BadPacket)? as usize;
        let total = 2 + n + 32 + 4 + 8 + 8 + 8 + 64;
        if n == 0 || n > MAX_NAME || b.len() < total {
            return Err(Error::BadPacket);
        }
        let name = std::str::from_utf8(&b[2..2 + n]).map_err(|_| Error::BadPacket)?.to_string();
        let mut p = 2 + n;
        let card = VerifyingKey::from_bytes(b[p..p + 32].try_into().unwrap()).map_err(|_| Error::BadPacket)?;
        p += 32;
        let seq = u32::from_be_bytes(b[p..p + 4].try_into().unwrap());
        p += 4;
        let epoch = u64::from_be_bytes(b[p..p + 8].try_into().unwrap());
        p += 8;
        let expires = u64::from_be_bytes(b[p..p + 8].try_into().unwrap());
        p += 8;
        let nonce = u64::from_be_bytes(b[p..p + 8].try_into().unwrap());
        p += 8;
        let sig = Signature::from_bytes(b[p..p + 64].try_into().unwrap());
        Ok((NameOp { op, name, card, seq, epoch, expires, nonce, sig }, total))
    }
}

/// Why an operation was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Someone else holds the name.
    Taken(VerifyingKey),
    /// Only the holder can renew or release.
    NotHolder,
    /// Old or replayed operation.
    Stale,
    Invalid,
}

/// A registration: the claim plus its latest renewal or release.
#[derive(Clone, Debug, PartialEq)]
pub struct NameState {
    pub claim: NameOp,
    pub last: Option<NameOp>,
}

impl NameState {
    pub fn name(&self) -> &str {
        &self.claim.name
    }
    /// Identifies this registration (a re-claim after release is a new one).
    pub fn id(&self) -> [u8; 32] {
        self.claim.hash()
    }
    pub fn seq(&self) -> u32 {
        self.last.as_ref().map_or(self.claim.seq, |l| l.seq)
    }
    pub fn released(&self) -> bool {
        self.last.as_ref().is_some_and(|l| l.op == Op::Release)
    }
    pub fn expires(&self) -> u64 {
        match &self.last {
            Some(l) if l.op == Op::Renew => l.expires.max(self.claim.expires),
            _ => self.claim.expires,
        }
    }
    /// The epoch this registration stopped counting (released or expired).
    pub fn ended(&self, now: u64) -> Option<u64> {
        if let Some(l) = self.last.as_ref().filter(|l| l.op == Op::Release) {
            return Some(l.epoch);
        }
        (now > self.expires()).then(|| self.expires())
    }
    /// Who holds the name at epoch `now`, if anyone.
    pub fn holder(&self, now: u64) -> Option<VerifyingKey> {
        self.ended(now).is_none().then_some(self.claim.card)
    }

    pub fn verify(&self) -> Result<(), Error> {
        if self.claim.op != Op::Claim {
            return Err(Error::BadPacket);
        }
        self.claim.verify()?;
        if let Some(l) = &self.last {
            l.verify()?;
            if l.op == Op::Claim || l.card != self.claim.card || l.name != self.claim.name || l.seq <= self.claim.seq {
                return Err(Error::BadPacket);
            }
        }
        Ok(())
    }

    /// Apply a freshly made operation. `now` must be within a grace epoch of
    /// the op's epoch, so nobody can submit backdated operations.
    #[allow(clippy::result_large_err)]
    pub fn apply(current: Option<&NameState>, op: NameOp, now: u64) -> Result<NameState, Refused> {
        op.verify().map_err(|_| Refused::Invalid)?;
        if !in_window(op.epoch, now) {
            return Err(Refused::Stale);
        }
        let holder = current.and_then(|s| s.holder(now));
        match op.op {
            Op::Claim => match holder {
                None => Ok(NameState { claim: op, last: None }),
                Some(h) => Err(Refused::Taken(h)),
            },
            Op::Renew | Op::Release => {
                let s = current.ok_or(Refused::NotHolder)?;
                if holder != Some(op.card) || op.name != s.claim.name {
                    return Err(Refused::NotHolder);
                }
                if op.seq <= s.seq() {
                    return Err(Refused::Stale);
                }
                Ok(NameState { claim: s.claim.clone(), last: Some(op) })
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.claim.encode();
        match &self.last {
            None => b.push(0),
            Some(l) => {
                b.push(1);
                b.extend_from_slice(&l.encode());
            }
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let (claim, n) = NameOp::decode(b)?;
        let last = match b.get(n) {
            Some(0) => None,
            Some(1) => Some(NameOp::decode(&b[n + 1..])?.0),
            _ => return Err(Error::BadPacket),
        };
        Ok(NameState { claim, last })
    }
}

/// Pick the registration to believe out of several reports of it.
/// `reports` holds each state with how many distinct nodes vouched for it.
/// A live registration beats ones that already ended (a released or expired
/// name is free to claim); among live ones the most vouched-for wins, ties
/// going to the earliest claim. Same registration, different progress: the
/// highest sequence wins (a release or renewal supersedes the claim).
pub fn settle(reports: &[(NameState, usize)], now: u64) -> Option<(NameState, bool)> {
    use std::collections::HashMap;
    let mut by_id: HashMap<[u8; 32], (NameState, usize)> = HashMap::new();
    for (s, votes) in reports {
        let e = by_id.entry(s.id()).or_insert_with(|| (s.clone(), 0));
        e.1 += votes;
        if s.seq() > e.0.seq() {
            e.0 = s.clone();
        }
    }
    let mut c: Vec<(NameState, usize)> = by_id.into_values().collect();
    let live: Vec<(NameState, usize)> = c.iter().filter(|(s, _)| s.holder(now).is_some()).cloned().collect();
    let disputed = live.len() > 1;
    if !live.is_empty() {
        c = live;
    }
    c.sort_by(|(a, va), (b, vb)| vb.cmp(va).then(a.claim.epoch.cmp(&b.claim.epoch)).then(a.id().cmp(&b.id())));
    c.into_iter().next().map(|(s, _)| (s, disputed))
}

/// What a name lookup found.
#[derive(Debug, Clone)]
pub struct NameResult {
    pub name: String,
    /// The card holding the name right now (None: free).
    pub holder: Option<VerifyingKey>,
    pub expires: Option<u64>,
    /// Storers disagreed about who holds it (the majority answer is given).
    pub disputed: bool,
    /// The card we pinned for this name earlier, if any.
    pub pinned: Option<VerifyingKey>,
}

impl NameResult {
    /// The card to use without asking: the holder, unless we pinned a different one.
    pub fn unique(&self) -> Option<VerifyingKey> {
        self.holder.filter(|h| self.pinned.is_none_or(|p| p == *h))
    }
    /// Held by someone other than the card we pinned.
    pub fn changed(&self) -> bool {
        matches!((self.holder, self.pinned), (Some(h), Some(p)) if h != p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(id: &Identity, name: &str, seq: u32, now: u64) -> NameOp {
        NameOp::make(id, Op::Claim, name, seq, now, now + LEASE).unwrap()
    }

    #[test]
    fn name_rules() {
        for ok in ["alice", "a", "node-7", "x1-2-3"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "Alice", "-a", "a-", "a.b", "a b", "ä", &"x".repeat(33)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn short_names_cost_more() {
        assert_eq!(premium_bits("alice-long"), 0);
        assert_eq!(premium_bits("bobby"), 2);
        assert_eq!(premium_bits("x"), 10);
        let id = Identity::generate();
        let op = claim(&id, "x", 0, 10);
        assert!(op.work() >= CLAIM_BITS + 10);
    }

    #[test]
    fn op_roundtrip_and_forgery() {
        let id = Identity::generate();
        let op = claim(&id, "alice", 0, 100);
        op.verify().unwrap();
        let (back, len) = NameOp::decode(&op.encode()).unwrap();
        assert_eq!(back, op);
        assert_eq!(len, op.encode().len());
        let mut f = op.clone();
        f.card = Identity::generate().public();
        assert!(f.verify().is_err(), "can't move a claim to another card");
        let mut f = op.clone();
        f.expires += 1000;
        assert!(f.verify().is_err(), "can't stretch a lease");
    }

    #[test]
    fn claim_without_work_rejected() {
        let id = Identity::generate();
        let mut op = claim(&id, "alice", 0, 100);
        // find a nonce with too little work, re-sign it honestly
        loop {
            op.nonce = op.nonce.wrapping_add(1);
            if op.work() < required_bits(Op::Claim, "alice") {
                break;
            }
        }
        op.sig = id.sign(&op.bytes());
        assert!(op.verify().is_err());
    }

    #[test]
    fn one_holder_at_a_time() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let now = 1000;
        let s = NameState::apply(None, claim(&a, "alice", 0, now), now).unwrap();
        assert_eq!(s.holder(now), Some(a.public()));
        assert_eq!(NameState::apply(Some(&s), claim(&b, "alice", 0, now), now), Err(Refused::Taken(a.public())));
    }

    #[test]
    fn only_the_holder_renews_or_releases() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let now = 1000;
        let s = NameState::apply(None, claim(&a, "alice", 0, now), now).unwrap();
        let fake = NameOp::make(&b, Op::Release, "alice", 1, now, 0).unwrap();
        assert_eq!(NameState::apply(Some(&s), fake, now), Err(Refused::NotHolder));
        let renew = NameOp::make(&a, Op::Renew, "alice", 1, now + 100, now + 100 + LEASE).unwrap();
        let s2 = NameState::apply(Some(&s), renew, now + 100).unwrap();
        assert_eq!(s2.expires(), now + 100 + LEASE);
    }

    #[test]
    fn release_frees_the_name() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let now = 1000;
        let s = NameState::apply(None, claim(&a, "alice", 0, now), now).unwrap();
        let rel = NameOp::make(&a, Op::Release, "alice", 1, now, 0).unwrap();
        let s = NameState::apply(Some(&s), rel, now).unwrap();
        assert_eq!(s.holder(now), None);
        let s = NameState::apply(Some(&s), claim(&b, "alice", 0, now), now).unwrap();
        assert_eq!(s.holder(now), Some(b.public()), "someone else can have it now");
    }

    #[test]
    fn unrenewed_lease_expires() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let now = 1000;
        let s = NameState::apply(None, claim(&a, "alice", 0, now), now).unwrap();
        let later = now + LEASE + 1;
        assert_eq!(s.holder(later), None);
        assert!(NameState::apply(Some(&s), claim(&b, "alice", 0, later), later).is_ok());
    }

    #[test]
    fn replays_and_backdating_refused() {
        let a = Identity::generate();
        let now = 1000;
        let s = NameState::apply(None, claim(&a, "alice", 0, now), now).unwrap();
        let r1 = NameOp::make(&a, Op::Renew, "alice", 1, now, now + LEASE).unwrap();
        let s = NameState::apply(Some(&s), r1.clone(), now).unwrap();
        assert_eq!(NameState::apply(Some(&s), r1, now), Err(Refused::Stale), "replayed renewal");
        let old = claim(&a, "zed", 0, now - 50);
        assert_eq!(NameState::apply(None, old, now), Err(Refused::Stale), "backdated claim");
    }

    #[test]
    fn state_roundtrip() {
        let a = Identity::generate();
        let now = 1000;
        let s = NameState::apply(None, claim(&a, "alice", 0, now), now).unwrap();
        let rel = NameOp::make(&a, Op::Release, "alice", 1, now, 0).unwrap();
        let s2 = NameState::apply(Some(&s), rel, now).unwrap();
        for st in [s, s2] {
            st.verify().unwrap();
            assert_eq!(NameState::decode(&st.encode()).unwrap(), st);
        }
    }

    #[test]
    fn settle_prefers_majority_and_live() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let now = 1000;
        let sa = NameState { claim: claim(&a, "alice", 0, now), last: None };
        let sb = NameState { claim: claim(&b, "alice", 0, now), last: None };
        let (w, disputed) = settle(&[(sa.clone(), 4), (sb.clone(), 1)], now).unwrap();
        assert_eq!(w.claim.card, a.public());
        assert!(disputed);
        // a's registration was released: b's live claim wins even outvoted
        let rel = NameOp::make(&a, Op::Release, "alice", 1, now, 0).unwrap();
        let sa_rel = NameState { claim: sa.claim.clone(), last: Some(rel) };
        let (w, _) = settle(&[(sa_rel, 4), (sb, 1)], now).unwrap();
        assert_eq!(w.claim.card, b.public());
    }

    #[test]
    fn pin_logic() {
        let (a, b) = (Identity::generate().public(), Identity::generate().public());
        let r = |holder, pinned| NameResult { name: "x".into(), holder, expires: None, disputed: false, pinned };
        assert_eq!(r(Some(a), None).unique(), Some(a));
        assert_eq!(r(Some(a), Some(a)).unique(), Some(a));
        assert_eq!(r(Some(a), Some(b)).unique(), None);
        assert!(r(Some(a), Some(b)).changed(), "name now held by someone else: warn");
        assert_eq!(r(None, None).unique(), None);
    }
}
