//! epochnet — an alternative to IP addresses built on epoch keys.
//!
//! A node has one permanent identity key (Ed25519). Its *address* is not
//! assigned by anyone: it is derived from that identity key and the current
//! time epoch, so it changes every epoch. Anyone who holds your identity key
//! (your "contact card") can compute where you are right now; anyone who only
//! watches traffic sees unrelated addresses that can't be linked across epochs.
//!
//! Each epoch also has its own X25519 key, produced by a one-way ratchet. Old
//! epoch keys are deleted as the ratchet moves forward, so stealing a node's
//! current state does not decrypt traffic from earlier epochs.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as DhPublic, StaticSecret};

pub mod kad;
pub mod net;
pub mod names;
pub mod node;
pub mod stream;
pub mod transport;
#[cfg(target_os = "linux")]
pub mod tun;
pub mod dns;
#[cfg(unix)]
pub mod daemon;
pub mod irc;
pub use node::*;
pub use transport::*;

pub const VERSION: u8 = 3;
/// How many epochs either side of "now" we accept (covers clock skew and
/// packets in flight across a boundary).
pub const GRACE: u64 = 1;

const CTX_ADDR: &str = "epochnet v1 address";
const CTX_RID: &str = "epochnet v1 routing id";
const CTX_RATCHET: &str = "epochnet v1 ratchet";
const CTX_DH: &str = "epochnet v1 dh";
const CTX_SESSION: &str = "epochnet v1 session";
const CERT_TAG: &[u8] = b"epochnet v1 cert";


#[derive(Debug)]
pub enum Error {
    BadAddress,
    BadPacket,
    BadSignature,
    EpochOutOfWindow,
    UnknownPeer,
    NotForMe,
    DecryptFailed,
    Replay,
    NoRoute,
    TtlExpired,
    TooBig,
    BadName,
    Stream(stream::StreamError),
    Io(std::io::Error),
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

// ---------------------------------------------------------------- addresses

/// A 128-bit epoch address, written `ek1:xxxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EpochAddr(pub [u8; 16]);

impl fmt::Display for EpochAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let groups: Vec<String> = self.0.chunks(2).map(hex::encode).collect();
        write!(f, "ek1:{}", groups.join("."))
    }
}
impl fmt::Debug for EpochAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl FromStr for EpochAddr {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let body = s.strip_prefix("ek1:").ok_or(Error::BadAddress)?;
        let raw = hex::decode(body.replace('.', "")).map_err(|_| Error::BadAddress)?;
        Ok(EpochAddr(raw.try_into().map_err(|_| Error::BadAddress)?))
    }
}

/// The address an identity holds during `epoch`. Pure function: anyone with
/// the identity public key can compute it, nobody else can.
pub fn epoch_address(identity: &VerifyingKey, epoch: u64) -> EpochAddr {
    let mut h = blake3::Hasher::new_derive_key(CTX_ADDR);
    h.update(identity.as_bytes());
    h.update(&epoch.to_be_bytes());
    let mut a = [0u8; 16];
    a.copy_from_slice(&h.finalize().as_bytes()[..16]);
    EpochAddr(a)
}

/// A node's routing ID: its fixed place in the Kademlia table. Unlike the
/// epoch address it never changes, so neighbors and name storers stay put
/// across epochs. Traffic itself is still addressed and keyed per epoch.
pub fn routing_id(identity: &VerifyingKey) -> EpochAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&blake3::derive_key(CTX_RID, identity.as_bytes())[..16]);
    EpochAddr(a)
}

/// Every card's fixed IPv6 address, for the virtual network interface:
/// `fdec:` followed by the first 14 bytes of its routing ID. `fdec::/16` is in
/// the private (ULA) range, so it never clashes with internet addresses.
pub fn ipv6_of(identity: &VerifyingKey) -> std::net::Ipv6Addr {
    let rid = routing_id(identity);
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[1] = 0xec;
    b[2..].copy_from_slice(&rid.0[..14]);
    std::net::Ipv6Addr::from(b)
}

/// The routing-ID prefix inside an epochnet IPv6 address (None if it isn't one).
pub fn ipv6_rid_prefix(ip: &std::net::Ipv6Addr) -> Option<[u8; 14]> {
    let o = ip.octets();
    (o[0] == 0xfd && o[1] == 0xec).then(|| o[2..].try_into().unwrap())
}

/// Every card's IPv4 address, for programs and networks without IPv6:
/// 100.64.0.0/10 (the range overlay networks commonly use) plus the first 22
/// bits of its routing ID. Only 22 bits fit, so in networks of thousands of
/// nodes two cards can share one; epochnet then refuses to guess (IPv6 never
/// has that problem).
pub fn ipv4_of(identity: &VerifyingKey) -> std::net::Ipv4Addr {
    let rid = routing_id(identity);
    let top = u32::from_be_bytes(rid.0[..4].try_into().unwrap()) >> 10;
    std::net::Ipv4Addr::from(0x6440_0000 | top)
}

/// The routing-ID bits inside an epochnet address, as (prefix, bit count).
pub fn ip_rid_bits(ip: &std::net::IpAddr) -> Option<([u8; 16], u32)> {
    let mut p = [0u8; 16];
    match ip {
        std::net::IpAddr::V6(v6) => {
            p[..14].copy_from_slice(&ipv6_rid_prefix(v6)?);
            Some((p, 112))
        }
        std::net::IpAddr::V4(v4) => {
            let v = u32::from(*v4);
            if v & 0xffc0_0000 != 0x6440_0000 {
                return None;
            }
            p[..4].copy_from_slice(&((v & 0x003f_ffff) << 10).to_be_bytes());
            Some((p, 22))
        }
    }
}

/// Does `rid` start with the first `bits` bits of `prefix`?
pub fn rid_matches(rid: &EpochAddr, prefix: &[u8; 16], bits: u32) -> bool {
    let (a, b) = (u128::from_be_bytes(rid.0), u128::from_be_bytes(*prefix));
    bits == 0 || (a ^ b) >> (128 - bits.min(128)) == 0
}

// -------------------------------------------------------------------- clock

/// Wall clock cut into fixed-length epochs. `offset` lets tests shift time.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub epoch_secs: u64,
    pub offset: i64,
}
impl Clock {
    pub fn new(epoch_secs: u64) -> Self {
        Clock { epoch_secs, offset: 0 }
    }
    pub fn epoch(&self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        ((now + self.offset) as u64) / self.epoch_secs
    }
}

pub fn in_window(epoch: u64, now: u64) -> bool {
    epoch + GRACE >= now && epoch <= now + GRACE
}

// ----------------------------------------------------------------- identity

pub struct Identity {
    signing: SigningKey,
}
impl Identity {
    pub fn generate() -> Self {
        Identity { signing: SigningKey::generate(&mut OsRng) }
    }
    pub fn from_secret(bytes: [u8; 32]) -> Self {
        Identity { signing: SigningKey::from_bytes(&bytes) }
    }
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }
    pub fn public(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
    /// The shareable contact card: hex of the identity public key.
    pub fn card(&self) -> String {
        hex::encode(self.public().as_bytes())
    }
    pub(crate) fn sign(&self, msg: &[u8]) -> Signature {
        self.signing.sign(msg)
    }
}

pub fn parse_card(s: &str) -> Result<VerifyingKey, Error> {
    let raw: [u8; 32] = hex::decode(s.trim())
        .map_err(|_| Error::BadAddress)?
        .try_into()
        .map_err(|_| Error::BadAddress)?;
    VerifyingKey::from_bytes(&raw).map_err(|_| Error::BadAddress)
}

// ------------------------------------------------------------------ ratchet

/// One-way chain of epoch seeds. Moving forward overwrites the old seed, so
/// past epoch keys can't be recomputed from the current state.
pub struct EpochRatchet {
    epoch: u64,
    seed: [u8; 32],
}
impl EpochRatchet {
    pub fn new(epoch: u64) -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        EpochRatchet { epoch, seed }
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn advance_to(&mut self, target: u64) {
        while self.epoch < target {
            self.seed = blake3::derive_key(CTX_RATCHET, &self.seed);
            self.epoch += 1;
        }
    }
    /// DH secret for the current epoch or any future one (never the past).
    pub fn secret_for(&self, epoch: u64) -> Option<StaticSecret> {
        if epoch < self.epoch {
            return None;
        }
        let mut s = self.seed;
        for _ in self.epoch..epoch {
            s = blake3::derive_key(CTX_RATCHET, &s);
        }
        Some(StaticSecret::from(blake3::derive_key(CTX_DH, &s)))
    }
}

// --------------------------------------------------------------------- cert

/// "Identity X holds epoch-key K during epoch E", signed by X.
#[derive(Clone, Debug)]
pub struct EpochCert {
    pub identity: VerifyingKey,
    pub epoch: u64,
    pub dh: [u8; 32],
    pub sig: Signature,
}
impl EpochCert {
    pub const LEN: usize = 32 + 8 + 32 + 64;

    fn signed(identity: &VerifyingKey, epoch: u64, dh: &[u8; 32]) -> Vec<u8> {
        let mut m = CERT_TAG.to_vec();
        m.extend_from_slice(identity.as_bytes());
        m.extend_from_slice(&epoch.to_be_bytes());
        m.extend_from_slice(dh);
        m
    }
    pub fn issue(id: &Identity, epoch: u64, dh: &DhPublic) -> Self {
        let identity = id.public();
        let dh = *dh.as_bytes();
        let sig = id.signing.sign(&Self::signed(&identity, epoch, &dh));
        EpochCert { identity, epoch, dh, sig }
    }
    pub fn verify(&self) -> Result<(), Error> {
        self.identity
            .verify(&Self::signed(&self.identity, self.epoch, &self.dh), &self.sig)
            .map_err(|_| Error::BadSignature)
    }
    pub fn address(&self) -> EpochAddr {
        epoch_address(&self.identity, self.epoch)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(Self::LEN);
        b.extend_from_slice(self.identity.as_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b.extend_from_slice(&self.dh);
        b.extend_from_slice(&self.sig.to_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() != Self::LEN {
            return Err(Error::BadPacket);
        }
        let identity = VerifyingKey::from_bytes(b[0..32].try_into().unwrap())
            .map_err(|_| Error::BadPacket)?;
        let epoch = u64::from_be_bytes(b[32..40].try_into().unwrap());
        let dh: [u8; 32] = b[40..72].try_into().unwrap();
        let sig = Signature::from_bytes(b[72..136].try_into().unwrap());
        Ok(EpochCert { identity, epoch, dh, sig })
    }
}

pub(crate) fn session_key(shared: &[u8; 32], epoch: u64, a: &EpochAddr, b: &EpochAddr) -> [u8; 32] {
    let (lo, hi) = if a.0 <= b.0 { (a, b) } else { (b, a) };
    let mut m = shared.to_vec();
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&lo.0);
    m.extend_from_slice(&hi.0);
    blake3::derive_key(CTX_SESSION, &m)
}

