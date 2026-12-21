//! Kademlia-style routing table over routing IDs (stable per card).
//!
//! Distance between two addresses is their XOR, read as a 128-bit number.
//! Contacts go into 128 buckets by how many leading bits they share with us:
//! bucket 0 holds the farthest half of the address space, bucket 127 the
//! single closest neighbor. Each bucket keeps at most `K` contacts, so a node
//! knows many peers near itself and a few in each far region, and any address
//! can be reached in O(log n) lookup steps.

use crate::EpochAddr;
use std::time::{Duration, Instant};

/// Bucket size, and how many contacts a lookup reply carries.
pub const K: usize = 8;
/// Parallel queries per lookup.
pub const ALPHA: usize = 3;
pub const BUCKETS: usize = 128;

pub fn distance(a: &EpochAddr, b: &EpochAddr) -> u128 {
    u128::from_be_bytes(a.0) ^ u128::from_be_bytes(b.0)
}

/// Which bucket `other` belongs in, or None if it is `me`.
pub fn bucket_index(me: &EpochAddr, other: &EpochAddr) -> Option<usize> {
    let d = distance(me, other);
    (d != 0).then(|| d.leading_zeros() as usize)
}

#[derive(Clone, Copy, Debug)]
pub struct KEntry {
    pub addr: EpochAddr,
    pub last_seen: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Insert {
    Added,
    Updated,
    /// The bucket was full and its oldest entry had gone quiet; it was replaced.
    Evicted(EpochAddr),
    /// The bucket is full of live contacts; the newcomer was not added.
    Full,
    IsMe,
}

pub struct KTable {
    me: EpochAddr,
    buckets: Vec<Vec<KEntry>>, // each ordered oldest-seen first
}

impl KTable {
    pub fn new(me: EpochAddr) -> Self {
        KTable { me, buckets: vec![Vec::new(); BUCKETS] }
    }
    pub fn me(&self) -> EpochAddr {
        self.me
    }

    /// Record that we heard from `addr`. Classic Kademlia preference: a full
    /// bucket keeps its long-lived contacts unless the oldest has gone stale.
    pub fn insert(&mut self, addr: EpochAddr, now: Instant, stale_after: Duration) -> Insert {
        let Some(i) = bucket_index(&self.me, &addr) else { return Insert::IsMe };
        let b = &mut self.buckets[i];
        if let Some(pos) = b.iter().position(|e| e.addr == addr) {
            b.remove(pos);
            b.push(KEntry { addr, last_seen: now });
            return Insert::Updated;
        }
        if b.len() < K {
            b.push(KEntry { addr, last_seen: now });
            return Insert::Added;
        }
        if now.duration_since(b[0].last_seen) > stale_after {
            let old = b.remove(0).addr;
            b.push(KEntry { addr, last_seen: now });
            return Insert::Evicted(old);
        }
        Insert::Full
    }

    /// Would `addr` fit without evicting anyone?
    pub fn has_room(&self, addr: &EpochAddr) -> bool {
        bucket_index(&self.me, addr).is_some_and(|i| self.buckets[i].len() < K)
    }

    /// Keep only contacts for which `keep` says yes.
    pub fn retain(&mut self, mut keep: impl FnMut(&EpochAddr) -> bool) {
        for b in self.buckets.iter_mut() {
            b.retain(|e| keep(&e.addr));
        }
    }

    pub fn remove(&mut self, addr: &EpochAddr) {
        if let Some(i) = bucket_index(&self.me, addr) {
            self.buckets[i].retain(|e| e.addr != *addr);
        }
    }

    pub fn contains(&self, addr: &EpochAddr) -> bool {
        bucket_index(&self.me, addr).is_some_and(|i| self.buckets[i].iter().any(|e| e.addr == *addr))
    }

    /// Up to `n` known contacts, nearest to `target` first.
    pub fn closest(&self, target: &EpochAddr, n: usize) -> Vec<EpochAddr> {
        let mut all: Vec<EpochAddr> = self.buckets.iter().flatten().map(|e| e.addr).collect();
        all.sort_by_key(|a| distance(a, target));
        all.truncate(n);
        all
    }

    /// A random address that would land in bucket `i` (for bucket refresh).
    pub fn random_in_bucket(&self, i: usize, random: u128) -> EpochAddr {
        let me = u128::from_be_bytes(self.me.0);
        let bit = 1u128 << (127 - i);
        let low = bit - 1;
        EpochAddr((((me ^ bit) & !low) | (random & low)).to_be_bytes())
    }

    /// Index of the bucket holding our nearest contact (highest non-empty).
    pub fn nearest_bucket(&self) -> Option<usize> {
        self.buckets.iter().rposition(|b| !b.is_empty())
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// (bucket index, size) for every non-empty bucket.
    pub fn bucket_sizes(&self) -> Vec<(usize, usize)> {
        self.buckets
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.is_empty())
            .map(|(i, b)| (i, b.len()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(first: u8, last: u8) -> EpochAddr {
        let mut a = [0u8; 16];
        a[0] = first;
        a[15] = last;
        EpochAddr(a)
    }

    #[test]
    fn buckets_by_shared_prefix() {
        let me = addr(0, 0);
        assert_eq!(bucket_index(&me, &me), None);
        assert_eq!(bucket_index(&me, &addr(0x80, 0)), Some(0)); // differs in first bit
        assert_eq!(bucket_index(&me, &addr(0x01, 0)), Some(7));
        assert_eq!(bucket_index(&me, &addr(0, 1)), Some(127)); // differs only in last bit
    }

    #[test]
    fn closest_orders_by_xor() {
        let mut t = KTable::new(addr(0, 0));
        let now = Instant::now();
        for a in [addr(0x80, 0), addr(0x40, 0), addr(0x41, 0), addr(0, 9)] {
            t.insert(a, now, Duration::from_secs(60));
        }
        assert_eq!(t.closest(&addr(0x41, 0), 2), vec![addr(0x41, 0), addr(0x40, 0)]);
        assert_eq!(t.closest(&addr(0, 0), 1), vec![addr(0, 9)]);
    }

    #[test]
    fn random_in_bucket_lands_there() {
        let me = addr(0x5a, 0x33);
        let t = KTable::new(me);
        for i in [0, 1, 7, 64, 127] {
            for r in [0u128, u128::MAX, 0x1234_5678_9abc_def0] {
                assert_eq!(bucket_index(&me, &t.random_in_bucket(i, r)), Some(i));
            }
        }
    }

    #[test]
    fn full_bucket_prefers_old_live_contacts() {
        let mut t = KTable::new(addr(0, 0));
        let t0 = Instant::now();
        let stale = Duration::from_secs(30);
        for i in 0..K as u8 {
            assert_eq!(t.insert(addr(0x80 | i, 0), t0, stale), Insert::Added);
        }
        assert_eq!(t.insert(addr(0xff, 0), t0, stale), Insert::Full);
        assert!(!t.contains(&addr(0xff, 0)));
        // once the oldest has been quiet too long, a newcomer takes its slot
        let later = t0 + Duration::from_secs(31);
        assert_eq!(t.insert(addr(0xff, 0), later, stale), Insert::Evicted(addr(0x80, 0)));
        assert_eq!(t.len(), K);
    }
}
