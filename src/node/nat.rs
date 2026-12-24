//! NAT hole punching for UDP.
//!
//! Two machines behind home routers can't simply send to each other: each
//! router drops packets from addresses its machine hasn't sent to. When A
//! wants to reach B at the public address a mutual contact R reported, A
//! asks R to pass on "A is trying to reach you, from here" (R saw A's public
//! address on A's request). B then greets that address, which opens B's
//! router for A, while A's own packets to B opened A's router for B. After
//! that they talk directly.
//!
//! Routers that pick a new public port for every destination ("symmetric
//! NAT") defeat this. Then, if A hasn't heard from B directly within a few
//! seconds, A sends through R instead, as a plain relayed route.

use super::*;

impl Node {
    /// Called when sealing to a contact we were told about but haven't heard
    /// from: ask whoever told us to get it to open its side.
    pub(crate) fn maybe_punch(&self, dst: &EpochAddr, via: &Link) {
        let Some(helper) = self.told_by.get(dst) else { return };
        if !matches!(via, Link::Udp(_)) || !matches!(helper, Link::Udp(_)) || helper == via {
            return;
        }
        let now = Instant::now();
        let mut p = self.punching.borrow_mut();
        let entry = p.entry(*dst).or_insert((now, now - PUNCH_EVERY));
        if now.duration_since(entry.0) > PUNCH_GIVE_UP || now.duration_since(entry.1) < PUNCH_EVERY {
            return;
        }
        entry.1 = now;
        let Some(route) = self.routes.get(dst) else { return };
        let mut pkt = vec![VERSION, T_PUNCH_REQ, 0];
        pkt.extend_from_slice(&routing_id(&route.cert.identity).0);
        pkt.extend_from_slice(&self.cert(route.cert.epoch).encode());
        let _ = self.send_link(helper, &pkt);
        self.greet(via); // and knock on our side of the hole
    }

    /// Punches that didn't work in time: relay through the helper instead.
    pub(crate) fn punch_timeouts(&mut self) {
        if self.punching.borrow().is_empty() {
            return;
        }
        let now = Instant::now();
        let expired: Vec<EpochAddr> = self
            .punching
            .borrow()
            .iter()
            .filter(|(_, (first, _))| now.duration_since(*first) > PUNCH_GIVE_UP)
            .map(|(a, _)| *a)
            .collect();
        for addr in expired {
            self.punching.borrow_mut().remove(&addr);
            let Some(helper) = self.told_by.remove(&addr) else { continue };
            if let Some(r) = self.routes.get_mut(&addr)
                && !r.verified
                && r.hops == 0
            {
                r.via = helper;
                r.hops = 1;
                self.nat_relay.insert(r.cert.identity, helper);
            }
        }
        if self.nat_relay.len() > 4096 {
            self.nat_relay.clear();
        }
    }

    fn punch_allowed(&mut self, which: usize) -> bool {
        let (start, count) = &mut self.punch_budget[which];
        if start.elapsed() > Duration::from_secs(1) {
            *start = Instant::now();
            *count = 0;
        }
        *count += 1;
        *count <= PUNCH_RATE
    }

    /// We're the mutual contact: pass the request on, with the asker's
    /// address as we see it.
    pub(crate) fn on_punch_req(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
        if pkt.len() != 3 + 16 + EpochCert::LEN || !matches!(from, Link::Udp(_)) {
            return Err(Error::BadPacket);
        }
        let target = EpochAddr(pkt[3..19].try_into().unwrap());
        let asker = self.checked_cert(&pkt[19..])?;
        let Some(route) = self.route_by_rid(&target) else { return Err(Error::NoRoute) };
        if route.hops != 0 || !route.verified || !matches!(route.via, Link::Udp(_)) || route.via == from {
            return Err(Error::NoRoute);
        }
        let to = route.via;
        if !self.punch_allowed(0) {
            return Err(Error::TooBig);
        }
        let mut out = vec![VERSION, T_PUNCH, 0];
        out.extend_from_slice(&asker.encode());
        enc_link(&from, &mut out);
        self.send_link(&to, &out)
    }

    /// Someone is trying to reach us from behind a NAT: greet them there.
    pub(crate) fn on_punch(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
        // only from a contact we talk to directly, never relayed
        if from.is_routed() || !self.knows_link(&from) || pkt.len() < 3 + EpochCert::LEN + 7 {
            return Err(Error::BadPacket);
        }
        let asker = self.checked_cert(&pkt[3..3 + EpochCert::LEN])?;
        let (link, _) = dec_link(&pkt[3 + EpochCert::LEN..], &from).ok_or(Error::BadPacket)?;
        if !matches!(link, Link::Udp(_)) || asker.identity == self.identity.public() {
            return Err(Error::BadPacket);
        }
        let now = Instant::now();
        if self.punch_seen.get(&asker.identity).is_some_and(|t| now.duration_since(*t) < PUNCH_EVERY / 2) {
            return Ok(()); // already greeted them just now
        }
        if !self.punch_allowed(1) {
            return Err(Error::TooBig);
        }
        self.punch_seen.insert(asker.identity, now);
        if self.punch_seen.len() > 4096 {
            self.punch_seen.retain(|_, t| now.duration_since(*t) < Duration::from_secs(10));
        }
        self.greet(&link);
        Ok(())
    }
}
