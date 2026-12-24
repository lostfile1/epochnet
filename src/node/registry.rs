//! The name registry on the network: storing, resolving, claiming, renewing, handing over.

use super::*;

impl Node {
    pub(crate) fn on_names(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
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
    pub(crate) fn on_name_op(&mut self, sender: &VerifyingKey, b: &[u8]) -> Result<(), Error> {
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
    pub(crate) fn on_replica(&mut self, sender: &VerifyingKey, b: &[u8]) -> Result<(), Error> {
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

    pub(crate) fn name_lookup_done(&mut self, key: &EpochAddr, lk: Lookup) {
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
    pub(crate) fn claim_now(&mut self, name: &str) {
        let now = self.current;
        let Ok(op) = NameOp::make(&self.identity, Op::Claim, name, 0, now, now + LEASE) else { return };
        let key = name_key(name);
        if let Ok(st) = NameState::apply(self.name_store.get(&key), op.clone(), now) {
            self.name_store.insert(key, st.clone());
            self.owned.insert(name.to_string(), st);
        }
        self.publish(name, &op, true);
    }

    pub(crate) fn publish(&mut self, name: &str, op: &NameOp, confirm_after: bool) {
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
    pub(crate) fn deliver_to_closest(&mut self, key: &EpochAddr, lk: Lookup) {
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
    pub(crate) fn hand_over_names(&mut self) {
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
    pub(crate) fn renew_names(&mut self) {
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

}
