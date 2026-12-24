//! Kademlia lookups: finding cards, names and neighbours, and the FIND/NODES packets.

use super::*;

impl Node {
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

    pub(crate) fn start_lookup(&mut self, target: EpochAddr, kind: LookupKind) {
        self.start_lookup_named(target, kind, None);
    }

    pub(crate) fn start_lookup_named(&mut self, target: EpochAddr, kind: LookupKind, name: Option<String>) {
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
    pub(crate) fn refresh_far_buckets(&mut self) {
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

    pub(crate) fn find_packet(&self, qid: u64, target: &EpochAddr, kind: LookupKind) -> Vec<u8> {
        let t = if is_name_lookup(kind) { T_FIND_NAME } else { T_FIND };
        let mut pkt = vec![VERSION, t];
        pkt.extend_from_slice(&qid.to_be_bytes());
        pkt.extend_from_slice(&target.0);
        pkt.extend_from_slice(&self.cert(self.current).encode());
        pkt
    }

    pub(crate) fn advance_lookups(&mut self) {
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

    pub(crate) fn on_find(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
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

    pub(crate) fn on_nodes(&mut self, pkt: &[u8], from: Link) -> Result<(), Error> {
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
                (0, Some(l)) if l != from => {
                    let addr = cert.address();
                    self.learn(cert, l, 0, false);
                    // remember who vouched for this direct link: if it turns out
                    // to be behind a NAT, they can help us punch through
                    if matches!(l, Link::Udp(_)) && self.routes.get(&addr).is_some_and(|r| !r.verified && r.hops == 0) {
                        self.told_by.insert(addr, from);
                    }
                }
                (0, Some(_)) => {} // that's the responder itself
                _ => self.learn(cert, from, 1, false), // relay through the responder
            }
        }
        Ok(())
    }

}
