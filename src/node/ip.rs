//! Ping (echo) and IP packets for the virtual network interface.

use super::*;

impl Node {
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
    pub(crate) fn card_for_bits(&self, p: &[u8; 16], bits: u32) -> Option<VerifyingKey> {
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

    pub(crate) fn on_ip(&mut self, from: VerifyingKey, b: &[u8]) -> Result<(), Error> {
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

}
