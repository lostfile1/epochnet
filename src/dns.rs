//! Just enough DNS to answer "what's the address of alice.ek?" (A and AAAA).
//!
//! The node answers AAAA queries for `<name>.ek` from the name registry, so
//! ordinary programs can do `ping alice.ek` or `ssh alice.ek`. Everything
//! else is refused, so the system resolver moves on to its normal servers.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub id: u16,
    /// Lowercase, without the trailing dot: "alice.ek".
    pub name: String,
    pub qtype: u16,
    /// The raw question section, echoed back in answers.
    question: Vec<u8>,
    rd: bool,
}

impl Query {
    /// The registry name being asked about, if it's a `.ek` name.
    pub fn ek_name(&self) -> Option<&str> {
        self.name.strip_suffix(".ek").filter(|n| crate::names::valid_name(n))
    }
}

/// Parse a standard single-question query.
pub fn parse_query(b: &[u8]) -> Option<Query> {
    if b.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([b[0], b[1]]);
    let flags = u16::from_be_bytes([b[2], b[3]]);
    let qd = u16::from_be_bytes([b[4], b[5]]);
    if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 || qd != 1 {
        return None; // a response, not a standard query, or not one question
    }
    let mut p = 12;
    let mut labels = Vec::new();
    loop {
        let len = *b.get(p)? as usize;
        p += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None; // compression pointers don't belong in a question
        }
        let label = b.get(p..p + len)?;
        labels.push(String::from_utf8(label.to_ascii_lowercase()).ok()?);
        p += len;
    }
    let qtype = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
    b.get(p + 2..p + 4)?;
    Some(Query { id, name: labels.join("."), qtype, question: b[12..p + 4].to_vec(), rd: flags & 0x0100 != 0 })
}

fn header(q: &Query, rcode: u8, answers: u16) -> Vec<u8> {
    let mut h = q.id.to_be_bytes().to_vec();
    let mut flags: u16 = 0x8000 | 0x0400 | 0x0080 | rcode as u16; // response, authoritative, recursion available
    if q.rd {
        flags |= 0x0100;
    }
    h.extend_from_slice(&flags.to_be_bytes());
    h.extend_from_slice(&1u16.to_be_bytes());
    h.extend_from_slice(&answers.to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0]);
    h.extend_from_slice(&q.question);
    h
}

/// An answer with one AAAA record.
pub fn answer_aaaa(q: &Query, addr: Ipv6Addr, ttl: u32) -> Vec<u8> {
    let mut r = header(q, NOERROR, 1);
    r.extend_from_slice(&[0xc0, 0x0c]); // the name: pointer to the question
    r.extend_from_slice(&TYPE_AAAA.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes()); // class IN
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&16u16.to_be_bytes());
    r.extend_from_slice(&addr.octets());
    r
}

/// An answer with one A record.
pub fn answer_a(q: &Query, addr: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut r = header(q, NOERROR, 1);
    r.extend_from_slice(&[0xc0, 0x0c]);
    r.extend_from_slice(&TYPE_A.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&4u16.to_be_bytes());
    r.extend_from_slice(&addr.octets());
    r
}

/// An answer with no records and the given result code.
pub fn answer_empty(q: &Query, rcode: u8) -> Vec<u8> {
    header(q, rcode, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut b = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            b.push(l.len() as u8);
            b.extend_from_slice(l.as_bytes());
        }
        b.push(0);
        b.extend_from_slice(&qtype.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b
    }

    #[test]
    fn parses_ek_queries() {
        let q = parse_query(&query("Alice.EK", TYPE_AAAA)).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "alice.ek");
        assert_eq!(q.qtype, TYPE_AAAA);
        assert_eq!(q.ek_name(), Some("alice"));
        assert_eq!(parse_query(&query("example.com", TYPE_A)).unwrap().ek_name(), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_query(&[0u8; 5]).is_none());
        let mut r = query("a.ek", TYPE_AAAA);
        r[2] |= 0x80; // a response, not a query
        assert!(parse_query(&r).is_none());
        let truncated = &query("alice.ek", TYPE_AAAA)[..16];
        assert!(parse_query(truncated).is_none());
    }

    #[test]
    fn builds_aaaa_answer() {
        let q = parse_query(&query("alice.ek", TYPE_AAAA)).unwrap();
        let addr: Ipv6Addr = "fdec::1".parse().unwrap();
        let r = answer_aaaa(&q, addr, 60);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80, "it's a response");
        assert_eq!(r[3] & 0x0f, NOERROR);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "one answer");
        assert_eq!(&r[r.len() - 16..], &addr.octets());
        let a = answer_a(&q, "100.64.0.1".parse().unwrap(), 60);
        assert_eq!(&a[a.len() - 4..], &[100, 64, 0, 1]);
        let e = answer_empty(&q, NXDOMAIN);
        assert_eq!(e[3] & 0x0f, NXDOMAIN);
        assert_eq!(u16::from_be_bytes([e[6], e[7]]), 0);
    }
}
