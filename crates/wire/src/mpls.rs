//! MPLS label stacks (RFC 3032): the 32-bit entries between the Ethernet header and the packet.
//!
//! Each entry is a 20-bit label, 3 bits of traffic class, a bottom-of-stack bit and an 8-bit TTL.
//! The frame's EtherType is 0x8847 for unicast.

use crate::{Result, WireError};

/// The EtherType of an MPLS unicast frame.
pub const ETHERTYPE_MPLS: u16 = 0x8847;
/// The label that asks the next router to pop the stack's top entry (never sent on the wire).
pub const IMPLICIT_NULL: u32 = 3;
/// The first label an ordinary binding may use (0 to 15 are reserved).
pub const FIRST_LABEL: u32 = 16;
/// The largest 20-bit label.
pub const MAX_LABEL: u32 = 0xF_FFFF;
/// Deepest stack the decoder reads.
pub const MAX_DEPTH: usize = 8;

/// One entry of a label stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub label: u32,
    pub tc: u8,
    pub bottom: bool,
    pub ttl: u8,
}

/// The stack `labels` (top first) followed by `payload`; the last label carries the bottom bit.
pub fn encode(labels: &[u32], ttl: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(labels.len() * 4 + payload.len());
    for (i, label) in labels.iter().enumerate() {
        let bottom = u32::from(i + 1 == labels.len());
        let word = ((label & MAX_LABEL) << 12) | (bottom << 8) | u32::from(ttl);
        out.extend_from_slice(&word.to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Re-encodes a decoded stack with a new top: the entries and the payload after them.
pub fn encode_entries(entries: &[Entry], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * 4 + payload.len());
    for (i, e) in entries.iter().enumerate() {
        let bottom = u32::from(i + 1 == entries.len());
        let word = ((e.label & MAX_LABEL) << 12) | (u32::from(e.tc & 7) << 9) | (bottom << 8) | u32::from(e.ttl);
        out.extend_from_slice(&word.to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// The label stack at the start of `b` and what follows it.
pub fn decode(b: &[u8]) -> Result<(Vec<Entry>, &[u8])> {
    let mut entries = Vec::new();
    let mut at = 0;
    loop {
        let w = b.get(at..at + 4).ok_or(WireError::Truncated("mpls"))?;
        let word = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
        let bottom = (word >> 8) & 1 == 1;
        entries.push(Entry { label: word >> 12, tc: ((word >> 9) & 7) as u8, bottom, ttl: (word & 0xff) as u8 });
        at += 4;
        if bottom {
            break;
        }
        if entries.len() >= MAX_DEPTH {
            return Err(WireError::Unsupported("mpls", "a stack deeper than the decoder reads".into()));
        }
    }
    Ok((entries, &b[at..]))
}

/// A one-line description of a frame's payload, as the event list shows it.
pub fn describe(b: &[u8]) -> String {
    match decode(b) {
        Ok((entries, _)) => {
            let labels: Vec<String> = entries.iter().map(|e| e.label.to_string()).collect();
            let ttl = entries.first().map_or(0, |e| e.ttl);
            format!("MPLS labels [{}], TTL {ttl}", labels.join(", "))
        }
        Err(e) => format!("MPLS ({e})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_round_trips() {
        let b = encode(&[17, 2001], 63, &[0x45, 0, 0, 20]);
        assert_eq!(&b[..8], &[0x00, 0x01, 0x10, 0x3f, 0x00, 0x7d, 0x11, 0x3f]);
        let (stack, rest) = decode(&b).unwrap();
        assert_eq!(stack.len(), 2);
        assert_eq!((stack[0].label, stack[0].bottom, stack[0].ttl), (17, false, 63));
        assert_eq!((stack[1].label, stack[1].bottom), (2001, true));
        assert_eq!(rest, &[0x45, 0, 0, 20]);
        assert_eq!(encode_entries(&stack, rest), b);
    }

    #[test]
    fn open_stack_is_truncated() {
        assert!(decode(&[0, 1, 0x10, 0x3f]).is_err());
    }
}
