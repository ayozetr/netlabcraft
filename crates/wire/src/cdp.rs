//! CDP version 2 advertisements: each port tells the device at the other end of its cable who it is, in
//! type-length-value fields, inside an 802.3 frame with an LLC/SNAP header.
//!
//! The frame goes to a multicast address that bridges take and never forward. The PDU starts with the
//! version, the hold time in seconds and a 16-bit Internet checksum over the whole PDU. The checksum
//! is only well defined for an even length, so the encoder pads the software version when it has to.

use std::net::Ipv4Addr;

use netlabcraft_core::MacAddr;

use crate::{Result, WireError, be16, ip_at};

/// The group address of CDP and VTP advertisements.
pub const CDP_GROUP: MacAddr = MacAddr([0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc]);
/// The SNAP protocol id of CDP.
pub const PID_CDP: u16 = 0x2000;
/// Capability bits (the capabilities TLV is a 32-bit mask).
pub const CAP_ROUTER: u32 = 0x01;
pub const CAP_SWITCH: u32 = 0x08;
/// Longest value of one TLV the encoder writes.
const MAX_TLV: usize = 200;
/// The LLC and SNAP header: DSAP, SSAP, UI, then the organisation code `00-00-0c` and the protocol id.
pub const SNAP_LEN: usize = 8;

/// The LLC/SNAP header for a protocol id of the `00-00-0c` organisation.
pub fn snap(pid: u16) -> Vec<u8> {
    let p = pid.to_be_bytes();
    vec![0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, p[0], p[1]]
}

/// The protocol id of an LLC/SNAP header of the `00-00-0c` organisation, when the bytes start with one.
pub fn snap_pid(b: &[u8]) -> Option<u16> {
    if b.get(..6) == Some(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c][..]) { be16(b, 6) } else { None }
}

/// The fields NetLabCraft sends and reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cdp {
    /// Seconds the receiver keeps the information.
    pub ttl: u8,
    pub device_id: String,
    pub address: Option<Ipv4Addr>,
    pub port_id: String,
    pub capabilities: u32,
    pub software: String,
    pub platform: String,
}

fn tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let value = value.get(..value.len().min(MAX_TLV)).unwrap_or_default();
    let len = u16::try_from(value.len() + 4).unwrap_or(u16::MAX);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

impl Cdp {
    fn pdu(&self, software: &str) -> Vec<u8> {
        let mut pdu = vec![2, self.ttl, 0, 0];
        tlv(&mut pdu, 1, self.device_id.as_bytes());
        if let Some(a) = self.address {
            // One address: protocol type 1 (NLPID), length 1, protocol 0xcc (IP), address length 4.
            let mut v = 1u32.to_be_bytes().to_vec();
            v.extend_from_slice(&[1, 1, 0xcc, 0, 4]);
            v.extend_from_slice(&a.octets());
            tlv(&mut pdu, 2, &v);
        }
        tlv(&mut pdu, 3, self.port_id.as_bytes());
        tlv(&mut pdu, 4, &self.capabilities.to_be_bytes());
        tlv(&mut pdu, 5, software.as_bytes());
        tlv(&mut pdu, 6, self.platform.as_bytes());
        pdu
    }

    /// The 802.3 payload: the LLC/SNAP header then the PDU. The frame's type field holds its length.
    pub fn encode(&self) -> Vec<u8> {
        let mut pdu = self.pdu(&self.software);
        if !pdu.len().is_multiple_of(2) {
            pdu = self.pdu(&format!("{} ", self.software));
        }
        let sum = crate::checksum(&[&pdu]).to_be_bytes();
        if let Some(s) = pdu.get_mut(2..4) {
            s.copy_from_slice(&sum);
        }
        let mut out = snap(PID_CDP);
        out.extend_from_slice(&pdu);
        out
    }

    /// Reads the payload of a frame, cut to the length its type field gives (no padding).
    pub fn decode(b: &[u8]) -> Result<Cdp> {
        let t = || WireError::Truncated("cdp");
        if snap_pid(b) != Some(PID_CDP) {
            return Err(WireError::Unsupported("cdp", "not an LLC/SNAP frame of CDP".into()));
        }
        let pdu = b.get(SNAP_LEN..).ok_or_else(t)?;
        if pdu.len() < 4 {
            return Err(t());
        }
        if pdu.first() != Some(&2) {
            return Err(WireError::Unsupported("cdp", "version".into()));
        }
        if crate::checksum(&[pdu]) != 0 {
            return Err(WireError::Unsupported("cdp", "checksum".into()));
        }
        let mut c = Cdp {
            ttl: *pdu.get(1).ok_or_else(t)?,
            device_id: String::new(),
            address: None,
            port_id: String::new(),
            capabilities: 0,
            software: String::new(),
            platform: String::new(),
        };
        let mut at = 4usize;
        while at < pdu.len() {
            let kind = be16(pdu, at).ok_or_else(t)?;
            let len = usize::from(be16(pdu, at + 2).ok_or_else(t)?);
            if len < 4 {
                return Err(WireError::Unsupported("cdp", "a TLV shorter than its header".into()));
            }
            let v = pdu.get(at + 4..at + len).ok_or_else(t)?;
            let text = || String::from_utf8_lossy(v).into_owned();
            match kind {
                1 => c.device_id = text(),
                2 if v.get(4..9) == Some(&[1, 1, 0xcc, 0, 4][..]) => c.address = ip_at(v, 9),
                3 => c.port_id = text(),
                4 => c.capabilities = u32::from_be_bytes(v.get(..4).and_then(|x| <[u8; 4]>::try_from(x).ok()).ok_or_else(t)?),
                5 => c.software = text(),
                6 => c.platform = text(),
                _ => {}
            }
            at += len;
        }
        Ok(c)
    }

    /// The one-line description the event list shows.
    pub fn describe(&self) -> String {
        format!("CDP {} port {}, hold {} s", self.device_id, self.port_id, self.ttl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(software: &str) -> Cdp {
        Cdp {
            ttl: 180,
            device_id: "R1".into(),
            address: Some(Ipv4Addr::new(10, 0, 0, 1)),
            port_id: "GigabitEthernet0/1".into(),
            capabilities: CAP_ROUTER,
            software: software.into(),
            platform: "Router-2".into(),
        }
    }

    #[test]
    fn cdp_round_trips_and_survives_truncation() {
        let c = sample("NetLabCraft 0.9.0");
        let b = c.encode();
        let back = Cdp::decode(&b).unwrap();
        assert_eq!(back.device_id, c.device_id);
        assert_eq!(back.address, c.address);
        assert_eq!(back.port_id, c.port_id);
        assert_eq!(back.capabilities, c.capabilities);
        assert_eq!(back.ttl, 180);
        assert_eq!(back.platform, c.platform);
        assert!(back.software.starts_with("NetLabCraft 0.9.0"));
        for k in 0..b.len() {
            let _ = Cdp::decode(&b[..k]);
        }
        assert!(Cdp::decode(&[]).is_err());
        assert!(Cdp::decode(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn the_pdu_is_even_and_its_checksum_adds_up() {
        for software in ["NetLabCraft 0.9.0", "NetLabCraft 0.9.00", "x"] {
            let b = sample(software).encode();
            let pdu = &b[SNAP_LEN..];
            assert_eq!(pdu.len() % 2, 0, "{software}");
            assert_eq!(crate::checksum(&[pdu]), 0, "{software}");
        }
        let mut b = sample("a").encode();
        let last = b.len() - 1;
        b[last] ^= 0x55;
        assert!(Cdp::decode(&b).is_err());
    }

    #[test]
    fn the_snap_header_names_its_protocol() {
        assert_eq!(snap_pid(&snap(PID_CDP)), Some(PID_CDP));
        assert_eq!(snap_pid(&[0xaa, 0xaa, 0x03]), None);
        assert_eq!(snap_pid(&[0x42, 0x42, 0x03, 0, 0, 0x0c, 0x20, 0]), None);
    }
}
