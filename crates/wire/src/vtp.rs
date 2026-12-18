//! VTP advertisements (versions 1 and 2): a switch tells the others of its domain which VLAN database it holds.
//!
//! They travel in 802.3 frames with an LLC/SNAP header (protocol id 0x2003) to the same group address as CDP. A
//! summary advertisement names the domain and the revision and carries an MD5 digest of the database; a subset
//! advertisement carries a run of the VLANs. The digest is not a checksum: nothing in the frame is summed.
//! The digest here covers the domain, the revision, the VLANs and the password, so two switches that hold the same
//! database and the same password send the same digest.

use std::net::Ipv4Addr;

use crate::cdp::{SNAP_LEN, snap, snap_pid};
use crate::{Result, WireError, ip_at};

/// The SNAP protocol id of VTP.
pub const PID_VTP: u16 = 0x2003;
/// The domain name fills 32 octets.
pub const MAX_DOMAIN: usize = 32;
/// Longest VLAN name carried.
pub const MAX_NAME: usize = 32;
/// Most VLANs one subset advertisement carries.
pub const VLANS_PER_SUBSET: usize = 20;
/// Most VLANs a decoded subset may hold.
const MAX_VLANS: usize = 1_024;
const SUMMARY: u8 = 1;
const SUBSET: u8 = 2;
/// The MTU and the 802.10 index base every VLAN entry carries.
const MTU: u16 = 1500;
const DOT10_BASE: u32 = 100_000;

/// One VLAN of a subset advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlanEntry {
    pub id: u16,
    pub name: String,
}

/// A summary advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub version: u8,
    /// How many subset advertisements follow.
    pub followers: u8,
    pub domain: String,
    pub revision: u32,
    pub updater: Ipv4Addr,
    pub digest: [u8; 16],
}

/// A subset advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subset {
    pub version: u8,
    /// Which of the subsets this is, from 1.
    pub sequence: u8,
    pub domain: String,
    pub revision: u32,
    pub vlans: Vec<VlanEntry>,
}

/// Either kind, as read from a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Vtp {
    Summary(Summary),
    Subset(Subset),
}

fn domain_field(domain: &str) -> (u8, [u8; MAX_DOMAIN]) {
    let mut field = [0u8; MAX_DOMAIN];
    let bytes: Vec<u8> = domain.bytes().take(MAX_DOMAIN).collect();
    for (f, b) in field.iter_mut().zip(&bytes) {
        *f = *b;
    }
    (u8::try_from(bytes.len()).unwrap_or(0), field)
}

fn header(version: u8, code: u8, third: u8, domain: &str) -> Vec<u8> {
    let (len, field) = domain_field(domain);
    let mut out = snap(PID_VTP);
    out.extend_from_slice(&[version, code, third, len]);
    out.extend_from_slice(&field);
    out
}

fn vlan_kind(id: u16) -> u8 {
    match id {
        1002 => 2,
        1003 => 3,
        1004 => 4,
        1005 => 5,
        _ => 1,
    }
}

fn entry(v: &VlanEntry) -> Vec<u8> {
    let name: Vec<u8> = v.name.bytes().take(MAX_NAME).collect();
    let padded = name.len().div_ceil(4) * 4;
    let mut out = vec![u8::try_from(12 + padded).unwrap_or(12), 0, vlan_kind(v.id), u8::try_from(name.len()).unwrap_or(0)];
    out.extend_from_slice(&v.id.to_be_bytes());
    out.extend_from_slice(&MTU.to_be_bytes());
    out.extend_from_slice(&(DOT10_BASE + u32::from(v.id)).to_be_bytes());
    out.extend_from_slice(&name);
    out.resize(12 + padded, 0);
    out
}

/// The MD5 digest of a database: the domain, the revision, every VLAN and the password.
pub fn digest(domain: &str, revision: u32, vlans: &[VlanEntry], password: Option<&str>) -> [u8; 16] {
    let (_, field) = domain_field(domain);
    let mut data = field.to_vec();
    data.extend_from_slice(&revision.to_be_bytes());
    for v in vlans {
        data.extend_from_slice(&entry(v));
    }
    if let Some(p) = password {
        data.extend_from_slice(p.as_bytes());
    }
    crate::md5::md5(&data)
}

impl Summary {
    /// The 802.3 payload: the LLC/SNAP header then the advertisement.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = header(self.version, SUMMARY, self.followers, &self.domain);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.updater.octets());
        // The update time stamp is twelve ASCII digits (year, month, day, hour, minute, second); the lab has no wall clock here.
        out.extend_from_slice(b"000000000000");
        out.extend_from_slice(&self.digest);
        out
    }

    pub fn describe(&self) -> String {
        format!(
            "VTP summary for domain {}, revision {}, {} subset{} follow{}",
            self.domain,
            self.revision,
            self.followers,
            if self.followers == 1 { "" } else { "s" },
            if self.followers == 1 { "s" } else { "" }
        )
    }
}

impl Subset {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = header(self.version, SUBSET, self.sequence, &self.domain);
        out.extend_from_slice(&self.revision.to_be_bytes());
        for v in &self.vlans {
            out.extend_from_slice(&entry(v));
        }
        out
    }

    pub fn describe(&self) -> String {
        format!(
            "VTP subset {} for domain {}, revision {}, {} VLAN{}",
            self.sequence,
            self.domain,
            self.revision,
            self.vlans.len(),
            if self.vlans.len() == 1 { "" } else { "s" }
        )
    }
}

impl Vtp {
    /// Reads the payload of a frame, cut to the length its type field gives (no padding).
    pub fn decode(b: &[u8]) -> Result<Vtp> {
        let t = || WireError::Truncated("vtp");
        if snap_pid(b) != Some(PID_VTP) {
            return Err(WireError::Unsupported("vtp", "not an LLC/SNAP frame of VTP".into()));
        }
        let m = b.get(SNAP_LEN..).ok_or_else(t)?;
        let (version, code, third, dlen) = (*m.first().ok_or_else(t)?, *m.get(1).ok_or_else(t)?, *m.get(2).ok_or_else(t)?, *m.get(3).ok_or_else(t)?);
        if !(1..=2).contains(&version) {
            return Err(WireError::Unsupported("vtp", "version".into()));
        }
        let name = m.get(4..4 + MAX_DOMAIN).ok_or_else(t)?;
        let domain = String::from_utf8_lossy(name.get(..usize::from(dlen).min(MAX_DOMAIN)).unwrap_or_default()).into_owned();
        let revision = u32::from_be_bytes(m.get(36..40).and_then(|x| <[u8; 4]>::try_from(x).ok()).ok_or_else(t)?);
        match code {
            SUMMARY => {
                let updater = ip_at(m, 40).ok_or_else(t)?;
                let digest = m.get(56..72).and_then(|x| <[u8; 16]>::try_from(x).ok()).ok_or_else(t)?;
                Ok(Vtp::Summary(Summary { version, followers: third, domain, revision, updater, digest }))
            }
            SUBSET => {
                let mut vlans = Vec::new();
                let mut at = 40usize;
                while at < m.len() {
                    let len = usize::from(*m.get(at).ok_or_else(t)?);
                    if len < 12 || vlans.len() >= MAX_VLANS {
                        return Err(WireError::Unsupported("vtp", "a VLAN entry that is too short or too many VLANs".into()));
                    }
                    let e = m.get(at..at + len).ok_or_else(t)?;
                    let name_len = usize::from(*e.get(3).ok_or_else(t)?);
                    let id = crate::be16(e, 4).ok_or_else(t)?;
                    let name = String::from_utf8_lossy(e.get(12..12 + name_len).ok_or_else(t)?).into_owned();
                    vlans.push(VlanEntry { id, name });
                    at += len;
                }
                Ok(Vtp::Subset(Subset { version, sequence: third, domain, revision, vlans }))
            }
            _ => Err(WireError::Unsupported("vtp", "request or join".into())),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Vtp::Summary(s) => s.describe(),
            Vtp::Subset(s) => s.describe(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vlans() -> Vec<VlanEntry> {
        vec![VlanEntry { id: 1, name: "default".into() }, VlanEntry { id: 10, name: "Ventas".into() }, VlanEntry { id: 20, name: "x".into() }]
    }

    #[test]
    fn a_summary_round_trips_and_survives_truncation() {
        let s = Summary {
            version: 2,
            followers: 1,
            domain: "LAB".into(),
            revision: 3,
            updater: Ipv4Addr::new(10, 0, 0, 1),
            digest: digest("LAB", 3, &vlans(), Some("clase")),
        };
        let b = s.encode();
        assert_eq!(b.len(), SNAP_LEN + 72);
        assert_eq!(Vtp::decode(&b).unwrap(), Vtp::Summary(s));
        for k in 0..b.len() {
            let _ = Vtp::decode(&b[..k]);
        }
        assert!(Vtp::decode(&b[..b.len() - 1]).is_err());
        assert!(Vtp::decode(&[]).is_err());
    }

    #[test]
    fn a_subset_round_trips_and_survives_truncation() {
        let s = Subset { version: 1, sequence: 1, domain: "LAB".into(), revision: 3, vlans: vlans() };
        let b = s.encode();
        assert_eq!(Vtp::decode(&b).unwrap(), Vtp::Subset(s));
        for k in 0..b.len() {
            let _ = Vtp::decode(&b[..k]);
        }
    }

    #[test]
    fn every_vlan_entry_is_a_multiple_of_four_octets() {
        for name in ["", "a", "abcd", "abcde", "a name that is longer than thirty-two characters"] {
            let e = entry(&VlanEntry { id: 7, name: name.into() });
            assert_eq!(e.len() % 4, 0);
            assert_eq!(usize::from(e[0]), e.len());
        }
    }

    #[test]
    fn the_digest_follows_the_database_and_the_password() {
        let d = digest("LAB", 3, &vlans(), None);
        assert_eq!(d, digest("LAB", 3, &vlans(), None));
        assert_ne!(d, digest("LAB", 4, &vlans(), None));
        assert_ne!(d, digest("LAB", 3, &vlans(), Some("clase")));
        assert_ne!(d, digest("LAB", 3, &vlans()[..2], None));
    }
}
