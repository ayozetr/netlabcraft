//! Multicast routing settings: `ip multicast-routing`, PIM on each interface, the rendezvous
//! points and the groups a router's own interfaces have joined.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::acl::{Acl, PacketKey};

/// Most interfaces that hold PIM settings.
pub const MAX_IFACES: usize = 512;
/// Most static rendezvous point lines.
pub const MAX_RPS: usize = 32;
/// Most groups one interface joins.
pub const MAX_JOINED: usize = 32;

/// How PIM runs on an interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PimMode {
    #[default]
    Sparse,
    Dense,
    SparseDense,
}

impl PimMode {
    /// The word that follows `ip pim`.
    pub fn word(self) -> &'static str {
        match self {
            PimMode::Sparse => "sparse-mode",
            PimMode::Dense => "dense-mode",
            PimMode::SparseDense => "sparse-dense-mode",
        }
    }

    /// The name `show ip pim interface` prints.
    pub fn label(self) -> &'static str {
        match self {
            PimMode::Sparse => "Sparse",
            PimMode::Dense => "Dense",
            PimMode::SparseDense => "Sparse-dense",
        }
    }
}

/// PIM on one interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PimIface {
    pub mode: PimMode,
    /// The priority in the designated router election (higher wins; 1 by default).
    #[serde(default = "default_priority")]
    pub dr_priority: u32,
    /// `ip multicast ttl-threshold N`: packets whose TTL is N or less are not sent out of the
    /// interface (0: no limit).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ttl_threshold: u8,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

fn default_priority() -> u32 {
    1
}

impl PimIface {
    pub fn new(mode: PimMode) -> PimIface {
        PimIface { mode, dr_priority: default_priority(), ttl_threshold: 0 }
    }
}

/// `ip pim rp-address A [ACL]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpLine {
    pub rp: Ipv4Addr,
    /// The standard access list naming the groups this rendezvous point serves (none: all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
    /// `override`: this line wins over a rendezvous point learned from the bootstrap router.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub override_learned: bool,
}

/// `ip pim bsr-candidate INTERFACE [HASH-MASK-LENGTH [PRIORITY]]`: this router stands for bootstrap router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BsrCandidate {
    pub iface: String,
    /// How many bits of the group address the hash keeps (0 by default).
    #[serde(default)]
    pub hash_mask_len: u8,
    /// The higher priority wins (0 by default).
    #[serde(default)]
    pub priority: u8,
}

/// `ip pim rp-candidate INTERFACE [group-list ACL] [priority N]`: this router offers to be a rendezvous point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpCandidate {
    pub iface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
    /// The lower priority wins (192 by default).
    pub priority: u8,
}

/// `ip pim ssm default|range ACL`: the groups that use source-specific multicast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ssm {
    /// 232.0.0.0/8.
    Default,
    /// The groups a standard access list permits.
    Range(String),
}

/// `ip pim spt-threshold`: when a last-hop router moves to the shortest-path tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SptThreshold {
    /// The groups it applies to (none: all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
}

/// A rendezvous point a router learned from the bootstrap router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedRp {
    pub rp: Ipv4Addr,
    pub priority: u8,
    /// The standard access list on the candidate's own router that names its groups (none: all).
    pub acl: Option<Acl>,
    pub hash_mask_len: u8,
}

/// The hash that picks one rendezvous point among candidates of equal priority (RFC 7761 §4.7.2).
pub fn rp_hash(group: Ipv4Addr, mask_len: u8, rp: Ipv4Addr) -> u32 {
    let mask = if mask_len == 0 { 0 } else { u32::MAX << (32 - u32::from(mask_len.min(32))) };
    let g = u32::from(group) & mask;
    let c = u32::from(rp);
    let step = |x: u32| 1_103_515_245u32.wrapping_mul(x).wrapping_add(12_345);
    step(step(g) ^ c) & 0x7fff_ffff
}

/// The access list called `name` permits `group`.
pub fn acl_permits(acls: &[Acl], name: &str, group: Ipv4Addr) -> bool {
    acls.iter().find(|a| a.name == name).is_some_and(|a| a.evaluate(&PacketKey::bare(0, group, Ipv4Addr::UNSPECIFIED)).0)
}

/// The group ranges a candidate advertises: the permit lines of its list that are one prefix each,
/// else all of 224.0.0.0/4.
pub fn group_prefixes(acl: Option<&Acl>) -> Vec<(Ipv4Addr, u8)> {
    let all = vec![(Ipv4Addr::new(224, 0, 0, 0), 4)];
    let Some(acl) = acl else { return all };
    let mut out: Vec<(Ipv4Addr, u8)> = Vec::new();
    for e in acl.entries.iter().filter(|e| e.permit) {
        let w = u32::from(e.src.wildcard);
        // A wildcard of low ones only (0.255.255.255) is a prefix.
        if w & w.wrapping_add(1) == 0 && !out.iter().any(|p| p.0 == e.src.addr) && out.len() < 16 {
            out.push((Ipv4Addr::from(u32::from(e.src.addr) & !w), u8::try_from(w.leading_zeros()).unwrap_or(32)));
        }
    }
    if out.is_empty() { all } else { out }
}

/// The candidate that serves a group: the lowest priority, then the highest hash, then the highest address.
pub fn select_learned(cands: &[LearnedRp], group: Ipv4Addr) -> Option<Ipv4Addr> {
    cands
        .iter()
        .filter(|c| c.acl.as_ref().is_none_or(|a| a.evaluate(&PacketKey::bare(0, group, Ipv4Addr::UNSPECIFIED)).0))
        .min_by_key(|c| (c.priority, std::cmp::Reverse(rp_hash(group, c.hash_mask_len, c.rp)), std::cmp::Reverse(c.rp)))
        .map(|c| c.rp)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pim {
    /// `ip multicast-routing`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub routing: bool,
    /// Per interface, by its name (`GigabitEthernet0/0`, `Vlan10`, `Loopback0`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ifaces: BTreeMap<String, PimIface>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rps: Vec<RpLine>,
    /// `ip igmp join-group`: per interface, the groups the router itself is a member of.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub joins: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bsr_candidate: Option<BsrCandidate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rp_candidates: Vec<RpCandidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssm: Option<Ssm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spt_threshold: Option<SptThreshold>,
}

impl Pim {
    /// Whether the device holds no multicast setting at all.
    pub fn is_empty(&self) -> bool {
        *self == Pim::default()
    }

    /// PIM on an interface, if it runs there.
    pub fn iface(&self, name: &str) -> Option<&PimIface> {
        self.ifaces.get(name)
    }

    /// The rendezvous point that serves a group: a line whose access list permits it first,
    /// else the first line without a list.
    pub fn rp_for(&self, acls: &[Acl], group: Ipv4Addr) -> Option<Ipv4Addr> {
        let listed = self.rps.iter().find(|r| r.acl.as_ref().is_some_and(|n| acl_permits(acls, n, group)));
        listed.or_else(|| self.rps.iter().find(|r| r.acl.is_none())).map(|r| r.rp)
    }

    /// The rendezvous point for a group when the router has also learned some from the bootstrap
    /// router: a static line marked `override` first, then the learned ones, then the static lines.
    pub fn rp_for_learned(&self, acls: &[Acl], learned: &[LearnedRp], group: Ipv4Addr) -> Option<Ipv4Addr> {
        let forced = Pim { rps: self.rps.iter().filter(|r| r.override_learned).cloned().collect(), ..Pim::default() };
        forced.rp_for(acls, group).or_else(|| select_learned(learned, group)).or_else(|| self.rp_for(acls, group))
    }

    /// Whether a group is in the source-specific range (232.0.0.0/8 unless a list says otherwise).
    pub fn is_ssm(&self, acls: &[Acl], group: Ipv4Addr) -> bool {
        match &self.ssm {
            None => false,
            Some(Ssm::Default) => group.octets()[0] == 232,
            Some(Ssm::Range(n)) => acl_permits(acls, n, group),
        }
    }

    /// Whether any interface of the router has joined the group.
    pub fn has_joined(&self, group: Ipv4Addr) -> bool {
        self.joins.values().any(|g| g.contains(&group))
    }

    /// Whether an address is a group a router interface may join (not a link-local one).
    pub fn joinable(group: Ipv4Addr) -> bool {
        crate::igmp::Igmp::joinable(group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_goes_to_the_rp_whose_list_permits_it() {
        let mut p = Pim::default();
        p.rps.push(RpLine { rp: Ipv4Addr::new(1, 1, 1, 1), acl: None, override_learned: false });
        p.rps.push(RpLine { rp: Ipv4Addr::new(2, 2, 2, 2), acl: Some("G".into()), override_learned: false });
        let mut acl = Acl::new("G", false);
        acl.entries.push(crate::acl::AclEntry::new(
            true,
            crate::acl::AclProto::Ip,
            crate::acl::AclAddr { addr: Ipv4Addr::new(239, 0, 0, 0), wildcard: Ipv4Addr::new(0, 255, 255, 255) },
            crate::acl::AclAddr::ANY,
        ));
        let acls = vec![acl];
        assert_eq!(p.rp_for(&acls, Ipv4Addr::new(239, 1, 1, 1)), Some(Ipv4Addr::new(2, 2, 2, 2)));
        assert_eq!(p.rp_for(&acls, Ipv4Addr::new(224, 5, 5, 5)), Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(Pim::default().rp_for(&acls, Ipv4Addr::new(239, 1, 1, 1)), None);
    }

    #[test]
    fn a_learned_rendezvous_point_beats_a_static_line_unless_the_line_overrides() {
        let mut p = Pim::default();
        p.rps.push(RpLine { rp: Ipv4Addr::new(9, 9, 9, 9), acl: None, override_learned: false });
        let learned = [LearnedRp { rp: Ipv4Addr::new(3, 3, 3, 3), priority: 10, acl: None, hash_mask_len: 0 }];
        let g = Ipv4Addr::new(239, 1, 1, 1);
        assert_eq!(p.rp_for_learned(&[], &learned, g), Some(Ipv4Addr::new(3, 3, 3, 3)));
        p.rps[0].override_learned = true;
        assert_eq!(p.rp_for_learned(&[], &learned, g), Some(Ipv4Addr::new(9, 9, 9, 9)));
        assert_eq!(Pim::default().rp_for_learned(&[], &[], g), None);
    }

    #[test]
    fn the_lowest_priority_serves_and_the_hash_and_address_break_a_tie() {
        let g = Ipv4Addr::new(239, 1, 1, 1);
        let c = |a: u8, prio: u8| LearnedRp { rp: Ipv4Addr::new(a, a, a, a), priority: prio, acl: None, hash_mask_len: 0 };
        assert_eq!(select_learned(&[c(1, 200), c(2, 5), c(3, 100)], g), Some(Ipv4Addr::new(2, 2, 2, 2)));
        // A hash mask of zero gives every candidate a value from its own address only; the result is stable.
        let tie = [c(1, 5), c(2, 5), c(3, 5)];
        let best = tie.iter().max_by_key(|x| (rp_hash(g, 0, x.rp), x.rp)).map(|x| x.rp);
        assert_eq!(select_learned(&tie, g), best);
        assert_eq!(select_learned(&[], g), None);
    }

    #[test]
    fn a_candidates_list_gives_its_prefixes() {
        assert_eq!(group_prefixes(None), vec![(Ipv4Addr::new(224, 0, 0, 0), 4)]);
        let mut acl = Acl::new("G", false);
        acl.entries.push(crate::acl::AclEntry::new(
            true,
            crate::acl::AclProto::Ip,
            crate::acl::AclAddr { addr: Ipv4Addr::new(239, 0, 0, 0), wildcard: Ipv4Addr::new(0, 255, 255, 255) },
            crate::acl::AclAddr::ANY,
        ));
        assert_eq!(group_prefixes(Some(&acl)), vec![(Ipv4Addr::new(239, 0, 0, 0), 8)]);
    }

    #[test]
    fn the_source_specific_range_is_232_unless_a_list_names_it() {
        let mut p = Pim::default();
        let g = Ipv4Addr::new(232, 1, 1, 1);
        assert!(!p.is_ssm(&[], g));
        p.ssm = Some(Ssm::Default);
        assert!(p.is_ssm(&[], g) && !p.is_ssm(&[], Ipv4Addr::new(239, 1, 1, 1)));
        p.ssm = Some(Ssm::Range("S".into()));
        assert!(!p.is_ssm(&[], g));
    }
}
