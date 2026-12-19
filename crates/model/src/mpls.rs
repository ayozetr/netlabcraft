//! MPLS settings of a router: the interfaces that run label distribution (`mpls ip`) and the
//! LDP router id. The bindings, the forwarding table and the VPN routes are worked out by the
//! simulator from the lab as it is now; nothing derived is kept here.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::Device;

/// Most interfaces one router runs LDP on.
pub const MAX_INTERFACES: usize = 64;

/// What `mpls ip` and `mpls ldp router-id` set on one router.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mpls {
    /// The interfaces with `mpls ip`, by name (`GigabitEthernet0/0`, `GigabitEthernet0/0.10`).
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<String>,
    /// `mpls ldp router-id A.B.C.D`: the LDP identifier; the highest loopback address otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
}

impl Mpls {
    pub fn runs_on(&self, iface: &str) -> bool {
        self.interfaces.contains(iface)
    }
}

impl Device {
    /// The LDP router id: the configured one, else the highest loopback address, else the
    /// highest interface address.
    pub fn ldp_router_id(&self) -> Option<Ipv4Addr> {
        self.mpls.router_id.or_else(|| {
            let loops = self.loopbacks.iter().filter_map(|l| l.ip.map(|n| n.addr)).max();
            loops.or_else(|| self.ports.iter().filter_map(|p| p.ip.map(|n| n.addr)).max())
        })
    }
}
