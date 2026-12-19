//! NetLabCraft L3: the network simulator.
//!
//! A discrete-event simulator over simulated time (microseconds). Devices exchange real
//! Ethernet frames ([`netlabcraft_wire`]) across the cables of a [`Topology`]; every delivery is
//! recorded in the event list ([`TraceEvent`]) so the UI can replay it and export a pcap.
//!
//! The simulator reads configuration from the topology on every event and keeps only dynamic
//! state of its own (ARP caches, MAC tables, packets waiting for ARP). After the topology
//! changes, call [`Sim::topology_changed`].
//!
//! Behaviour follows the public standards (IEEE 802.1D learning bridges, 802.1Q, RFC 826, RFC
//! 791, RFC 792, RFC 1812 for router forwarding).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use netlabcraft_core::{DeviceId, Ipv4Net, MacAddr, VlanId};
use netlabcraft_model::{Device, DeviceKind, End, NextHop, SwitchportMode, Topology, ifname};
use netlabcraft_wire::dhcp::{self, Dhcp, DhcpKind};
use netlabcraft_wire::tcp::{self, Tcp};
use netlabcraft_wire::{Arp, ArpOp, ETHERTYPE_ARP, ETHERTYPE_IPV4, Frame, Icmp, Ipv4, PROTO_ICMP, PROTO_TCP, PROTO_UDP, Protocol, Udp, dns};

pub mod aaa;
pub mod automation;
pub mod board;
pub mod cdp;
pub mod cell;
mod central;
pub mod email;
pub mod explain;
pub mod ftp;
pub mod lldp;
pub mod loopback;
mod mtu;

pub mod bgp;
pub mod bgp6;
pub mod channel;
pub mod control;
pub mod debug;
mod debug_watch;
pub mod dot1x;
pub use debug::DebugKind;
pub mod dhcpsrv;
pub mod eigrp;
pub mod eigrp6;
pub mod fhrp;
pub mod firewall;
pub mod hostfw;
pub mod hsrp;
pub mod igmp;
pub mod ikev1;
pub mod ikev2;
pub mod iot;
pub mod l2sec;
pub mod lang;
mod lang_parse;
pub mod logcfg;
pub mod mgmt;
pub mod mpls;
pub mod netflow;
pub mod ospf;
pub mod ospf6;
pub mod ospf_flood;
pub mod ospf_lsdb;
pub mod parts;
pub mod pbr;
pub mod pdu;
pub mod peap;
pub mod pim;
pub mod pki;
pub mod pppoe;
pub mod proximity;
pub mod qos;
pub mod ravpn;
pub mod track;

pub mod redist;
pub mod rip;
pub mod rip6;
pub mod script;
pub mod simmode;
pub mod sip;
pub mod sla;
pub mod snmp;
mod span;
pub mod storm;
pub mod stp;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cell;
#[cfg(test)]
mod tests_lang;
pub mod udld;
pub mod v6;
pub mod voice;
pub mod vpn;
pub mod vrf;
pub mod vtp;
pub mod wlan;
pub mod zfw;

/// One cable hop (serialisation + propagation), in microseconds.
pub const LINK_DELAY_US: u64 = 250;
/// Events one call may process before the simulator declares a storm and drops everything in
/// flight (a last-resort guard; loops are normally caught by [`MAX_SWITCH_HOPS`]).
pub const MAX_EVENTS_PER_RUN: usize = 200_000;
/// Switches one frame may cross. Ethernet has no hop limit, so without a spanning tree a frame
/// in a switching loop circles forever; past this many switches the simulator drops it and
/// reports a storm. Real switched networks are far shallower.
pub const MAX_SWITCH_HOPS: u8 = 64;
/// Event-list length; older events are forgotten.
pub const TRACE_CAP: usize = 20_000;
/// Where an unset device clock starts: 2026-01-01 00:00:00 UTC.
pub const DEFAULT_CLOCK: i64 = 1_767_225_600;
/// Most messages a logging buffer keeps.
pub const MAX_LOG: usize = 256;
pub const MAC_AGING_US: u64 = 300 * 1_000_000;

/// The number a console setting kept in the device's global settings ends with (`cdp timer 20`
/// is 20), if the setting is there and does not start with `no`.
pub fn knob_number(d: &Device, key: &str) -> Option<u64> {
    let line = d.knobs.global.get(key)?;
    if line.starts_with("no ") {
        return None;
    }
    line.split_whitespace().last().and_then(|w| w.parse().ok())
}

/// How long a learned MAC address stays in the table: `mac address-table aging-time` seconds
/// (0 never ages an address), else five minutes.
pub fn mac_aging_us(d: &Device) -> u64 {
    match knob_number(d, "mac address-table aging-time").or_else(|| knob_number(d, "mac-address-table aging-time")) {
        Some(0) => u64::MAX,
        Some(secs) => secs.saturating_mul(1_000_000),
        None => MAC_AGING_US,
    }
}
pub const ARP_AGING_US: u64 = 4 * 3_600 * 1_000_000;
/// How long a host keeps a packet waiting for an ARP reply, and how often it re-asks.
const ARP_WAIT_US: u64 = 2_000_000;
const ARP_RETRY_US: u64 = 1_000_000;
const MAX_PENDING: usize = 64;
const MAX_MAC_ENTRIES: usize = 8_192;
const MAX_ARP_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SimError {
    #[error("no device {0}")]
    NoDevice(DeviceId),
    #[error("{0}")]
    NoSource(String),
}

/// A layer-3 interface: a routed port, a subinterface, or a host's port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3If {
    pub port: usize,
    /// Subinterface number (`.10`), if any.
    pub sub: Option<u32>,
    /// The 802.1Q tag the interface sends and accepts (subinterfaces).
    pub vlan: Option<u16>,
    pub net: Ipv4Net,
    pub mac: MacAddr,
    pub name: String,
    /// The VRF the interface belongs to (`ip vrf forwarding`); `None` for the global table.
    pub vrf: Option<String>,
}

/// The layer-3 interfaces a device has configured and not shut down (whether or not cabled).
/// The port index that stands for a switch's VLAN interfaces (its own "CPU" port).
pub const SVI_PORT: usize = usize::MAX;

/// The MAC address of a switch's VLAN interfaces.
pub fn svi_mac(d: &Device) -> MacAddr {
    MacAddr::local(d.id, 0xfffe)
}

/// The interfaces of the global routing table: none that a VRF holds. Everything that computes
/// routes, sends control traffic or owns addresses reads these; the VRFs are seen through
/// [`l3_ifaces_all`] and their own routing tables (see `vrf.rs`).
pub fn l3_ifaces(d: &Device) -> Vec<L3If> {
    let mut all = l3_ifaces_all(d);
    if !d.vrfs.is_empty() {
        all.retain(|i| i.vrf.is_none());
    }
    all
}

/// Every layer-3 interface, the ones in a VRF included (marked in [`L3If::vrf`]).
pub fn l3_ifaces_all(d: &Device) -> Vec<L3If> {
    let mut all = l3_ifaces_raw(d);
    if !d.vrfs.is_empty() {
        for i in &mut all {
            i.vrf = d.vrf_of(&i.name).map(str::to_string);
        }
    }
    all
}

fn l3_ifaces_raw(d: &Device) -> Vec<L3If> {
    if d.kind == DeviceKind::Switch {
        let mac = svi_mac(d);
        let mut out: Vec<L3If> = d
            .svis
            .iter()
            .filter(|s| !s.shutdown)
            .filter_map(|s| {
                s.ip.map(|net| L3If { port: SVI_PORT, sub: None, vlan: Some(s.vlan.get()), net, mac, name: format!("Vlan{}", s.vlan), vrf: None })
            })
            .collect();
        // Routed ports of a multilayer switch.
        for (i, p) in d.ports.iter().enumerate() {
            if let (true, false, Some(net)) = (p.routed, p.shutdown, p.ip) {
                out.push(L3If { port: i, sub: None, vlan: None, net, mac: p.mac, name: p.name.clone(), vrf: None });
            }
        }
        out.extend(loopback::loopback_ifaces(d));
        return out;
    }
    if d.kind == DeviceKind::Hub {
        return Vec::new();
    }
    let mut out = Vec::new();
    // A router's switch card: its VLAN interfaces.
    if d.has_switch_card() {
        let mac = svi_mac(d);
        out.extend(d.svis.iter().filter(|s| !s.shutdown).filter_map(|s| {
            s.ip.map(|net| L3If { port: SVI_PORT, sub: None, vlan: Some(s.vlan.get()), net, mac, name: format!("Vlan{}", s.vlan), vrf: None })
        }));
    }
    for (i, p) in d.ports.iter().enumerate() {
        if p.shutdown || d.switch_card_port(i) {
            continue;
        }
        if let Some(net) = p.ip {
            out.push(L3If { port: i, sub: None, vlan: None, net, mac: p.mac, name: p.name.clone(), vrf: None });
        }
        if d.kind == DeviceKind::Router {
            for s in &p.subifs {
                if let (Some(net), Some(v), false) = (s.ip, s.vlan, s.shutdown) {
                    out.push(L3If {
                        port: i,
                        sub: Some(s.number),
                        vlan: Some(v.get()),
                        net,
                        mac: p.mac,
                        name: format!("{}.{}", p.name, s.number),
                        vrf: None,
                    });
                }
            }
        }
    }
    // GRE tunnels (routers).
    out.extend(vpn::tunnel_ifaces(d));
    out.extend(loopback::loopback_ifaces(d));
    // PPPoE: a router's dialer interfaces and the virtual accesses of its concentrator ports.
    out.extend(pppoe::router_ifaces(d));
    out
}

/// Whether a port can pass traffic: not shut down, cabled, and the far port not shut down;
/// on a serial cable also clocked by its DCE end and framed alike at both ends.
pub fn port_up(t: &Topology, end: End) -> bool {
    let ok = |p: &netlabcraft_model::Port| !p.shutdown && !p.err_disabled;
    // A switched-off device lights no port, at either end of its cables.
    // Nor does a powered device with no power (no adapter, no PoE).
    if t.is_dark(end.device) || t.peer(end).is_some_and(|p| t.is_dark(p.device)) {
        return false;
    }
    let own = t.device(end.device).and_then(|d| d.ports.get(end.port)).is_some_and(ok);
    // An access point's radio is up while some host is associated with it.
    if is_ap_radio(t, end) {
        return own && !t.wifi_clients(end).is_empty();
    }
    own && t.peer(end).and_then(|p| t.device(p.device).and_then(|d| d.ports.get(p.port))).is_some_and(ok)
        && serial_problem(t, end).is_none()
        && !speed_mismatch(t, end)
        && cable_problem(t, end).is_none()
}

/// Why the cable at a port carries nothing, if it doesn't: the wrong kind of cable (a
/// straight-through between like ports, or a cross-over between unlike ones, with no
/// auto-MDIX at either end), fiber transceivers that don't suit each other or the cable, or longer
/// than its medium reaches (copper 100 m, multi-mode fiber 550 m, single-mode fiber 10 km).
/// Serial cables reach 1200 m (ITU-T V.11); a longer leased line goes through a cloud.
pub fn cable_problem(t: &Topology, end: End) -> Option<String> {
    if let Some(why) = t.cable_mismatch(end) {
        return Some(why);
    }
    let l = t.link_at(end)?;
    // The lab ignores lengths (Preferences ▸ Enable Cable Length Effects is off).
    if t.physical.ignore_lengths {
        return None;
    }
    let kind = t.resolved_cable(l);
    // A copper cable that sits in serial ports is a lab shortcut: no limit.
    if kind.is_copper() && t.is_serial(end) {
        return None;
    }
    let reach = kind.reach()?;
    let (what, max) = (reach.what, reach.meters);
    let len = t.cable_length(l);
    if len.meters > max {
        return Some(format!("cable too long: {} m {what}, max {max} m", len.meters));
    }
    // Fiber that reaches far enough can still lose too much light to its connectors and splices.
    t.fiber_budget(l)
        .filter(|b| b.state() == netlabcraft_model::physical::BudgetState::Over)
        .map(|b| format!("fiber loses {:.1} dB, over the {:.1} dB the transceivers tolerate", b.loss_db, b.budget_db))
}

/// Why a cable carries nothing, if it doesn't: a device with no power, a shut down or err-disabled
/// port, a serial line that is not clocked or framed alike, ports fixed at different speeds, or
/// the cable itself ([`cable_problem`]). `None` when nothing stops it (or the link is unknown).
pub fn link_why_down(t: &Topology, l: &netlabcraft_model::Link) -> Option<String> {
    for e in [l.a, l.b] {
        let Some(dev) = t.device(e.device) else { continue };
        if t.is_dark(e.device) {
            return Some(format!("{} is switched off or has no power", dev.name));
        }
        let Some(port) = dev.ports.get(e.port) else { continue };
        if port.shutdown {
            return Some(format!("{} is shut down", t.end_label(e)));
        }
        if port.err_disabled {
            return Some(format!("{} is err-disabled", t.end_label(e)));
        }
    }
    if let Some(why) = serial_problem(t, l.a) {
        return Some(why.to_string());
    }
    if speed_mismatch(t, l.a) {
        return Some("the two ends are fixed at different speeds".to_string());
    }
    cable_problem(t, l.a)
}

/// The fastest an Ethernet port goes, in Mbit/s, from its type (`None`: not Ethernet).
pub fn port_max_speed(name: &str) -> Option<u32> {
    match netlabcraft_model::ifname::parse(name)?.kind {
        "GigabitEthernet" => Some(1000),
        "FastEthernet" | "Ethernet" | "Internet" => Some(100),
        _ => None,
    }
}

/// Both ends set to different fixed speeds: no link.
pub fn speed_mismatch(t: &Topology, end: End) -> bool {
    let port = |e: End| t.device(e.device).and_then(|d| d.ports.get(e.port));
    match (port(end).and_then(|p| p.speed), t.peer(end).and_then(port).and_then(|p| p.speed)) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

/// What an Ethernet link runs at: the fixed speed of either end, else the fastest both ends
/// manage; full duplex unless this end is set to half. `None` when the link is down or not
/// Ethernet.
pub fn link_speed(t: &Topology, end: End) -> Option<(u32, netlabcraft_model::Duplex)> {
    let port = |e: End| t.device(e.device).and_then(|d| d.ports.get(e.port));
    let p = port(end)?;
    let q = port(t.peer(end)?)?;
    if !port_up(t, end) {
        return None;
    }
    let speed = p.speed.or(q.speed).unwrap_or(port_max_speed(&p.name)?.min(port_max_speed(&q.name)?));
    Some((speed, p.duplex.unwrap_or(netlabcraft_model::Duplex::Full)))
}

/// Whether a port is an access point's radio.
pub fn is_ap_radio(t: &Topology, end: End) -> bool {
    t.device(end.device).filter(|d| d.kind == DeviceKind::Switch).and_then(|d| d.ports.get(end.port)).is_some_and(|p| ifname::is_wireless(&p.name))
}

/// Why a cabled serial link can't carry traffic (its line protocol stays down), if it can't.
pub fn serial_problem(t: &Topology, end: End) -> Option<&'static str> {
    if !t.is_serial(end) {
        return None;
    }
    let port = |e: End| t.device(e.device).and_then(|d| d.ports.get(e.port));
    let peer = t.peer(end)?;
    let dce = t.dce_of(end)?;
    if port(dce).is_none_or(|p| p.serial.clock_rate.is_none()) {
        return Some("no clock rate on the DCE end");
    }
    if port(end).map(|p| p.serial.encapsulation) != port(peer).map(|p| p.serial.encapsulation) {
        return Some("the two ends use different encapsulations");
    }
    if port(end).is_some_and(|p| p.serial.encapsulation == netlabcraft_model::Encapsulation::Ppp) && !ppp_authenticates(t, end, peer) {
        return Some("PPP authentication failed (check the usernames and passwords)");
    }
    None
}

/// Whether each end of a PPP link that demands authentication gets it from the other.
fn ppp_authenticates(t: &Topology, end: End, peer: End) -> bool {
    use netlabcraft_model::PppAuth;
    [(end, peer), (peer, end)].into_iter().all(|(me, other)| {
        let (Some(dm), Some(dother)) = (t.device(me.device), t.device(other.device)) else { return false };
        let (Some(pm), Some(po)) = (dm.ports.get(me.port), dother.ports.get(other.port)) else { return false };
        if pm.serial.ppp_auth.is_empty() {
            return true;
        }
        let user = |d: &Device, name: &str| d.access.users.iter().find(|u| u.name == name).cloned();
        // Any method this end offers that the other end can satisfy.
        pm.serial.ppp_auth.iter().any(|m| match m {
            // Both ends name each other with the same secret.
            PppAuth::Chap => match (user(dm, &dother.name), user(dother, &dm.name)) {
                (Some(a), Some(b)) => a.same_secret(&b),
                _ => false,
            },
            PppAuth::Pap => po.serial.pap_sent.as_ref().is_some_and(|(u, pw)| user(dm, u).is_some_and(|x| x.matches(pw))),
        })
    })
}

/// The framing a serial port sends.
fn framing(p: &netlabcraft_model::Port) -> netlabcraft_wire::serial::Framing {
    match p.serial.encapsulation {
        netlabcraft_model::Encapsulation::Hdlc => netlabcraft_wire::serial::Framing::Hdlc,
        netlabcraft_model::Encapsulation::Ppp => netlabcraft_wire::serial::Framing::Ppp,
    }
}

/// Something the simulator decided that changes the lab: the engine applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortEvent {
    /// A port-security violation shut the port down.
    ErrDisabled { device: DeviceId, port: usize },
    /// A sticky address was learned.
    Sticky { device: DeviceId, port: usize, mac: MacAddr },
    /// BPDU guard, a DHCP or ARP rate limit (or another cause) shut the port down.
    ErrDisabledBy { device: DeviceId, port: usize, cause: netlabcraft_model::l2sec::ErrCause },
    /// Errdisable recovery brought the port back up.
    Recovered { device: DeviceId, port: usize },
}

/// The layer-3 interfaces that are up (connected routes exist only for these).
pub fn up_ifaces(t: &Topology, d: &Device) -> Vec<L3If> {
    let mut out = phys_up_ifaces(t, d);
    if !d.tunnels.is_empty() {
        let tunnels = vpn::up_tunnels(t, d, &out);
        out.extend(tunnels);
    }
    out
}

/// [`up_ifaces`] without tunnels: ports, subinterfaces and VLAN interfaces.
pub(crate) fn phys_up_ifaces(t: &Topology, d: &Device) -> Vec<L3If> {
    phys_up_ifaces_of(t, d, l3_ifaces(d))
}

/// The ones of `list` (interfaces of this device) that are up, tunnels left out.
pub(crate) fn phys_up_ifaces_of(t: &Topology, d: &Device, list: Vec<L3If>) -> Vec<L3If> {
    list.into_iter()
        .filter(|i| !vpn::is_tunnel(i.port))
        .filter(|i| {
            if loopback::is_loopback(i.port) {
                true
            } else if i.port == SVI_PORT {
                // A VLAN interface is up while some port of its VLAN is up.
                i.vlan
                    .and_then(VlanId::new)
                    .is_some_and(|v| (0..d.ports.len()).any(|p| stp::carries(t, d, p, v) && port_up(t, End { device: d.id, port: p })))
            } else {
                port_up(t, End { device: d.id, port: i.port })
            }
        })
        .collect()
}

/// A routing-table row, as `show ip route` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// `C` connected, `L` local address, `S` static, `B` BGP (the protocols' own letters otherwise;
    /// `X` an external EIGRP route, `F` an OSPF external route of type 1, `E` of type 2).
    pub code: char,
    pub net: Ipv4Net,
    pub via: Option<Ipv4Addr>,
    pub iface: Option<String>,
    /// Administrative distance: 0 connected, 1 static (or as configured), 20 external BGP, 90 EIGRP,
    /// 110 OSPF, 120 RIP, 170 external EIGRP, 200 internal BGP, 254 a default from DHCP.
    pub distance: u8,
    /// The protocol's metric (OSPF cost, EIGRP metric, RIP hops; 0 for static routes).
    pub metric: u32,
    /// The route's tag (0: none): set on a static route, carried by what redistribution gave a
    /// protocol (an OSPF external route, an EIGRP external route, a RIP route).
    pub tag: u32,
}

/// The device's routing table: connected and local routes of up interfaces, static routes
/// whose next hop resolves, then what the routing protocols learned. For a prefix several
/// protocols know, the lowest administrative distance wins: EIGRP (`D`, 90), OSPF (`O`, 110;
/// `I` inter-area, `E` external default), RIP (`R`, 120); connected and static routes beat them all.
pub fn routing_table(t: &Topology, d: &Device) -> Vec<RouteEntry> {
    let e = if d.eigrp.is_some() { eigrp::compute(t).routes.remove(&d.id).unwrap_or_default() } else { Vec::new() };
    let o = if d.ospf.is_some() { ospf::compute(t).routes.remove(&d.id).unwrap_or_default() } else { Vec::new() };
    let r = if d.rip.is_some() { rip::compute(t).routes.remove(&d.id).unwrap_or_default() } else { Vec::new() };
    let b = if d.bgp.is_some() { bgp::standalone_routes(t, d) } else { Vec::new() };
    routing_table_with(t, d, &e, &o, &r, &b)
}

/// [`routing_table`] with the routing protocols' routes for this device given. A destination
/// reached over several paths (load balancing) has a row per path.
pub fn routing_table_with(
    t: &Topology,
    d: &Device,
    eigrp_routes: &[eigrp::EigrpRoute],
    ospf_routes: &[ospf::OspfRoute],
    rip_routes: &[rip::RipRoute],
    bgp_routes: &[bgp::BgpRoute],
) -> Vec<RouteEntry> {
    // Connected and local routes always; for any other network, the candidates with the lowest
    // administrative distance (static routes, a DHCP default, then what the protocols learned).
    let (mut out, mut learned): (Vec<RouteEntry>, Vec<RouteEntry>) =
        routing_table_static(t, d).into_iter().partition(|r| matches!(r.code, 'C' | 'L'));
    if d.eigrp.is_some() {
        for r in eigrp_routes.iter().filter(|r| r.iface == eigrp::NULL0) {
            // A summary this router advertises: a discard route (distance 5).
            learned.push(RouteEntry { code: 'D', net: r.net, via: None, iface: Some(r.iface.clone()), distance: 5, metric: r.metric, tag: 0 });
        }
        for r in eigrp_routes.iter().filter(|r| r.iface != eigrp::NULL0) {
            learned.push(RouteEntry {
                code: if r.external { 'X' } else { 'D' },
                net: r.net,
                via: Some(r.via),
                iface: Some(r.iface.clone()),
                distance: r.distance(),
                metric: r.metric,
                tag: r.tag,
            });
        }
    }
    if d.ospf.is_some() {
        for r in ospf_routes {
            let code = if r.external && r.nssa {
                // A type 7 route: N1 or N2.
                if r.type1 { 'M' } else { 'N' }
            } else if r.external && r.type1 {
                'F'
            } else if r.external {
                'E'
            } else if r.inter_area {
                'I'
            } else {
                'O'
            };
            learned.push(RouteEntry { code, net: r.net, via: Some(r.via), iface: Some(r.iface.clone()), distance: 110, metric: r.cost, tag: r.tag });
        }
    }
    if d.rip.is_some() {
        for r in rip_routes {
            learned.push(RouteEntry {
                code: 'R',
                net: r.net,
                via: Some(r.via),
                iface: Some(r.iface.clone()),
                distance: 120,
                metric: u32::from(r.hops),
                tag: r.tag,
            });
        }
    }
    for r in bgp_routes {
        // An aggregate's discard route has no next hop.
        let discard = r.iface == eigrp::NULL0;
        learned.push(RouteEntry {
            code: 'B',
            net: r.net,
            via: if discard { None } else { Some(r.next_hop) },
            iface: Some(r.iface.clone()),
            distance: r.distance,
            metric: r.metric,
            tag: 0,
        });
    }
    let have: Vec<Ipv4Net> = out.iter().map(|r| r.net).collect();
    for r in &learned {
        if !have.contains(&r.net) && !learned.iter().any(|x| x.net == r.net && x.distance < r.distance) {
            out.push(r.clone());
        }
    }
    // `ip default-network`: a route to the candidate network is also the default route, when
    // there is no other.
    if !out.iter().any(|r| r.net.prefix == 0) {
        for dn in &d.default_networks {
            let classful = Ipv4Net::new(*dn, classful_prefix(*dn)).network();
            if let Some(r) = out.iter().find(|r| r.net == classful && r.code != 'L').cloned() {
                out.push(RouteEntry { net: Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0), ..r });
                break;
            }
        }
    }
    // Stable: the paths of one destination keep the order the protocol gave them.
    out.sort_by_key(|r| (r.net.addr, r.net.prefix, r.code));
    out
}

/// The prefix length of an address's class (A, B or C).
fn classful_prefix(a: Ipv4Addr) -> u8 {
    match a.octets().first().copied().unwrap_or(0) {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    }
}

fn routing_table_static(t: &Topology, d: &Device) -> Vec<RouteEntry> {
    let ifs = up_ifaces(t, d);
    let mut out = Vec::new();
    for i in &ifs {
        // A virtual access that borrows the address of another interface adds no second row for it.
        if i.name.starts_with("Virtual-Access") && out.iter().any(|r: &RouteEntry| r.net == i.net.network()) {
            continue;
        }
        out.push(RouteEntry { code: 'C', net: i.net.network(), via: None, iface: Some(i.name.clone()), distance: 0, metric: 0, tag: 0 });
        if i.net.prefix < 32 {
            out.push(RouteEntry {
                code: 'L',
                net: Ipv4Net::new(i.net.addr, 32),
                via: None,
                iface: Some(i.name.clone()),
                distance: 0,
                metric: 0,
                tag: 0,
            });
        }
    }
    // PPPoE: a host route for each address a session holds.
    for (net, name) in pppoe::host_routes(t, d, &ifs) {
        out.push(RouteEntry { code: 'C', net, via: None, iface: Some(name), distance: 0, metric: 0, tag: 0 });
    }
    if d.routes_ip() {
        for (i, p) in d.ports.iter().enumerate() {
            if let Some(gw) = p.dhcp_router
                && ifs.iter().any(|x| x.port == i && x.net.contains(gw))
            {
                out.push(RouteEntry {
                    code: 'S',
                    net: Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0),
                    via: Some(gw),
                    iface: None,
                    distance: 254,
                    metric: 0,
                    tag: 0,
                });
            }
        }
    }
    if d.routes_ip() {
        for r in &d.routes {
            if !track::route_usable(t, d, r) {
                continue;
            }
            let permanent = d.track.is_permanent(&r.net, &r.via);
            match &r.via {
                NextHop::Address(a) => {
                    if permanent || ifs.iter().any(|i| i.net.contains(*a)) {
                        out.push(RouteEntry {
                            code: 'S',
                            net: r.net,
                            via: Some(*a),
                            iface: None,
                            distance: r.distance.unwrap_or(1),
                            metric: 0,
                            tag: r.tag,
                        });
                    }
                }
                NextHop::Interface(n) => {
                    let name = find_iface(&ifs, n).map(|i| i.name.clone()).or_else(|| permanent.then(|| n.clone()));
                    if let Some(name) = name {
                        out.push(RouteEntry {
                            code: 'S',
                            net: r.net,
                            via: None,
                            iface: Some(name),
                            distance: r.distance.unwrap_or(1),
                            metric: 0,
                            tag: r.tag,
                        });
                    }
                }
            }
        }
    }
    out.sort_by_key(|r| (r.net.addr, r.net.prefix, r.code));
    out
}

fn find_iface<'a>(ifs: &'a [L3If], name: &str) -> Option<&'a L3If> {
    if let Some(n) = netlabcraft_model::pppoe::dialer_number(name) {
        let want = format!("Dialer{n}");
        return ifs.iter().find(|i| i.name == want);
    }
    if netlabcraft_model::vpn::tunnel_number(name).is_some() {
        return ifs.iter().find(|i| vpn::same_name(&i.name, name));
    }
    let n = ifname::parse(name)?;
    ifs.iter().find(|i| ifname::parse(&i.name).is_some_and(|m| m == n))
}

/// Where a datagram to `dst` leaves a device: the interface and the next hop to ARP for.
pub fn route(t: &Topology, d: &Device, dst: Ipv4Addr) -> Option<(L3If, Ipv4Addr)> {
    let st = if d.ospf.is_some() { Some(ospf::compute(t)) } else { None };
    let rp = if d.rip.is_some() { Some(rip::compute(t)) } else { None };
    let ep = if d.eigrp.is_some() { Some(eigrp::compute(t)) } else { None };
    let bp = if d.bgp.is_some() { bgp::standalone_routes(t, d) } else { Vec::new() };
    route_with(
        t,
        d,
        dst,
        flow_hash(Ipv4Addr::UNSPECIFIED, dst),
        ep.as_ref().and_then(|s| s.routes.get(&d.id)).map_or(&[][..], Vec::as_slice),
        st.as_ref().and_then(|s| s.routes.get(&d.id)).map_or(&[][..], Vec::as_slice),
        rp.as_ref().and_then(|s| s.routes.get(&d.id)).map_or(&[][..], Vec::as_slice),
        &bp,
    )
}

/// A flow's hash, for choosing among equal paths: the same source and destination always take
/// the same path.
pub fn flow_hash(src: Ipv4Addr, dst: Ipv4Addr) -> u32 {
    // FNV-1a over both addresses.
    let mut h: u32 = 0x811c_9dc5;
    for b in src.octets().into_iter().chain(dst.octets()) {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h ^ (h >> 16)
}

/// Picks one of several paths to the same destination for a flow, each path weighted (traffic
/// share): the paths are `(weight, item)` in a fixed order.
fn pick_path<T: Clone>(paths: &[(u32, T)], flow: u32) -> Option<T> {
    let total: u64 = paths.iter().map(|(w, _)| u64::from((*w).max(1))).sum();
    if total == 0 {
        return None;
    }
    let mut at = u64::from(flow) % total;
    for (w, p) in paths {
        let w = u64::from((*w).max(1));
        if at < w {
            return Some(p.clone());
        }
        at -= w;
    }
    paths.last().map(|(_, p)| p.clone())
}

/// The default gateway a host uses out of an interface: the one the central office named on a
/// cellular port, else its own.
pub(crate) fn host_gateway(d: &Device, i: &L3If) -> Option<Ipv4Addr> {
    match d.ports.get(i.port) {
        Some(p) if ifname::is_cellular(&p.name) => p.dhcp_router,
        _ => d.gateway,
    }
}

/// [`route`] with the routing protocols' routes for this device given (at equal prefix length
/// connected beats static beats EIGRP beats OSPF beats RIP, as their administrative distances say).
/// Among several paths to the most specific destination, `flow` picks one.
#[allow(clippy::too_many_arguments)]
pub fn route_with(
    t: &Topology,
    d: &Device,
    dst: Ipv4Addr,
    flow: u32,
    eigrp_routes: &[eigrp::EigrpRoute],
    ospf_routes: &[ospf::OspfRoute],
    rip_routes: &[rip::RipRoute],
    bgp_routes: &[bgp::BgpRoute],
) -> Option<(L3If, Ipv4Addr)> {
    let found = route_core(t, d, dst, flow, eigrp_routes, ospf_routes, rip_routes, bgp_routes);
    if found.is_some() || d.default_networks.is_empty() {
        return found;
    }
    // `ip default-network`: with no route at all, a route to a candidate network is the way out.
    d.default_networks.iter().find_map(|dn| {
        route_core(t, d, *dn, flow, eigrp_routes, ospf_routes, rip_routes, bgp_routes).map(|(i, nh)| (i, if nh == *dn { dst } else { nh }))
    })
}

#[allow(clippy::too_many_arguments)]
fn route_core(
    t: &Topology,
    d: &Device,
    dst: Ipv4Addr,
    flow: u32,
    eigrp_routes: &[eigrp::EigrpRoute],
    ospf_routes: &[ospf::OspfRoute],
    rip_routes: &[rip::RipRoute],
    bgp_routes: &[bgp::BgpRoute],
) -> Option<(L3If, Ipv4Addr)> {
    let ifs = up_ifaces(t, d);
    if d.kind.is_host() {
        let i = ifs.into_iter().next()?;
        if i.net.contains(dst) || dst == Ipv4Addr::BROADCAST {
            return Some((i, dst));
        }
        let gw = host_gateway(d, &i).filter(|g| i.net.contains(*g))?;
        return Some((i, gw));
    }
    if d.kind == DeviceKind::Switch && !d.ip_routing {
        // A switch doesn't route: connected VLAN interfaces, else its default gateway.
        if let Some(i) = ifs.iter().filter(|i| i.net.contains(dst)).max_by_key(|i| i.net.prefix) {
            return Some((i.clone(), dst));
        }
        let gw = d.gateway?;
        let i = ifs.into_iter().find(|i| i.net.contains(gw))?;
        return Some((i, gw));
    }
    if d.kind == DeviceKind::Hub {
        return None;
    }
    // The longest prefix wins; at equal length, the lowest administrative distance.
    let mut best: Option<(u8, u8, L3If, Ipv4Addr)> = None;
    let mut consider_ad = |prefix: u8, ad: u8, i: &L3If, nh: Ipv4Addr| {
        if best.as_ref().is_none_or(|(p, a, _, _)| prefix > *p || (prefix == *p && ad < *a)) {
            best = Some((prefix, ad, i.clone(), nh));
        }
    };
    for i in &ifs {
        if i.net.contains(dst) {
            consider_ad(i.net.prefix, 0, i, dst);
        }
    }
    // PPPoE: the addresses of the sessions are host routes out of their interfaces.
    for (net, name) in pppoe::host_routes(t, d, &ifs) {
        if net.contains(dst)
            && let Some(i) = ifs.iter().find(|i| i.name == name)
        {
            consider_ad(net.prefix, 0, i, dst);
        }
    }
    for r in &d.routes {
        if !r.net.contains(dst) || !track::route_usable(t, d, r) {
            continue;
        }
        match &r.via {
            NextHop::Address(a) => {
                if let Some(i) = ifs.iter().filter(|i| i.net.contains(*a)).max_by_key(|i| i.net.prefix) {
                    consider_ad(r.net.prefix, r.distance.unwrap_or(1), i, *a);
                }
            }
            NextHop::Interface(n) => {
                if let Some(i) = find_iface(&ifs, n) {
                    consider_ad(r.net.prefix, r.distance.unwrap_or(1), i, dst);
                }
            }
        }
    }
    // EIGRP before OSPF: at equal prefix length the first one considered wins (distance 90).
    // Several paths to the same destination share the traffic, flow by flow: EIGRP's in
    // proportion to their metrics (unequal-cost with `variance`), OSPF's equally.
    let mut nets: Vec<Ipv4Net> = eigrp_routes.iter().filter(|r| r.net.contains(dst)).map(|r| r.net).collect();
    nets.dedup();
    for net in nets {
        let paths: Vec<&eigrp::EigrpRoute> = eigrp_routes.iter().filter(|r| r.net == net).collect();
        let worst = paths.iter().map(|r| r.metric).max().unwrap_or(1).max(1);
        let usable: Vec<(u32, (L3If, Ipv4Addr))> =
            paths.iter().filter_map(|r| ifs.iter().find(|i| i.name == r.iface).map(|i| (worst / r.metric.max(1), (i.clone(), r.via)))).collect();
        if let Some((i, nh)) = pick_path(&usable, flow) {
            consider_ad(net.prefix, paths.first().map_or(eigrp::DISTANCE, |r| r.distance()), &i, nh);
        }
    }
    let mut nets: Vec<Ipv4Net> = ospf_routes.iter().filter(|r| r.net.contains(dst)).map(|r| r.net).collect();
    nets.dedup();
    for net in nets {
        let usable: Vec<(u32, (L3If, Ipv4Addr))> = ospf_routes
            .iter()
            .filter(|r| r.net == net)
            .filter_map(|r| ifs.iter().find(|i| i.name == r.iface).map(|i| (1, (i.clone(), r.via))))
            .collect();
        if let Some((i, nh)) = pick_path(&usable, flow) {
            consider_ad(net.prefix, 110, &i, nh);
        }
    }
    // RIP last: at equal prefix length the others win (administrative distance 120).
    for r in rip_routes.iter().filter(|r| r.net.contains(dst)) {
        if let Some(i) = ifs.iter().find(|i| i.name == r.iface) {
            consider_ad(r.net.prefix, 120, i, r.via);
        }
    }
    // BGP: external paths (distance 20) beat the other protocols, internal ones (200) lose to them.
    // Equal external paths (`maximum-paths`) share the traffic flow by flow.
    let mut nets: Vec<Ipv4Net> = bgp_routes.iter().filter(|r| r.iface != eigrp::NULL0 && r.net.contains(dst)).map(|r| r.net).collect();
    nets.dedup();
    for net in nets {
        let rows: Vec<&bgp::BgpRoute> = bgp_routes.iter().filter(|r| r.net == net).collect();
        let ad = rows.iter().map(|r| r.distance).min().unwrap_or(bgp::DISTANCE_EBGP);
        let usable: Vec<(u32, (L3If, Ipv4Addr))> =
            rows.iter().filter_map(|r| ifs.iter().find(|i| i.name == r.iface).map(|i| (1, (i.clone(), r.via)))).collect();
        if let Some((i, nh)) = pick_path(&usable, flow) {
            consider_ad(net.prefix, ad, &i, nh);
        }
    }
    // A default from a DHCP lease (distance 254): considered last, so any other route to the
    // same length wins.
    for (i, p) in d.ports.iter().enumerate() {
        if let Some(gw) = p.dhcp_router
            && let Some(ifc) = ifs.iter().find(|x| x.port == i && x.net.contains(gw))
        {
            consider_ad(0, 254, ifc, gw);
        }
    }
    // An EIGRP summary's or a BGP aggregate's route to Null0 discards what nothing more specific takes.
    let discard = eigrp_routes
        .iter()
        .filter(|r| r.iface == eigrp::NULL0 && r.net.contains(dst))
        .map(|r| r.net.prefix)
        .chain(bgp_routes.iter().filter(|r| r.iface == eigrp::NULL0 && r.net.contains(dst)).map(|r| r.net.prefix))
        .max();
    if let (Some(p), Some((bp, ..))) = (discard, &best)
        && p > *bp
    {
        return None;
    }
    // Without `ip classless`, a default route does not carry traffic for a classful network of
    // which the router knows some subnet: the unknown subnet is unreachable.
    if let Some((0, ..)) = &best
        && d.knobs.is_off("ip classless")
    {
        let major = classful_net(dst);
        let known = ifs
            .iter()
            .map(|i| i.net)
            .chain(d.routes.iter().map(|r| r.net))
            .chain(eigrp_routes.iter().map(|r| r.net))
            .chain(ospf_routes.iter().map(|r| r.net))
            .chain(rip_routes.iter().map(|r| r.net))
            .chain(bgp_routes.iter().map(|r| r.net));
        if known.into_iter().any(|n| n.prefix > 0 && major.contains(n.addr)) {
            return None;
        }
    }
    best.map(|(_, _, i, nh)| (i, nh))
}

/// The classful network (A, B or C) an address falls in.
fn classful_net(a: Ipv4Addr) -> Ipv4Net {
    let first = a.octets().first().copied().unwrap_or(0);
    let prefix = if first < 128 {
        8
    } else if first < 192 {
        16
    } else {
        24
    };
    Ipv4Net::new(a, prefix).network()
}

impl DevState {
    /// The leases of a VRF's pools, or of the global table's.
    pub fn leases_in(&self, vrf: Option<&str>) -> Option<&BTreeMap<Ipv4Addr, Lease>> {
        match vrf {
            None => Some(&self.leases),
            Some(v) => self.vrf_leases.get(v),
        }
    }

    pub(crate) fn leases_mut(&mut self, vrf: Option<&str>) -> &mut BTreeMap<Ipv4Addr, Lease> {
        match vrf {
            None => &mut self.leases,
            Some(v) => self.vrf_leases.entry(v.to_string()).or_default(),
        }
    }

    /// Every lease, with the VRF of the pool that gave it (`None`: the global table).
    pub fn all_leases(&self) -> Vec<(Option<&str>, Ipv4Addr, &Lease)> {
        let global = self.leases.iter().map(|(a, l)| (None, *a, l));
        let scoped = self.vrf_leases.iter().flat_map(|(v, t)| t.iter().map(move |(a, l)| (Some(v.as_str()), *a, l)));
        global.chain(scoped).collect()
    }

    /// The (address, client) pairs leased by the pools of the tables other than `vrf`'s: they are
    /// held in another VRF, so they are not in use in this one.
    pub(crate) fn leased_elsewhere(&self, vrf: Option<&str>) -> Vec<(Ipv4Addr, MacAddr)> {
        self.all_leases().into_iter().filter(|(v, _, _)| *v != vrf).map(|(_, a, l)| (a, l.mac)).collect()
    }

    /// The ARP table of a VRF, or the global one.
    pub(crate) fn arp_mut(&mut self, vrf: Option<&str>) -> &mut BTreeMap<Ipv4Addr, ArpEntry> {
        match vrf {
            None => &mut self.arp,
            Some(v) => self.vrf_arp.entry(v.to_string()).or_default(),
        }
    }

    /// When each address was last asked for, in a VRF or in the global table.
    pub(crate) fn asked_mut(&mut self, vrf: Option<&str>) -> &mut BTreeMap<Ipv4Addr, u64> {
        match vrf {
            None => &mut self.arp_asked,
            Some(v) => self.vrf_arp_asked.entry(v.to_string()).or_default(),
        }
    }
}

/// A learned ARP binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub mac: MacAddr,
    pub learned_us: u64,
    /// The interface it was learned on.
    pub iface: String,
}

/// A learned MAC-table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacEntry {
    pub port: usize,
    pub learned_us: u64,
}

#[derive(Debug, Clone)]
struct Pending {
    next_hop: Ipv4Addr,
    iface: L3If,
    datagram: Vec<u8>,
    since: u64,
}

/// What came back for one of our echo requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpKind {
    Reply,
    TimeExceeded,
    Unreachable(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IcmpEvent {
    at: u64,
    from: Ipv4Addr,
    id: u16,
    seq: u16,
    kind: IcmpKind,
}

/// An address a DHCP server handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub mac: MacAddr,
    pub pool: String,
    pub since_us: u64,
}

/// What a DHCP client obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpResult {
    pub address: Ipv4Net,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub server: Option<Ipv4Addr>,
    /// Option 150: where an IP phone registers.
    pub tftp: Option<Ipv4Addr>,
    /// Option 15: the domain name.
    pub domain: Option<String>,
    /// Option 51: the lease time in seconds (`u32::MAX`: infinite).
    pub lease_secs: Option<u32>,
}

/// One NAT translation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatEntry {
    /// IPv4 protocol number (1 ICMP, 17 UDP).
    pub protocol: u8,
    pub inside_local: Ipv4Addr,
    /// ICMP identifier or UDP port, when translated per flow (PAT).
    pub local_id: Option<u16>,
    pub inside_global: Ipv4Addr,
    pub global_id: Option<u16>,
    pub outside: Ipv4Addr,
    /// From an `ip nat inside source static` line.
    pub fixed: bool,
    /// Simulated time (microseconds) the translation was made, and last used.
    pub created_us: u64,
    pub last_us: u64,
    /// Packets translated through it, in both directions.
    pub uses: u64,
    /// The VRF of the inside host (`None`: the global table); the same inside address in two VRFs is two hosts.
    pub vrf: Option<String>,
}

impl NatEntry {
    /// Microseconds a dynamic translation survives without traffic (`None`: it never ages out).
    pub fn lifetime_us(&self, d: &Device) -> Option<u64> {
        (!self.fixed).then(|| u64::from(d.nat.timeouts.secs(self.protocol, self.local_id.is_some())).saturating_mul(1_000_000))
    }

    /// Whether the translation is still there at `now`: static ones always, dynamic ones until their timeout runs out.
    pub fn alive(&self, d: &Device, now: u64) -> bool {
        self.lifetime_us(d).is_none_or(|life| now.saturating_sub(self.last_us) < life)
    }
}

const MAX_NAT_ENTRIES: usize = 4_096;

/// Addresses a pool may scan for a free one.
const MAX_POOL_SCAN: u32 = 65_536;

/// A device's dynamic state.
#[derive(Debug, Clone, Default)]
pub struct DevState {
    pub arp: BTreeMap<Ipv4Addr, ArpEntry>,
    /// The ARP table of each VRF (an address in one VRF is not the same host as the same address
    /// in another).
    pub vrf_arp: BTreeMap<String, BTreeMap<Ipv4Addr, ArpEntry>>,
    vrf_arp_asked: BTreeMap<String, BTreeMap<Ipv4Addr, u64>>,
    /// Keyed by (VLAN, MAC).
    pub macs: BTreeMap<(u16, MacAddr), MacEntry>,
    /// DHCP servers: addresses handed out by the pools of the global table.
    pub leases: BTreeMap<Ipv4Addr, Lease>,
    /// DHCP servers: the addresses the pools of each VRF handed out (two VRFs may use the same
    /// addresses).
    pub vrf_leases: BTreeMap<String, BTreeMap<Ipv4Addr, Lease>>,
    /// Access-list matches: (list, entry index or `usize::MAX` for the implicit deny) → count.
    /// How often each access-list line matched, by list name and the line's sequence number
    /// (`usize::MAX`: the implicit deny). Firewall rules count under their position.
    pub acl_hits: BTreeMap<(String, usize), u64>,
    /// Policy-based routing: packets and bytes each route-map clause took, by map and sequence.
    pub pbr_hits: BTreeMap<(String, u32), (u64, u64)>,
    /// NAT translations in use.
    pub nat: Vec<NatEntry>,
    /// Port security: addresses learned per port (not sticky), and violations counted.
    pub secure: BTreeMap<usize, Vec<MacAddr>>,
    pub violations: BTreeMap<usize, u64>,
    dhcp_xid: Option<u32>,
    /// The port a router's DHCP client is asking on.
    dhcp_port: Option<usize>,
    dhcp_inbox: Vec<Dhcp>,
    /// A DNS question in flight: (local port, id), and its answer.
    dns_wait: Option<(u16, u16)>,
    dns_answer: Option<dns::Dns>,
    /// TCP segments for a client connection in flight: (local port, remote port).
    /// Connections this device is a client of: (local port, remote port).
    tcp_wait: Vec<(u16, u16)>,
    tcp_inbox: Vec<tcp::Tcp>,
    pending: Vec<Pending>,
    arp_asked: BTreeMap<Ipv4Addr, u64>,
    icmp: Vec<IcmpEvent>,
    /// IPv6 neighbour cache (the ARP table's counterpart).
    pub nd: BTreeMap<std::net::Ipv6Addr, ArpEntry>,
    nd_asked: BTreeMap<std::net::Ipv6Addr, u64>,
    pending6: Vec<v6::Pending6>,
    icmp6: Vec<v6::Icmp6Event>,
    /// `clock set`: Unix seconds at simulated time zero, when someone set the clock.
    clock_base: Option<i64>,
    /// When the last destination-unreachable message went out (`ip icmp rate-limit unreachable`).
    last_unreachable_us: Option<u64>,
    /// Messages numbered so far (`service sequence-numbers`).
    log_seq: u64,
    /// The second `logging rate-limit` is counting in, and the messages let through in it.
    log_rate: (u64, u32),
    /// Messages `logging rate-limit` held back.
    pub log_held_back: u64,
    /// The logging buffer (`show logging`): (simulated µs, message).
    pub log: VecDeque<(u64, String)>,
    /// Messages waiting to be printed on the device's console.
    console: Vec<String>,
    /// The `debug` flags that are on (see [`debug`]).
    pub debug: std::collections::BTreeSet<DebugKind>,
    /// `debug ip packet ACL`: only packets this access list permits are reported.
    pub debug_packet_acl: Option<String>,
    /// Messages waiting for the terminal-monitor sessions of this device.
    monitor: Vec<String>,
    /// How many times SPF ran here (its database changed), when it last ran (simulated µs) and
    /// the hold interval now in force (ms; see `timers throttle spf`).
    pub spf_runs: u32,
    pub spf_last_us: Option<u64>,
    pub spf_hold_ms: u32,
    /// What each watched debug topic found at the last look (see `debug_watch.rs`).
    debug_prev: BTreeMap<DebugKind, BTreeMap<String, String>>,
    /// When a periodic debug topic last reported.
    debug_tick: BTreeMap<DebugKind, u64>,
    /// The highest message-digest sequence number heard from each sender, by (port, sender
    /// address, key id): a packet below it is a replay.
    ospf_seq: BTreeMap<(String, Ipv4Addr, u8), u32>,
    /// OSPF packets thrown away as replays.
    pub ospf_replays: u32,
    /// Log lines waiting to go to syslog servers.
    syslog_out: Vec<String>,
    /// Syslog servers: messages received (µs, sender, text).
    pub syslog: VecDeque<(u64, Ipv4Addr, String)>,
    /// NTP: the server that last set this device's clock.
    pub ntp_synced: Option<Ipv4Addr>,
    /// TFTP client: the local port of the transfer in flight, and what came back.
    tftp_port: Option<u16>,
    tftp_inbox: Vec<netlabcraft_wire::mgmt::Tftp>,
    /// A RADIUS client waiting on this port, and the answers that came.
    radius_port: Option<u16>,
    /// Failed remote logins (simulated µs), for `login block-for`, and when the block ends.
    login_failures: Vec<u64>,
    login_blocked_until: u64,
    radius_inbox: Vec<netlabcraft_wire::radius::Radius>,
    /// An SNMP manager waiting on this port, and the answers that came.
    snmp_port: Option<u16>,
    snmp_inbox: Vec<Vec<u8>>,
    /// SNMP agents: notifications waiting to go to the trap hosts, and how many went.
    pub(crate) trap_out: Vec<snmp::TrapEvent>,
    pub traps_sent: u32,
    /// Routers: the NetFlow cache and export counters; end devices: what the Netflow Collector received.
    pub nf: netflow::FlowCache,
    pub nf_in: netflow::Collector,
    /// Hosts: SNMP traps received (newest last).
    pub traps: VecDeque<snmp::ReceivedTrap>,
    /// FTP server connections.
    pub(crate) ftp: ftp::ServerState,
    /// SMTP and POP3 server connections.
    pub(crate) mail: email::ServerState,
    /// TFTP server: files being read, by (client, port).
    tftp_tx: BTreeMap<(Ipv4Addr, u16), Vec<u8>>,
    /// Hosts: the last router advertisement heard (router's address, prefixes).
    ra: Option<(std::net::Ipv6Addr, Vec<netlabcraft_wire::ipv6::PrefixInfo>, u8)>,
    /// Hosts: DHCPv6 messages for a client exchange in flight.
    dhcp6_inbox: Vec<netlabcraft_wire::dhcp6::Dhcp6>,
    /// Routers: DHCPv6 addresses handed out (address → client MAC, pool).
    pub dhcp6_leases: BTreeMap<std::net::Ipv6Addr, (MacAddr, String)>,
    /// Routers: IPsec security associations, by peer address.
    pub ipsec: BTreeMap<Ipv4Addr, vpn::IpsecSa>,
    /// A router that runs a certificate authority: the requests it has received.
    pub pki_book: pki::CaBook,
    /// A PC's remote-access VPN session with its concentrator.
    pub(crate) ra_client: Option<ravpn::RaSa>,
    /// A router's remote-access VPN clients, by the client's outer address.
    pub(crate) ra_sessions: BTreeMap<Ipv4Addr, ravpn::RaSa>,
    /// The local port a VPN Client waits on, and the answers that came.
    ra_port: Option<u16>,
    ra_inbox: Vec<Vec<u8>>,
    /// Path MTUs learnt from "fragmentation needed" (RFC 1191), and the TCP state PMTUD needs.
    pub(crate) pmtu: mtu::Pmtu,
    /// Routers and multilayer switches: QoS class counters and policer buckets.
    pub(crate) qos: qos::QosCounters,
    /// Output queuing: when each interface's queues last drained (simulated µs).
    pub(crate) qos_drained: BTreeMap<String, u64>,
    /// Switches with `mls qos`: frames per port whose DS field was kept or rewritten.
    pub mls_qos: BTreeMap<usize, qos::MlsCounts>,
    /// The firewall appliance: connections and translations.
    pub fw: firewall::FwState,
    /// Routers: DHCP server message counts and address conflicts.
    pub dhcp_srv: dhcpsrv::ServerStats,
    /// NAT: packets that found a translation already there, and packets that needed a new one
    /// (`show ip nat statistics`).
    pub nat_hits: u64,
    pub nat_misses: u64,
    /// IPv4 packets counted by what happened to them (`show ip traffic`).
    pub ip_traffic: BTreeMap<&'static str, u64>,
    /// TCP connections set up to or from this device, newest last.
    pub tcp_recent: VecDeque<TcpRecord>,
    /// Routers: zone firewall and classic inspection sessions.
    pub zfw: zfw::ZfwState,
    /// IPv4 fragments waiting for the rest of their datagram.
    pub(crate) reasm: netlabcraft_wire::ipfrag::Reassembly,
    /// PPPoE: a dialer's inbox while it waits, and a concentrator's negotiations.
    pub(crate) pppoe: pppoe::State,
    /// Switches: the 802.1X login of each controlled port.
    pub(crate) dot1x: BTreeMap<usize, dot1x::PortAuth>,
    /// AAA servers: the accounting records received, newest last.
    pub(crate) acct: VecDeque<aaa::AcctRecord>,
    /// Devices: how many accounting records they sent and had acknowledged.
    pub(crate) acct_stats: aaa::AcctStats,
    /// Hosts: the 802.1X supplicant of each wired port.
    pub(crate) supp: BTreeMap<usize, dot1x::Supp>,
}

/// One frame delivered across a cable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    pub id: u64,
    pub at_us: u64,
    pub from: End,
    pub to: End,
    pub frame: Vec<u8>,
    pub protocol: Protocol,
    pub summary: String,
    /// Why the receiver discarded it, if it did.
    pub dropped: Option<String>,
    /// The IEEE 802.11 frame, when this hop crossed the air. `frame` then holds the Ethernet II
    /// frame it stands for (data, EAPOL), or nothing for management frames, which have none:
    /// a pcap file has one link type, so the Ethernet capture keeps every data hop and
    /// [`Sim::pcap_wlan`] gives the air hops as 802.11.
    pub air: Option<Vec<u8>>,
    /// What the receiver decided about it (see [`explain`]), at most [`explain::MAX_STEPS`].
    pub explain: Vec<explain::Step>,
    /// The event whose handling sent this frame (none: the device raised it itself).
    pub cause: Option<u64>,
    /// What the sender decided before putting the frame on the wire, when it raised the packet
    /// itself (its routing lookup, ARP); see [`simmode`].
    pub origin: Vec<explain::Step>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Queued {
    at: u64,
    seq: u64,
    from: End,
    to: End,
    frame: Vec<u8>,
    /// Switches crossed so far (simulator bookkeeping, not on the wire).
    hops: u8,
    /// The event being handled when it was sent.
    cause: Option<u64>,
}

impl Ord for Queued {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.at, self.seq).cmp(&(o.at, o.seq))
    }
}

impl PartialOrd for Queued {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

/// Options of a ping.
#[derive(Debug, Clone, Copy)]
pub struct PingOptions {
    pub count: u16,
    pub timeout_us: u64,
    /// ICMP data bytes.
    pub size: usize,
    /// `None`: the device's default (128 on hosts, 255 on routers).
    pub ttl: Option<u8>,
    /// The source address (`ping … source`); `None`: the outgoing interface's.
    pub source: Option<Ipv4Addr>,
    /// Set "don't fragment" (`ping -f`, `df-bit`); echo requests may be fragmented otherwise.
    pub df: bool,
}

impl Default for PingOptions {
    fn default() -> Self {
        PingOptions { count: 5, timeout_us: 2_000_000, size: 72, ttl: None, source: None, df: false }
    }
}

/// A TCP connection this device took part in, for `netstat` and `show tcp brief`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRecord {
    pub local: (Ipv4Addr, u16),
    pub remote: (Ipv4Addr, u16),
    /// Simulated µs when it was set up.
    pub since_us: u64,
}

/// Most TCP connections remembered per device.
pub const MAX_TCP_RECORDS: usize = 32;

/// The outcome of one echo request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Reply { from: IpAddr, rtt_us: u64 },
    TtlExceeded { from: IpAddr, rtt_us: u64 },
    Unreachable { from: IpAddr, code: u8 },
    Timeout,
}

impl Probe {
    /// The one-character mark a ping line shows: `!` reply, `.` timeout, `U` unreachable,
    /// `T` TTL exceeded.
    pub fn mark(self) -> char {
        match self {
            Probe::Reply { .. } => '!',
            Probe::TtlExceeded { .. } => 'T',
            Probe::Unreachable { code: netlabcraft_wire::ipfrag::UNREACH_FRAG_NEEDED, .. } => 'M',
            Probe::Unreachable { .. } => 'U',
            Probe::Timeout => '.',
        }
    }
}

/// One traceroute hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub ttl: u8,
    pub probes: Vec<Probe>,
}

/// The simulator.
#[derive(Debug, Clone, Default)]
pub struct Sim {
    now: u64,
    /// Reloads that were asked for (`reload in|at`): the simulated time each device restarts at,
    /// and the reason typed.
    reloads: BTreeMap<DeviceId, (u64, String)>,
    /// When each device last started (simulated µs) and why; a device never restarted is absent
    /// (it started with the simulation).
    boots: BTreeMap<DeviceId, (u64, String)>,
    /// The reason of a scheduled reload that came due, until `reset_device` takes it.
    due_reasons: BTreeMap<DeviceId, String>,
    seq: u64,
    queue: BinaryHeap<Reverse<Queued>>,
    state: BTreeMap<DeviceId, DevState>,
    trace: VecDeque<TraceEvent>,
    next_event: u64,
    next_ip_id: u16,
    next_echo_id: u16,
    storm: bool,
    /// Spanning trees per VLAN, for the topology with this fingerprint.
    stp_for: u64,
    stp: BTreeMap<u16, stp::VlanTree>,
    /// Trees from before the last topology change, to see which ports started forwarding.
    stp_prev: BTreeMap<u16, stp::VlanTree>,
    /// Ports that started forwarding at this time (µs) and spend 30 s listening and learning.
    stp_since: BTreeMap<(u16, DeviceId, usize), u64>,
    /// Rapid spanning tree: designated ports that just came up on a point-to-point link to
    /// another rapid switch, (VLAN, switch, port), whose proposal and agreement are still to go
    /// on the wire.
    rstp_handshakes: Vec<(u16, DeviceId, usize)>,
    /// EtherChannel bundles per switch, for the same topology as `stp`.
    chmaps: BTreeMap<DeviceId, channel::PortMap>,
    /// OSPF's routes, for the topology with this fingerprint.
    ospf_for: u64,
    ospf: Option<ospf::OspfState>,
    /// The sequence numbers and ages of OSPF's LSAs.
    lsa_stamps: ospf_lsdb::Stamps,
    /// What each router's database held when SPF last ran for it.
    ospf_db_hash: BTreeMap<DeviceId, u64>,
    ospf6_for: u64,
    ospf6: Option<ospf6::Ospf6State>,
    eigrp6_for: u64,
    eigrp6: Option<eigrp6::Eigrp6State>,
    /// EIGRP for IPv6 neighbours no longer heard, kept until their hold time runs out.
    eigrp6_held: Vec<eigrp6::Held>,
    rip_for: u64,
    rip: Option<rip::RipState>,
    /// RIP neighbours no longer heard, kept until their invalid time; routes possibly down.
    rip_held: Vec<rip::Held>,
    rip_down: Vec<rip::RipDown>,
    rip6_for: u64,
    rip6: Option<rip6::Rip6State>,
    /// RIPng neighbours no longer heard, kept until their invalid time; routes possibly down.
    rip6_held: Vec<rip6::Held6>,
    rip6_down: Vec<rip6::Rip6Down>,
    eigrp_for: u64,
    eigrp: Option<eigrp::EigrpState>,
    /// EIGRP neighbours no longer heard, kept until their hold time runs out.
    eigrp_held: Vec<eigrp::Held>,
    /// CDP entries by (receiving device, port): what each port last heard and until when (µs) it keeps it.
    cdp_seen: BTreeMap<(DeviceId, usize), cdp::Seen>,
    /// The last EIGRP sequence number each router used.
    eigrp_seqs: BTreeMap<DeviceId, u32>,
    /// BGP: sessions, paths and the messages they carried.
    bgp: bgp::Runtime,
    /// The flags of the last router advertisement a host autoconfigured from.
    last_ra_flags: u8,
    /// Control frames (BPDUs, hellos, updates) are queued up to this time.
    ctl_until: u64,
    /// OSPF's neighbour state machines, databases and flooding on the wire.
    ospf_rt: ospf_flood::Runtime,
    /// Server files FTP changed, for the lab to apply (see [`Sim::take_ftp_changes`]).
    ftp_changes: Vec<(DeviceId, String, Option<String>)>,
    /// FTP data connections: (server, data port) → the client's port.
    ftp_data_peer: BTreeMap<(DeviceId, u16), u16>,
    /// Mailbox changes mail servers made, for the lab to apply.
    mail_changes: Vec<(DeviceId, email::MailChange)>,
    /// SNMP sets agents accepted: (device, object name, value), for the lab to apply.
    snmp_changes: Vec<(DeviceId, &'static str, String)>,
    /// SNMPv3 localized keys: (hash, password, engine ID) → key.
    snmp_keys: BTreeMap<(u8, String, Vec<u8>), Vec<u8>>,
    /// Messages SMTP servers took for other domains: (server, message), to relay.
    mail_relay: Vec<(DeviceId, netlabcraft_model::services::Mail)>,
    /// Locally raised packets wait for ARP instead of being dropped (see `transmit`).
    hold_for_arp: bool,
    hsrp_for: u64,
    hsrp: Option<BTreeMap<DeviceId, Vec<hsrp::Role>>>,
    /// Who was active in each HSRP group at the last election (for preemption).
    hsrp_actives: hsrp::Actives,
    fhrp_for: u64,
    fhrp: Option<fhrp::FhrpRoles>,
    /// Who held each VRRP and GLBP role at the last election.
    fhrp_held: fhrp::Held,
    /// VRRP groups waiting out a master down interval, and who acts as each group's master.
    vrrp_waits: Vec<fhrp::VrrpWait>,
    /// The VRRPv3 IPv6 groups whose master has announced itself with a router advertisement.
    vrrp6_ra: std::collections::BTreeSet<(DeviceId, String, u8)>,
    vrrp_acting: BTreeMap<String, fhrp::Acting>,
    /// GLBP round-robin: the forwarder the next ARP answer names, by (gateway, group).
    glbp_next: BTreeMap<(DeviceId, u16), usize>,
    /// Reverse Telnet sessions: (router, async line 1-based) to the device whose console opened it.
    async_sessions: BTreeMap<(DeviceId, u8), DeviceId>,
    /// Last known link state of every router and switch port, for link messages.
    links_seen: BTreeMap<(DeviceId, usize), bool>,
    /// Lab changes waiting for the engine.
    events: Vec<PortEvent>,
    /// Cellular attach exchanges started (by device cellular port) and their answers.
    cell_seen: BTreeMap<End, String>,
    cell_state: BTreeMap<End, cell::CellSession>,
    /// Wi-Fi associations as the air has shown them, by host radio.
    assoc: BTreeMap<End, wlan::Assoc>,
    /// Access point radios: the packet number of the last group-addressed frame protected.
    group_pn: BTreeMap<End, u64>,
    /// Lightweight APs' joins as CAPWAP has shown them.
    joined: BTreeMap<DeviceId, wlan::Joined>,
    /// 802.1X logins waiting for a RADIUS answer, by the controller's source port.
    dot1x: BTreeMap<u16, wlan::Dot1xWait>,
    /// Wired 802.1X logins waiting for a RADIUS answer, by the switch's source port.
    dot1x_wired: BTreeMap<u16, dot1x::WiredWait>,
    /// WPA2-Personal master keys by (passphrase, SSID).
    pmks: BTreeMap<(String, String), [u8; 32]>,
    air_seq: u16,
    capwap_seq: u8,
    /// Beacons are queued up to this time.
    beacon_until: u64,
    /// Queuing delay for the frame being sent now (output QoS queues), taken by the next emit.
    tx_delay: u64,
    /// IP phones and call control (registrations, calls).
    voice: voice::VoiceState,
    /// Smart things and IoT servers.
    iot: iot::IotState,
    /// DHCP snooping bindings, ARP inspection, rate limits, errdisable timers, port counters.
    l2: l2sec::L2State,
    /// IGMP snooping: groups, member ports and ports that lead to multicast routers.
    igmp: igmp::State,
    /// Multicast routing: sources seen, counters, neighbour ages.
    pim: pim::State,
    /// Log stamps and severity filters of devices that changed them.
    log_cfg: BTreeMap<DeviceId, logcfg::LogCfg>,
    /// Decisions about the frame being received now (see [`explain`]).
    explaining: Option<Vec<explain::Step>>,
    /// The event being handled now: frames sent meanwhile were caused by it.
    cause: Option<u64>,
    /// Routers' web and NETCONF servers: connections, handlers, accepted edits.
    auto: automation::AutoState,
    /// Simulation-mode options (constant delay, capture filter) and the senders' decisions.
    mode: simmode::SimMode,
    /// Authentication servers' PEAP logins under way.
    peap_srv: peap::Sessions,
    /// PPPoE sessions the dialers heard end, for the lab to drop (see [`Sim::take_pppoe_ended`]).
    pppoe_ended: Vec<(DeviceId, u16)>,
    /// One simulation per VRF, on the lab as that VRF sees it (see `vrf.rs`).
    vrf_subs: BTreeMap<String, vrf::VrfSim>,
    /// The VRF the packet being handled belongs to (`None`: the global table).
    cur_vrf: Option<String>,
    /// The labels a VPN route chose for the datagram about to be sent: its destination and the
    /// stack to push (see `mpls.rs`).
    mpls_pending: Option<(Ipv4Addr, Vec<u32>)>,
    /// The lab the VRF simulations were last made from.
    vrf_src: Option<Topology>,
    /// Storm control: what each port took in, by kind of traffic.
    storm_win: BTreeMap<(DeviceId, usize, netlabcraft_model::l2sec::StormKind), storm::Window>,
    /// UDLD: the last probe each switch port heard, and the ports UDLD shut.
    udld_heard: BTreeMap<(DeviceId, usize), udld::Heard>,
    udld_shut: std::collections::BTreeSet<(DeviceId, usize)>,
    /// VTP: the summary each switch last advertised, to tell when its database changed.
    vtp_sent: BTreeMap<DeviceId, Vec<u8>>,
}

impl Sim {
    pub fn new() -> Sim {
        Sim::default()
    }

    /// Schedules a reload of a device after `in_us` microseconds of simulated time (replacing
    /// an earlier one).
    pub fn schedule_reload(&mut self, dev: DeviceId, in_us: u64, reason: String) {
        self.reloads.insert(dev, (self.now.saturating_add(in_us), reason));
    }

    /// Cancels a scheduled reload; whether there was one.
    pub fn cancel_reload(&mut self, dev: DeviceId) -> bool {
        self.reloads.remove(&dev).is_some()
    }

    /// The simulated time left before a scheduled reload (microseconds) and its reason.
    pub fn reload_pending(&self, dev: DeviceId) -> Option<(u64, &str)> {
        self.reloads.get(&dev).map(|(at, why)| (at.saturating_sub(self.now), why.as_str()))
    }

    /// The devices whose scheduled reload time has come; they are no longer scheduled.
    pub fn take_due_reloads(&mut self) -> Vec<DeviceId> {
        let now = self.now;
        let due: Vec<DeviceId> = self.reloads.iter().filter(|(_, (at, _))| *at <= now).map(|(d, _)| *d).collect();
        for d in &due {
            if let Some((_, why)) = self.reloads.remove(d) {
                self.due_reasons.insert(*d, why);
            }
        }
        due
    }

    /// How long the device has been running (microseconds): since it last restarted, else since
    /// the simulation began.
    pub fn uptime_us(&self, d: DeviceId) -> u64 {
        self.now.saturating_sub(self.boots.get(&d).map_or(0, |b| b.0))
    }

    /// Why the device last restarted; `None` when it has not restarted since the simulation began.
    pub fn last_reload_reason(&self, d: DeviceId) -> Option<&str> {
        self.boots.get(&d).map(|b| b.1.as_str())
    }

    /// Simulated time, in microseconds.
    pub fn now_us(&self) -> u64 {
        self.now
    }

    /// A device's clock: Unix seconds now, and whether someone set it (`clock set`). An unset
    /// clock starts at 2026-01-01 00:00:00 UTC when the simulation starts.
    pub fn clock(&self, d: DeviceId) -> (i64, bool) {
        let now = i64::try_from(self.now / 1_000_000).unwrap_or(i64::MAX);
        match self.state.get(&d).and_then(|s| s.clock_base) {
            Some(base) => (base.saturating_add(now), true),
            None => (DEFAULT_CLOCK.saturating_add(now), false),
        }
    }

    /// Adds a message to a device's logging buffer and its console, stamped with its clock.
    /// Each copy (buffer, console, syslog servers) takes the message only when its severity is
    /// within that copy's `logging` level.
    pub fn log(&mut self, d: DeviceId, msg: &str) {
        self.log_at(d, msg, logcfg::severity(msg));
    }

    /// [`Sim::log`] with the severity given (`debug` output is always 7). Each copy (buffer,
    /// console, monitor sessions, syslog servers) takes the message only when `sev` is within
    /// that copy's `logging` level, and each queue holds at most [`MAX_LOG`] messages.
    pub(crate) fn log_at(&mut self, d: DeviceId, msg: &str, sev: u8) {
        let (unix, _) = self.clock(d);
        let cfg = self.log_cfg.get(&d).copied().unwrap_or_default();
        let mut line = format!("{} {msg}", logcfg::stamp(unix, self.now, if sev == 7 { cfg.ts_debug } else { cfg.ts_log }));
        let now = self.now;
        let st = self.st(d);
        if sev <= cfg.trap && st.syslog_out.len() < MAX_LOG {
            st.syslog_out.push(msg.to_string());
        }
        // `logging rate-limit N [except LEVEL]`: no more than N messages a second reach the
        // buffer, the console and the monitor sessions, apart from the severe ones.
        if let Some((limit, except)) = cfg.rate
            && sev > except
        {
            let second = now / 1_000_000;
            if st.log_rate.0 != second {
                st.log_rate = (second, 0);
            }
            if st.log_rate.1 >= limit {
                st.log_held_back = st.log_held_back.saturating_add(1);
                return;
            }
            st.log_rate.1 += 1;
        }
        if cfg.seq {
            st.log_seq = st.log_seq.saturating_add(1);
            line = format!("#{:06} {line}", st.log_seq);
        }
        if sev <= cfg.buffered {
            if st.log.len() >= MAX_LOG {
                st.log.pop_front();
            }
            st.log.push_back((now, line.clone()));
        }
        if sev <= cfg.monitor {
            if st.monitor.len() >= MAX_LOG {
                st.monitor.remove(0);
            }
            st.monitor.push(line.clone());
        }
        if sev <= cfg.console && st.console.len() < MAX_LOG {
            st.console.push(line);
        }
    }

    /// Messages for the terminal-monitor sessions of a device since the last call.
    pub fn take_monitor(&mut self, d: DeviceId) -> Vec<String> {
        self.state.get_mut(&d).map(|s| std::mem::take(&mut s.monitor)).unwrap_or_default()
    }

    /// Messages for a device's console since the last call.
    pub fn take_console(&mut self, d: DeviceId) -> Vec<String> {
        self.state.get_mut(&d).map(|s| std::mem::take(&mut s.console)).unwrap_or_default()
    }

    /// Devices with console messages waiting.
    pub fn console_pending(&self) -> Vec<DeviceId> {
        self.state.iter().filter(|(_, s)| !s.console.is_empty() || !s.monitor.is_empty()).map(|(id, _)| *id).collect()
    }

    pub fn clear_log(&mut self, d: DeviceId) {
        if let Some(s) = self.state.get_mut(&d) {
            s.log.clear();
        }
    }

    /// Who holds line `line` (1-based) of a router's octal card with a reverse Telnet session.
    pub fn async_owner(&self, router: DeviceId, line: u8) -> Option<DeviceId> {
        self.async_sessions.get(&(router, line)).copied()
    }

    /// Takes a line for a session of `owner`; false when the line is already in use.
    pub fn async_claim(&mut self, router: DeviceId, line: u8, owner: DeviceId) -> bool {
        if self.async_sessions.contains_key(&(router, line)) || self.async_sessions.len() >= 4_096 {
            return false;
        }
        self.async_sessions.insert((router, line), owner);
        true
    }

    /// Frees a line (the session ended or `clear line` cut it).
    pub fn async_release(&mut self, router: DeviceId, line: u8) {
        self.async_sessions.remove(&(router, line));
    }

    /// The lines of a router that have a session, with the device that opened each.
    pub fn async_in_use(&self, router: DeviceId) -> Vec<(u8, DeviceId)> {
        self.async_sessions.iter().filter(|((r, _), _)| *r == router).map(|((_, l), o)| (*l, *o)).collect()
    }

    /// Whether a TCP connection to `port` of router `d` reaches a free asynchronous line that was
    /// set to take Telnet (`transport input telnet`) and has an octal cable.
    fn async_accepts(&self, t: &Topology, d: &Device, port: u16) -> bool {
        let Some((line, _)) = t.octal_at_port(d.id, port) else { return false };
        d.kind == DeviceKind::Router
            && d.access.async_transport.get(&line).is_some_and(|l| l.contains(&netlabcraft_model::RemoteProto::Telnet))
            && !self.async_sessions.contains_key(&(d.id, line))
    }

    /// Seconds left of a `login block-for` quiet period on a device (`None`: logins allowed).
    pub fn login_blocked(&self, d: DeviceId) -> Option<u64> {
        let until = self.state.get(&d)?.login_blocked_until;
        (until > self.now).then(|| (until - self.now).div_ceil(1_000_000))
    }

    /// Records a failed remote login; with `login block-for`, enough failures in the window start
    /// the quiet period. Returns its length in seconds when it starts.
    pub fn login_failed(&mut self, d: DeviceId, block: Option<(u32, u32, u32)>) -> Option<u32> {
        let now = self.now;
        let st = self.st(d);
        let (secs, attempts, within) = block?;
        let window = u64::from(within).saturating_mul(1_000_000);
        st.login_failures.retain(|t| now.saturating_sub(*t) < window);
        st.login_failures.push(now);
        if st.login_failures.len() >= attempts.max(1) as usize {
            st.login_failures.clear();
            st.login_blocked_until = now.saturating_add(u64::from(secs).saturating_mul(1_000_000));
            return Some(secs);
        }
        None
    }

    /// Logs link changes on routers and switches since the last look.
    fn note_links(&mut self, t: &Topology) {
        let mut now: Vec<((DeviceId, usize), bool)> = Vec::new();
        for d in t.devices.iter().filter(|d| matches!(d.kind, DeviceKind::Router | DeviceKind::Switch)) {
            for (i, p) in d.ports.iter().enumerate() {
                let end = End { device: d.id, port: i };
                if t.peer(end).is_some() || !p.shutdown {
                    now.push(((d.id, i), port_up(t, end)));
                }
            }
        }
        let first = self.links_seen.is_empty();
        let mut seen = BTreeMap::new();
        for (key, up) in now {
            if !first
                && let Some(before) = self.links_seen.get(&key)
                && *before != up
                && let Some(p) = t.device(key.0).and_then(|d| d.ports.get(key.1))
            {
                let msg = format!("{}: link {}", p.name, if up { "up" } else { "down" });
                self.log(key.0, &msg);
                self.queue_trap(key.0, snmp::TrapEvent::Link(key.1, up));
            }
            seen.insert(key, up);
        }
        self.links_seen = seen;
    }

    /// `clock set`: the device's clock reads `unix` now.
    pub fn set_clock(&mut self, d: DeviceId, unix: i64) {
        let now = i64::try_from(self.now / 1_000_000).unwrap_or(i64::MAX);
        self.st(d).clock_base = Some(unix.saturating_sub(now));
    }

    pub fn state(&self, d: DeviceId) -> Option<&DevState> {
        self.state.get(&d)
    }

    pub fn trace(&self) -> &VecDeque<TraceEvent> {
        &self.trace
    }

    pub fn clear_trace(&mut self) {
        self.trace.clear();
    }

    /// Whether the last run had to stop a broadcast storm.
    pub fn storm_detected(&self) -> bool {
        self.storm
    }

    /// Forgets all dynamic state and events (power-cycles the whole lab).
    pub fn reset(&mut self) {
        *self = Sim { next_event: self.next_event, mode: self.mode.options(), ..Sim::default() };
    }

    /// Forgets one device's dynamic state (it reloaded).
    pub fn reset_device(&mut self, d: DeviceId) {
        let why = self.due_reasons.remove(&d).or_else(|| self.reloads.get(&d).map(|(_, w)| w.clone()));
        let why = why.filter(|w| !w.trim().is_empty()).unwrap_or_else(|| "reload requested".to_string());
        if self.boots.len() < MAX_MAC_ENTRIES || self.boots.contains_key(&d) {
            self.boots.insert(d, (self.now, why.chars().take(80).collect()));
        }
        self.reloads.remove(&d);
        self.state.remove(&d);
        self.l2.forget(d);
        self.voice.forget(d);
        self.iot.forget(d);
        // It starts again: a coldStart trap, when traps are on.
        self.queue_trap(d, snmp::TrapEvent::ColdStart);
    }

    /// Empties a switch's MAC table.
    pub fn clear_macs(&mut self, d: DeviceId) {
        if let Some(st) = self.state.get_mut(&d) {
            st.macs.clear();
        }
    }

    /// Counts a packet in `show ip traffic`.
    fn bump(&mut self, d: DeviceId, what: &'static str) {
        let c = self.st(d).ip_traffic.entry(what).or_insert(0);
        *c = c.saturating_add(1);
    }

    /// Remembers a TCP connection for `netstat` and `show tcp brief`.
    fn note_tcp(&mut self, d: DeviceId, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) {
        let now = self.now;
        let st = self.st(d);
        if st.tcp_recent.len() >= MAX_TCP_RECORDS {
            st.tcp_recent.pop_front();
        }
        st.tcp_recent.push_back(TcpRecord { local, remote, since_us: now });
    }

    /// Forgets one ARP entry; whether there was one.
    pub fn forget_arp(&mut self, d: DeviceId, ip: Ipv4Addr) -> bool {
        self.state.get_mut(&d).is_some_and(|st| st.arp.remove(&ip).is_some())
    }

    /// Forgets one ARP entry of a VRF; whether there was one.
    pub fn forget_arp_vrf(&mut self, d: DeviceId, vrf: &str, ip: Ipv4Addr) -> bool {
        self.state.get_mut(&d).is_some_and(|st| st.arp_mut(Some(vrf)).remove(&ip).is_some())
    }

    /// Empties a device's ARP cache.
    pub fn clear_arp(&mut self, d: DeviceId) {
        if let Some(st) = self.state.get_mut(&d) {
            st.arp.clear();
            st.arp_asked.clear();
            st.vrf_arp.clear();
            st.vrf_arp_asked.clear();
        }
    }

    /// Drops state the new topology invalidates: removed devices, entries on ports that went
    /// down, and frames in flight on removed cables.
    pub fn topology_changed(&mut self, t: &Topology) {
        self.state.retain(|id, _| t.device(*id).is_some());
        self.log_cfg = t.devices.iter().map(|d| (d.id, logcfg::LogCfg::of(d))).filter(|(_, c)| *c != logcfg::LogCfg::default()).collect();
        self.note_links(t);
        self.dot1x_sync(t);
        // Ports reset by `shutdown`/`no shutdown`, or no longer secured, forget what they learned.
        for (id, st) in &mut self.state {
            if let Some(d) = t.device(*id) {
                st.secure.retain(|p, _| d.ports.get(*p).is_some_and(|x| x.port_security.is_some() && !x.err_disabled && !x.shutdown));
            }
        }
        for (id, st) in &mut self.state {
            let Some(d) = t.device(*id) else { continue };
            st.macs.retain(|_, e| port_up(t, End { device: *id, port: e.port }));
            let ifs = up_ifaces(t, d);
            st.arp.retain(|ip, e| ifs.iter().any(|i| i.name == e.iface && i.net.contains(*ip)));
            if !st.vrf_arp.is_empty() {
                let all = l3_ifaces_all(d);
                for (name, table) in &mut st.vrf_arp {
                    table.retain(|ip, e| all.iter().any(|i| i.vrf.as_deref() == Some(name.as_str()) && i.name == e.iface && i.net.contains(*ip)));
                }
                st.vrf_arp.retain(|_, table| !table.is_empty());
            }
            st.pending.retain(|p| ifs.iter().any(|i| i.name == p.iface.name));
            let ifs6 = v6::up_ifaces6(t, d);
            st.nd.retain(|_, e| ifs6.iter().any(|i| i.name == e.iface));
            st.pending6.retain(|p| ifs6.iter().any(|i| i.name == p.iface()));
        }
        let queue = std::mem::take(&mut self.queue);
        let joining = |e: End, ap: End| t.wifi_attempt(e).is_some_and(|a| a.ap == ap);
        self.queue = queue
            .into_iter()
            .filter(|Reverse(q)| t.peer(q.from) == Some(q.to) || (wlan::air_hop(t, q.from, q.to) && (joining(q.from, q.to) || joining(q.to, q.from))))
            .collect();
        self.wlan_sync(t);
        self.cell_sync(t);
        if self.eigrp.is_some() || t.devices.iter().any(|d| d.eigrp.is_some()) {
            self.eigrp_refresh(t);
        }
        self.bgp_refresh(t);
        self.vrf_sync(t);
        // VRRP's master down interval counts from the change.
        if t.devices.iter().any(|d| !d.fhrp.vrrp.is_empty()) {
            let _ = self.fhrp_roles(t);
        }
    }

    /// A capture of the event list, in pcap format.
    pub fn pcap(&self) -> Vec<u8> {
        netlabcraft_wire::pcap::write(self.trace.iter().filter(|e| !e.frame.is_empty()).map(|e| (e.at_us, e.frame.as_slice())))
    }

    fn st(&mut self, d: DeviceId) -> &mut DevState {
        self.state.entry(d).or_default()
    }

    fn emit(&mut self, t: &Topology, from: End, frame: Vec<u8>) -> bool {
        self.emit_hops(t, from, frame, 0)
    }

    fn emit_hops(&mut self, t: &Topology, from: End, frame: Vec<u8>, hops: u8) -> bool {
        self.emit_hops_in(t, from, frame, hops, None)
    }

    /// As [`Sim::emit_hops`]; out of an access point's radio, only to the hosts whose WLAN
    /// maps to `vlan` (when given).
    fn emit_hops_in(&mut self, t: &Topology, from: End, frame: Vec<u8>, hops: u8, vlan: Option<VlanId>) -> bool {
        if !port_up(t, from) || self.err_disabled_now(from.device, from.port) {
            return false;
        }
        // A monitor destination carries the copies of its session and nothing else.
        if t.device(from.device).is_some_and(|d| Sim::span_destination(d, from.port)) {
            return false;
        }
        // An 802.1X port that has not authorized its host sends nothing but EAPOL.
        if self.dot1x_egress_blocked(t, from, &frame) {
            return false;
        }
        let frame = self.phone_tag(t, from, frame);
        // Over the air an access point reaches every associated host; each keeps what is its own.
        if is_ap_radio(t, from) {
            // Not back to the host that sent it; a frame for one host goes to that host only.
            let src = frame.get(6..12).map(<[u8]>::to_vec).unwrap_or_default();
            let dst = frame.get(0..6).map(<[u8]>::to_vec).unwrap_or_default();
            let clients: Vec<End> = t.wifi_clients(from).into_iter().filter(|c| vlan.is_none_or(|v| t.wifi_vlan(*c) == Some(v))).collect();
            let mac = |e: &End| t.device(e.device).and_then(|d| d.ports.get(e.port)).map(|p| p.mac.0.to_vec()).unwrap_or_default();
            let unicast: Vec<End> = clients.iter().filter(|c| mac(c) == dst).copied().collect();
            // (No host of that VLAN on the radio is fine: the radio is up, nobody wants it.)
            for to in if unicast.is_empty() { clients } else { unicast } {
                if mac(&to) == src {
                    continue;
                }
                self.push_hop(t, self.now + self.hop_delay(), from, to, frame.clone(), hops);
            }
            return true;
        }
        let Some(to) = t.peer(from) else { return false };
        if self.err_disabled_now(to.device, to.port) {
            return false;
        }
        let wait = std::mem::take(&mut self.tx_delay);
        // A switch port that is a monitor source also sends a copy of what leaves it.
        let mirrored = t.device(from.device).filter(|d| Sim::span_active(d)).map(|_| frame.clone());
        self.push_hop(t, self.now + self.hop_delay_after(wait), from, to, frame, hops);
        if let (Some(copy), Some(d)) = (mirrored, t.device(from.device)) {
            self.span_copy(t, d, from.port, &copy, false, hops, self.now);
        }
        true
    }

    /// Processes events up to `deadline`, stopping early when `stop` says so. Returns whether
    /// it stopped early.
    fn advance(&mut self, t: &Topology, deadline: u64, stop: impl FnMut(&Sim) -> bool) -> bool {
        self.vrf_sync(t);
        let stopped = self.advance_global(t, deadline, stop);
        self.vrf_follow();
        stopped
    }

    fn advance_global(&mut self, t: &Topology, deadline: u64, mut stop: impl FnMut(&Sim) -> bool) -> bool {
        self.storm = false;
        self.refresh_stp(t);
        self.debug_watch(t);
        self.send_rstp_handshakes(t);
        self.l2_tick(t);
        self.wlan_sync(t);
        self.dot1x_kick(t);
        self.cell_sync(t);
        self.flush_syslog(t);
        self.flush_netflow(t);
        self.flush_traps(t);
        self.voice_tick(t);
        self.bgp_refresh(t);
        self.ospf_sync(t);
        self.schedule_control(t, deadline);
        self.schedule_beacons(t, deadline);
        let mut count = 0usize;
        loop {
            let next = self.queue.peek().map(|Reverse(top)| top.at).filter(|at| *at <= deadline);
            // An EIGRP neighbour's hold time running out is an event of its own.
            if let Some(h) = self.eigrp_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                self.eigrp_refresh(t);
                // Expired holds are gone after a refresh; never spin on one that isn't.
                self.eigrp_held.retain(|x| x.until > h);
                continue;
            }
            // A BGP session finishing its setup is one too.
            if let Some(h) = self.bgp_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                self.bgp_refresh(t);
                // Never spin on a timer a refresh didn't clear.
                if self.bgp_next_expiry().is_some_and(|x| x <= h) {
                    self.bgp.up_at.retain(|_, at| at.saturating_add(bgp::SETUP_US) > h);
                }
                continue;
            }
            // So is an EIGRP for IPv6 neighbour's.
            if let Some(h) = self.eigrp6_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                self.eigrp6_refresh(t);
                // Expired holds are gone after a refresh; never spin on one that isn't.
                self.eigrp6_held.retain(|x| x.until > h);
                continue;
            }
            // So are RIP's timers.
            if let Some(h) = self.rip_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                let _ = self.rip_state(t);
                if self.rip_next_expiry().is_some_and(|x| x <= h) {
                    // Never spin on a timer a refresh didn't clear.
                    self.rip_held.retain(|x| x.until > h);
                    self.rip_down.retain(|x| x.flush_at > h);
                    for x in &mut self.rip_down {
                        x.hold_done |= x.holddown_until <= h;
                    }
                }
                continue;
            }
            // And RIPng's.
            if let Some(h) = self.rip6_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                let _ = self.rip6_state(t);
                if self.rip6_next_expiry().is_some_and(|x| x <= h) {
                    // Never spin on a timer a refresh didn't clear.
                    self.rip6_held.retain(|x| x.until > h);
                    self.rip6_down.retain(|x| x.flush_at > h);
                    for x in &mut self.rip6_down {
                        x.hold_done |= x.holddown_until <= h;
                    }
                }
                continue;
            }
            // OSPF's hellos, retransmissions, refreshes and ageing.
            if let Some(h) = self.ospf_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                self.ospf_fire(t);
                continue;
            }
            // 802.1X: a login that waited too long, a quiet period, a re-authentication.
            if let Some(h) = self.dot1x_next_expiry(t).filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                self.dot1x_fire(t);
                continue;
            }
            // So is a VRRP group's master down interval.
            if let Some(h) = self.vrrp_next_expiry().filter(|h| *h <= deadline && next.is_none_or(|q| *h <= q)) {
                self.now = self.now.max(h);
                let _ = self.fhrp_roles(t);
                self.vrrp_waits.retain(|w| w.until > h);
                continue;
            }
            if next.is_none() {
                break;
            }
            let Some(Reverse(q)) = self.queue.pop() else { break };
            self.now = self.now.max(q.at);
            self.deliver(t, q);
            count += 1;
            if count >= MAX_EVENTS_PER_RUN {
                self.storm = true;
                self.queue.clear();
                break;
            }
            if stop(self) {
                return true;
            }
        }
        self.now = self.now.max(deadline);
        self.l2_tick(t);
        false
    }

    /// Runs the simulation for `us` microseconds.
    pub fn run_for(&mut self, t: &Topology, us: u64) {
        let deadline = self.now.saturating_add(us);
        // Smart things report as their timers run out on the way.
        self.run_with_iot(t, deadline);
    }

    /// Runs until nothing is in flight (at most [`MAX_EVENTS_PER_RUN`] events).
    pub fn settle(&mut self, t: &Topology) {
        let mut budget = MAX_EVENTS_PER_RUN;
        while let Some(Reverse(top)) = self.queue.peek() {
            let at = top.at;
            let before = self.next_event;
            self.advance(t, at.saturating_add(10_000_000), |_| false);
            let used = usize::try_from(self.next_event.saturating_sub(before)).unwrap_or(usize::MAX);
            budget = budget.saturating_sub(used.max(1));
            if self.storm || budget == 0 {
                self.storm = self.storm || !self.queue.is_empty();
                self.queue.clear();
                break;
            }
        }
    }

    fn deliver(&mut self, t: &Topology, q: Queued) {
        // Serial frames are listed (and captured) as the equivalent Ethernet II frame, since a
        // capture file has one link type; the summary says which framing the cable carried.
        let serial = t.is_serial(q.to).then(|| netlabcraft_wire::serial::decode(&q.frame).ok()).flatten();
        let mac = |e: End| t.device(e.device).and_then(|d| d.ports.get(e.port)).map_or(MacAddr::ZERO, |p| p.mac);
        let shown = match &serial {
            Some((_, et, payload)) => Frame { dst: mac(q.to), src: mac(q.from), vlan: None, ethertype: *et, payload: payload.clone() }.encode(),
            None => q.frame.clone(),
        };
        let air = wlan::air_hop(t, q.from, q.to);
        // Over the air: listed by what the 802.11 frame carries (its Ethernet equivalent).
        let plain = if air { self.air_plain(t, q.from, q.to, &q.frame) } else { None };
        let ccmp = air && netlabcraft_wire::wlan::Dot11::decode(&q.frame).is_ok_and(|d| d.is_protected());
        let shown = if air { plain.and_then(|d| d.ethernet()).map(|e| e.encode()).unwrap_or_default() } else { shown };
        let (protocol, mut summary) =
            if air && shown.is_empty() { (Protocol::Wlan, netlabcraft_wire::wlan::summarize(&q.frame)) } else { netlabcraft_wire::summarize(&shown) };
        if let Some((f, ..)) = &serial {
            summary.push_str(if *f == netlabcraft_wire::serial::Framing::Ppp { " [serial, PPP]" } else { " [serial, HDLC]" });
        }
        if air && !shown.is_empty() {
            summary.push_str(if ccmp { " [802.11, CCMP]" } else { " [802.11]" });
        }
        self.next_event += 1;
        if self.trace.len() >= TRACE_CAP {
            self.trace.pop_front();
        }
        let origin = self.origin_of(q.seq);
        self.trace.push_back(TraceEvent {
            id: self.next_event,
            at_us: q.at,
            from: q.from,
            to: q.to,
            frame: shown,
            protocol,
            summary,
            dropped: None,
            air: air.then(|| q.frame.clone()),
            explain: Vec::new(),
            cause: q.cause,
            origin,
        });
        self.l2_count(q.from, q.to, &q.frame);
        self.count_bpdu(t, q.from, q.to, &q.frame);
        self.explaining = Some(Vec::new());
        self.cause = Some(self.next_event);
        let dropped = if air { self.air_in(t, q.from, q.to, &q.frame, q.hops).err() } else { self.receive(t, q.to, &q.frame, q.hops).err() };
        self.cause = None;
        let steps = self.explaining.take().unwrap_or_default();
        if let Some(ev) = self.trace.back_mut() {
            ev.dropped = dropped;
            ev.explain = steps;
        }
        self.after_delivery();
    }

    fn receive(&mut self, t: &Topology, at: End, bytes: &[u8], hops: u8) -> Result<(), String> {
        let d = t.device(at.device).ok_or("device removed")?;
        let port = d.ports.get(at.port).ok_or("port removed")?;
        if d.powered_off {
            return Err("the device is switched off".into());
        }
        if let Some(why) = t.power_problem(d.id) {
            return Err(why);
        }
        if port.shutdown {
            return Err("port is shut down".into());
        }
        // A monitor destination takes no frames in; a source copies what arrives on it.
        if Sim::span_destination(d, at.port) {
            return Err("monitor destination port: it only sends copies and takes no frames in".into());
        }
        self.span_copy(t, d, at.port, bytes, true, hops, self.now);
        // A sniffer only listens: the frame is in the event list (its Capture tab reads it from
        // there) and the sniffer answers nothing, whoever the frame was for.
        if d.catalogue_model().sniffer() {
            return Ok(());
        }
        if ifname::is_serial(&port.name) {
            let (got, ethertype, payload) = match netlabcraft_wire::serial::decode(bytes) {
                Ok(v) => v,
                Err(e) => {
                    self.count_in_error(at);
                    return Err(e.to_string());
                }
            };
            if got != framing(port) {
                self.count_in_error(at);
                return Err(format!(
                    "{} framing on a {} port",
                    if got == netlabcraft_wire::serial::Framing::Ppp { "PPP" } else { "HDLC" },
                    port.serial.encapsulation.name()
                ));
            }
            let f = Frame { dst: port.mac, src: MacAddr::ZERO, vlan: None, ethertype, payload };
            return self.l3_in(t, d, at.port, f);
        }
        let f = match Frame::decode(bytes) {
            Ok(f) => f,
            Err(e) => {
                self.count_in_error(at);
                return Err(e.to_string());
            }
        };
        let pcp = netlabcraft_wire::qos::frame_pcp(bytes);
        if f.ethertype == netlabcraft_wire::wlan::ETHERTYPE_EAPOL && d.kind.is_host() {
            return self.dot1x_supplicant_in(t, d, at.port, &f);
        }
        match d.kind {
            DeviceKind::Switch if port.routed => self.l3_in(t, d, at.port, f),
            DeviceKind::Switch => self.switch_in_counted(t, d, at, f, pcp, hops),
            // A router's switch card switches like a switch.
            DeviceKind::Router if d.is_switchport(at.port) => self.switch_in_counted(t, d, at, f, pcp, hops),
            DeviceKind::Hub if d.is_tower() => self.tower_in(t, d, at.port, bytes, hops),
            DeviceKind::Hub => self.hub_in(t, d, at.port, bytes, hops),
            DeviceKind::Phone => self.phone_in(t, d, at.port, f, hops),
            _ => self.l3_in(t, d, at.port, f),
        }
    }

    // ---- NAT ----

    /// Inside to outside: the translated packet (`None`: no rule applies, sent as is).
    fn nat_translate(&mut self, d: &Device, ip: &Ipv4) -> Result<Option<Ipv4>, String> {
        self.nat_purge(d);
        let id = flow_id(ip, true);
        let now = self.now;
        let vrf = self.cur_vrf.clone();
        let st = self.st(d.id);
        if let Some(e) = st.nat.iter_mut().find(|e| {
            e.vrf == vrf
                && e.inside_local == ip.src
                && e.protocol == ip.protocol
                && (e.local_id.is_none() || e.local_id == id)
                && (e.fixed || e.outside == ip.dst)
        }) {
            e.uses = e.uses.saturating_add(1);
            e.last_us = now;
            let out = rewrite(ip, true, e.inside_global, e.global_id);
            st.nat_hits = st.nat_hits.saturating_add(1);
            return Ok(Some(out));
        }
        let entry = if let Some((_, global)) = d.nat.static_pairs(vrf.as_deref()).find(|(l, _)| *l == ip.src) {
            NatEntry {
                protocol: ip.protocol,
                inside_local: ip.src,
                local_id: None,
                inside_global: global,
                global_id: None,
                outside: ip.dst,
                fixed: true,
                created_us: self.now,
                last_us: self.now,
                uses: 1,
                vrf: vrf.clone(),
            }
        } else {
            let key = netlabcraft_model::acl::PacketKey::bare(ip.protocol, ip.src, ip.dst);
            let Some((rule, acl_name, line)) = d.nat.rules.iter().find_map(|r| {
                if r.vrf != vrf {
                    return None;
                }
                let a = d.acls.iter().find(|a| a.name == r.acl)?;
                let (permit, line) = a.evaluate(&key);
                permit.then(|| (r, a.name.clone(), a.hit_key(line)))
            }) else {
                return Ok(None);
            };
            // The line of the list that picked this packet counts a match, as it does for an
            // interface's access group.
            let st = self.st(d.id);
            *st.acl_hits.entry((acl_name, line)).or_insert(0) += 1;
            st.nat_misses = st.nat_misses.saturating_add(1);
            let (global, pat) = match &rule.target {
                netlabcraft_model::NatTarget::Interface(name) => {
                    let ifc = l3_ifaces_all(d)
                        .into_iter()
                        .find(|i| netlabcraft_model::ifname::parse(name).is_some_and(|n| n.to_string() == i.name))
                        .ok_or_else(|| format!("NAT interface {name} has no address"))?;
                    // Without `overload` the one address goes to one inside host at a time.
                    if !rule.overload && self.st(d.id).nat.iter().any(|e| e.inside_global == ifc.net.addr && !e.fixed && e.inside_local != ip.src) {
                        return Err(format!("NAT: the address of {name} already stands for another host (add `overload` to share it)"));
                    }
                    (ifc.net.addr, rule.overload)
                }
                netlabcraft_model::NatTarget::Pool(name) => {
                    let pool = d.nat.pools.iter().find(|p| &p.name == name).ok_or_else(|| format!("NAT pool {name} doesn't exist"))?;
                    let st = self.st(d.id);
                    let (a, b) = (u32::from(pool.start), u32::from(pool.end));
                    if rule.overload {
                        (pool.start, true)
                    } else {
                        let mine = st.nat.iter().find(|e| e.inside_local == ip.src && !e.fixed).map(|e| e.inside_global);
                        let free = mine.or_else(|| (a..=b).take(65_536).map(Ipv4Addr::from).find(|g| !st.nat.iter().any(|e| e.inside_global == *g)));
                        (free.ok_or_else(|| format!("NAT pool {name} is exhausted"))?, false)
                    }
                }
            };
            let global_id = if pat {
                let st = self.st(d.id);
                id.map(|want| {
                    let taken = |c: u16| st.nat.iter().any(|e| e.inside_global == global && e.global_id == Some(c) && e.protocol == ip.protocol);
                    if !taken(want) { want } else { (1024..=u16::MAX).find(|c| !taken(*c)).unwrap_or(want) }
                })
            } else {
                None
            };
            NatEntry {
                protocol: ip.protocol,
                inside_local: ip.src,
                local_id: if pat { id } else { None },
                inside_global: global,
                global_id,
                outside: ip.dst,
                fixed: false,
                created_us: self.now,
                last_us: self.now,
                uses: 1,
                vrf: vrf.clone(),
            }
        };
        let out = rewrite(ip, true, entry.inside_global, entry.global_id);
        if self.state.get(&d.id).is_some_and(|s| s.debug_on(DebugKind::Nat)) {
            self.log(d.id, &format!("NAT debug: new translation, source {} → {}, to {}", ip.src, entry.inside_global, ip.dst));
        }
        if self.debug_on(d.id, DebugKind::NatDetailed) {
            let at = |a: Ipv4Addr, id: Option<u16>| id.map_or(a.to_string(), |i| format!("{a}:{i}"));
            let proto = match entry.protocol {
                PROTO_ICMP => "icmp",
                PROTO_TCP => "tcp",
                PROTO_UDP => "udp",
                _ => "ip",
            };
            let line = format!(
                "{proto} inside local {} becomes inside global {} towards {}{}",
                at(entry.inside_local, entry.local_id),
                at(entry.inside_global, entry.global_id),
                entry.outside,
                if entry.local_id.is_some() { " (port translation, overload)" } else { "" }
            );
            self.debug_log(d.id, DebugKind::NatDetailed, &line);
        }
        let st = self.st(d.id);
        if st.nat.len() >= MAX_NAT_ENTRIES {
            st.nat.remove(0);
        }
        st.nat.push(entry);
        Ok(Some(out))
    }

    /// Outside to inside: the packet with its inside address restored, if it matches a
    /// translation (or a static one).
    fn nat_untranslate(&mut self, d: &Device, ip: &Ipv4) -> Option<Ipv4> {
        if let Some(back) = self.nat_untranslate_error(d, ip) {
            return Some(back);
        }
        self.nat_purge(d);
        let id = flow_id(ip, false);
        let now = self.now;
        let vrf = self.cur_vrf.clone();
        let found = self.state.get_mut(&d.id).and_then(|s| {
            s.nat
                .iter_mut()
                .find(|e| e.vrf == vrf && e.inside_global == ip.dst && e.protocol == ip.protocol && (e.global_id.is_none() || e.global_id == id))
        });
        if let Some(e) = found {
            e.uses = e.uses.saturating_add(1);
            e.last_us = now;
            return Some(rewrite(ip, false, e.inside_local, e.local_id));
        }
        d.nat.static_pairs(vrf.as_deref()).find(|(_, g)| *g == ip.dst).map(|(l, _)| rewrite(ip, false, l, None))
    }

    /// An ICMP error about a packet NAT translated on its way out: the error goes back to the
    /// inside host, and the packet it quotes is translated back too (RFC 3022 §4.3), so
    /// traceroute and "unreachable" work through NAT.
    fn nat_untranslate_error(&self, d: &Device, ip: &Ipv4) -> Option<Ipv4> {
        if ip.protocol != PROTO_ICMP {
            return None;
        }
        let (code, mut original, time_exceeded) = match Icmp::decode(&ip.payload).ok()? {
            Icmp::TimeExceeded { original } => (0, original, true),
            Icmp::Unreachable { code, original } => (code, original, false),
            _ => return None,
        };
        let ihl = usize::from(original.first()? & 0x0f) * 4;
        let proto = *original.get(9)?;
        let src = Ipv4Addr::new(*original.get(12)?, *original.get(13)?, *original.get(14)?, *original.get(15)?);
        // The quoted flow id: the echo id, or the source port.
        let id_at = if proto == PROTO_ICMP { ihl + 4 } else { ihl };
        let quoted_id = u16::from_be_bytes([*original.get(id_at)?, *original.get(id_at + 1)?]);
        let e = self
            .state
            .get(&d.id)?
            .nat
            .iter()
            .filter(|e| e.alive(d, self.now))
            .find(|e| e.vrf == self.cur_vrf && e.inside_global == src && e.protocol == proto && e.global_id.is_none_or(|g| g == quoted_id))
            .cloned()
            .or_else(|| {
                d.nat.static_pairs(self.cur_vrf.as_deref()).find(|(_, g)| *g == src).map(|(l, g)| NatEntry {
                    protocol: proto,
                    inside_local: l,
                    local_id: None,
                    inside_global: g,
                    global_id: None,
                    outside: ip.src,
                    fixed: true,
                    created_us: 0,
                    last_us: 0,
                    uses: 0,
                    vrf: self.cur_vrf.clone(),
                })
            })?;
        original.get_mut(12..16)?.copy_from_slice(&e.inside_local.octets());
        if let Some(local) = e.local_id {
            original.get_mut(id_at..id_at + 2)?.copy_from_slice(&local.to_be_bytes());
        }
        let msg = if time_exceeded { Icmp::TimeExceeded { original } } else { Icmp::Unreachable { code, original } };
        Some(Ipv4 { dst: e.inside_local, payload: msg.encode(), ..ip.clone() })
    }

    /// Whether NAT makes this router answer for an address (static or pool globals).
    fn nat_owns(d: &Device, vrf: Option<&str>, a: Ipv4Addr) -> bool {
        d.nat.static_pairs(vrf).any(|(_, g)| g == a) || d.nat.pools.iter().any(|p| (u32::from(p.start)..=u32::from(p.end)).contains(&u32::from(a)))
    }

    /// Forgets the dynamic translations whose timeout has run out.
    fn nat_purge(&mut self, d: &Device) {
        let now = self.now;
        if let Some(st) = self.state.get_mut(&d.id) {
            st.nat.retain(|e| e.alive(d, now));
        }
    }

    /// Forgets dynamic translations (`clear ip nat translation *`).
    pub fn clear_nat(&mut self, d: DeviceId) {
        if let Some(st) = self.state.get_mut(&d) {
            st.nat.clear();
        }
    }

    /// Forgets the NAT hit and miss counts (`clear ip nat statistics`).
    pub fn clear_nat_counts(&mut self, d: DeviceId) {
        if let Some(st) = self.state.get_mut(&d) {
            st.nat_hits = 0;
            st.nat_misses = 0;
        }
    }

    // ---- access lists ----

    /// Applies the interface's inbound or outbound access list. A denied packet is dropped and
    /// its sender told "administratively prohibited".
    fn acl_check(&mut self, t: &Topology, d: &Device, ifc: &L3If, ip: &Ipv4, raw: &[u8], inbound: bool) -> Result<(), String> {
        let groups = if ifc.port == SVI_PORT {
            d.svis.iter().find(|s| Some(s.vlan.get()) == ifc.vlan).map(|s| &s.access)
        } else {
            let Some(port) = d.ports.get(ifc.port) else { return Ok(()) };
            match ifc.sub {
                Some(n) => port.subif(n).map(|s| &s.access),
                None => Some(&port.access),
            }
        };
        let Some(name) = groups.and_then(|g| if inbound { g.inbound.as_ref() } else { g.outbound.as_ref() }) else { return Ok(()) };
        // An applied list that doesn't exist permits everything, as on real routers.
        let Some(acl) = d.acls.iter().find(|a| &a.name == name) else { return Ok(()) };
        let key = acl_key(ip);
        let (permit, entry) = acl.evaluate(&key);
        let st = self.st(d.id);
        *st.acl_hits.entry((acl.name.clone(), acl.hit_key(entry))).or_insert(0) += 1;
        // `log` on the matching line: a message for the device's log.
        if let Some((i, e)) = entry.and_then(|i| acl.entries.get(i).map(|e| (i, e))).filter(|(_, e)| e.log) {
            let proto = match key.protocol {
                1 => "icmp".to_string(),
                6 => "tcp".to_string(),
                17 => "udp".to_string(),
                n => format!("ip protocol {n}"),
            };
            let port = |p: Option<u16>| p.map(|p| format!(":{p}")).unwrap_or_default();
            let msg = format!(
                "access list {} line {}: {} {proto} {}{} -> {}{}",
                acl.name,
                acl.seq_of(i),
                if e.permit { "permitted" } else { "denied" },
                key.src,
                port(key.src_port),
                key.dst,
                port(key.dst_port)
            );
            self.log(d.id, &msg);
        }
        if permit {
            return Ok(());
        }
        self.icmp_error(t, d, ifc, ip, Icmp::Unreachable { code: netlabcraft_wire::UNREACH_ADMIN, original: Icmp::quote(raw) });
        self.bump(d.id, "dropped by an access list");
        if ifc.port != SVI_PORT {
            let at = End { device: d.id, port: ifc.port };
            if inbound {
                self.count_in_drop(at);
            } else {
                self.count_out_drop(at);
            }
        }
        Err(format!("denied by access list {} ({})", acl.name, if inbound { "in" } else { "out" }))
    }

    /// Forgets access-list match counts (`clear access-list counters`).
    /// A list's counters after its lines were renumbered: each `(old, new)` sequence number
    /// moves its count with it.
    pub fn remap_acl_hits(&mut self, d: DeviceId, list: &str, moves: &[(u32, u32)]) {
        let Some(st) = self.state.get_mut(&d) else { return };
        // Take every moving counter out first, so a new number that is another line's old one
        // cannot be overwritten.
        let mut moved: Vec<(usize, u64)> = Vec::new();
        for (old, new) in moves {
            if let (Ok(o), Ok(n)) = (usize::try_from(*old), usize::try_from(*new))
                && let Some(count) = st.acl_hits.remove(&(list.to_string(), o))
            {
                moved.push((n, count));
            }
        }
        for (n, count) in moved {
            st.acl_hits.insert((list.to_string(), n), count);
        }
    }

    /// Forgets the counter of one removed line.
    pub fn forget_acl_hit(&mut self, d: DeviceId, list: &str, seq: u32) {
        if let (Some(st), Ok(k)) = (self.state.get_mut(&d), usize::try_from(seq)) {
            st.acl_hits.remove(&(list.to_string(), k));
        }
    }

    pub fn clear_acl_hits(&mut self, d: DeviceId, only: Option<&str>) {
        if let Some(st) = self.state.get_mut(&d) {
            match only {
                Some(name) => st.acl_hits.retain(|(n, _), _| n != name),
                None => st.acl_hits.clear(),
            }
        }
    }

    // ---- routing ----

    /// OSPF's routes for a device (cached per topology).
    fn ospf_routes(&mut self, t: &Topology, d: &Device) -> Vec<ospf::OspfRoute> {
        if d.ospf.is_none() {
            return Vec::new();
        }
        self.sync_session_routes(t);
        let f = ospf::fingerprint(t);
        if self.ospf.is_none() || self.ospf_for != f {
            self.ospf_for = f;
            self.ospf = Some(self.ospf_compute(t));
            self.ospf_restamp(t);
        }
        self.ospf.as_ref().and_then(|s| s.routes.get(&d.id).cloned()).unwrap_or_default()
    }

    pub fn route(&mut self, t: &Topology, d: &Device, dst: Ipv4Addr) -> Option<(L3If, Ipv4Addr)> {
        self.route_flow(t, d, Ipv4Addr::UNSPECIFIED, dst)
    }

    /// [`Sim::route`] for a flow: among equal paths, the one this source and destination take.
    pub fn route_flow(&mut self, t: &Topology, d: &Device, src: Ipv4Addr, dst: Ipv4Addr) -> Option<(L3If, Ipv4Addr)> {
        if let Some(v) = self.cur_vrf.clone()
            && d.vrf(&v).is_some()
        {
            return self.vrf_route(t, d, &v, src, dst);
        }
        let e = self.eigrp_routes(t, d);
        let o = self.ospf_routes(t, d);
        let r = self.rip_routes(t, d);
        let b = self.bgp_routes(t, d);
        let flow = flow_hash(src, dst);
        let found = route_with(t, d, dst, flow, &e, &o, &r, &b);
        // A route `reverse-route` injected for a session that is up leads through the peer, unless
        // another route is at least as specific.
        let rev = self.reverse_routes(d);
        let Some(best) = rev.iter().filter(|x| x.net.contains(dst)).max_by_key(|x| x.net.prefix) else { return found };
        let base = routing_table_with(t, d, &e, &o, &r, &b);
        if base.iter().any(|x| x.net.contains(dst) && x.net.prefix >= best.net.prefix) {
            return found;
        }
        let via = best.via?;
        route_with(t, d, via, flow_hash(src, via), &e, &o, &r, &b)
    }

    /// The routing table as the simulation has it now (EIGRP neighbours within their hold time
    /// included): what `show ip route` prints.
    pub fn routing_table(&mut self, t: &Topology, d: &Device) -> Vec<RouteEntry> {
        let e = self.eigrp_routes(t, d);
        let o = self.ospf_routes(t, d);
        let r = self.rip_routes(t, d);
        let b = self.bgp_routes(t, d);
        let mut table = routing_table_with(t, d, &e, &o, &r, &b);
        // The routes `reverse-route` injects while sessions are up.
        let rev = self.reverse_routes(d);
        if !rev.is_empty() {
            for row in rev {
                if !table.iter().any(|x| x.net == row.net && x.distance <= row.distance) {
                    table.push(row);
                }
            }
            table.sort_by_key(|x| (x.net.addr, x.net.prefix, x.code));
        }
        table
    }

    /// EIGRP's routes for a device (cached per topology and hold timers).
    fn eigrp_routes(&mut self, t: &Topology, d: &Device) -> Vec<eigrp::EigrpRoute> {
        if d.eigrp.is_none() {
            return Vec::new();
        }
        self.eigrp_refresh(t);
        self.eigrp.as_ref().and_then(|s| s.routes.get(&d.id).cloned()).unwrap_or_default()
    }

    /// EIGRP's view of the lab (neighbours, topology tables, routes).
    pub fn eigrp_state(&mut self, t: &Topology) -> eigrp::EigrpState {
        self.eigrp_refresh(t);
        self.eigrp.clone().unwrap_or_default()
    }

    /// RIP's routes for a device (cached per topology).
    fn rip_routes(&mut self, t: &Topology, d: &Device) -> Vec<rip::RipRoute> {
        if d.rip.is_none() {
            return Vec::new();
        }
        self.rip_state(t).routes.get(&d.id).cloned().unwrap_or_default()
    }

    /// Every device's HSRP roles (cached per topology).
    pub fn hsrp_roles(&mut self, t: &Topology) -> BTreeMap<DeviceId, Vec<hsrp::Role>> {
        let f = hsrp::fingerprint(t);
        if self.hsrp.is_none() || self.hsrp_for != f {
            self.hsrp_for = f;
            let (roles, actives) = hsrp::compute_with(t, &self.hsrp_actives);
            self.hsrp = Some(roles);
            self.hsrp_actives = actives;
        }
        self.hsrp.clone().unwrap_or_default()
    }

    /// Groups this device is active for on an interface: (virtual address, virtual MAC).
    /// VRRP and GLBP roles, recomputed when what they depend on changes.
    pub fn fhrp_roles(&mut self, t: &Topology) -> fhrp::FhrpRoles {
        let f = fhrp::fingerprint(t);
        let expired = self.vrrp_next_expiry().is_some_and(|u| u <= self.now);
        if self.fhrp.is_none() || self.fhrp_for != f || expired {
            self.fhrp_for = f;
            let (mut roles, held) = fhrp::compute(t, &self.fhrp_held);
            self.vrrp_timers(t, &mut roles);
            self.fhrp = Some(roles);
            self.fhrp_held = held;
        }
        self.fhrp.clone().unwrap_or_default()
    }

    /// The virtual MACs this router takes frames for on an interface: a VRRP group it is
    /// master of, and its own GLBP forwarders.
    fn fhrp_macs(&mut self, t: &Topology, d: &Device, iface: &str) -> Vec<MacAddr> {
        if d.fhrp.is_empty() {
            return Vec::new();
        }
        let roles = self.fhrp_roles(t);
        let vrrp =
            roles.vrrp.get(&d.id).into_iter().flatten().filter(|r| r.iface == iface && r.state == fhrp::VrrpState::Master).map(|r| r.virtual_mac());
        let glbp = roles
            .glbp
            .get(&d.id)
            .into_iter()
            .flatten()
            .filter(|r| r.iface == iface)
            .filter_map(|r| r.forwarder.and_then(|n| r.forwarders.iter().find(|f| f.0 == n)).map(|f| f.2));
        vrrp.chain(glbp).collect()
    }

    /// The MAC this router answers an ARP request for `target` with, as VRRP master or GLBP
    /// active gateway (the next forwarder in turn, or the asking host's own).
    fn fhrp_arp(&mut self, t: &Topology, d: &Device, iface: &str, target: Ipv4Addr, asker: MacAddr, request: bool) -> Option<MacAddr> {
        if d.fhrp.is_empty() {
            return None;
        }
        let roles = self.fhrp_roles(t);
        if let Some(r) =
            roles.vrrp.get(&d.id).into_iter().flatten().find(|r| r.iface == iface && r.virtual_ip == target && r.state == fhrp::VrrpState::Master)
        {
            return Some(r.virtual_mac());
        }
        let r = roles.glbp.get(&d.id).into_iter().flatten().find(|r| r.iface == iface && r.virtual_ip == target && r.avg)?;
        let n = r.forwarders.len().max(1);
        let k = match r.balance {
            netlabcraft_model::fhrp::GlbpBalance::HostDependent => usize::from(asker.0[5]) % n,
            netlabcraft_model::fhrp::GlbpBalance::RoundRobin => {
                let slot = self.glbp_next.entry((d.id, r.group)).or_insert(0);
                let k = *slot % n;
                if request {
                    *slot = (k + 1) % n;
                }
                k
            }
        };
        r.forwarders.get(k).map(|f| f.2)
    }

    fn hsrp_active(&mut self, t: &Topology, d: &Device, iface: Option<&str>) -> Vec<(Ipv4Addr, MacAddr)> {
        if !d.ports.iter().any(|p| !p.standby.is_empty() || p.subifs.iter().any(|s| !s.standby.is_empty()))
            && !d.svis.iter().any(|s| !s.standby.is_empty())
        {
            return Vec::new();
        }
        self.hsrp_roles(t)
            .get(&d.id)
            .into_iter()
            .flatten()
            .filter(|r| r.state == hsrp::State::Active && iface.is_none_or(|i| r.iface == i))
            .map(|r| (r.virtual_ip, r.virtual_mac()))
            .collect()
    }

    /// RIP's view of the lab (neighbours, routes).
    pub fn rip_state(&mut self, t: &Topology) -> rip::RipState {
        self.sync_session_routes(t);
        let f = ospf::fingerprint(t);
        let due = self.rip_next_expiry().is_some_and(|u| u <= self.now);
        if self.rip.is_none() || self.rip_for != f || due {
            self.rip_for = f;
            self.rip_refresh(t);
        }
        self.rip.clone().unwrap_or_default()
    }

    /// RIPng's view of the lab, recomputed when what it depends on changes.
    pub fn rip6_state(&mut self, t: &Topology) -> rip6::Rip6State {
        let f = rip6::fingerprint(t);
        let due = self.rip6_next_expiry().is_some_and(|u| u <= self.now);
        if self.rip6.is_none() || self.rip6_for != f || due {
            self.rip6_for = f;
            self.rip6_refresh(t);
        }
        self.rip6.clone().unwrap_or_default()
    }

    /// OSPF's view of the lab (neighbours, router ids, routes).
    /// OSPFv3's view of the lab, recomputed when what it depends on changes.
    pub fn ospf6_state(&mut self, t: &Topology) -> ospf6::Ospf6State {
        let f = ospf6::fingerprint(t);
        if self.ospf6.is_none() || self.ospf6_for != f {
            self.ospf6_for = f;
            self.ospf6 = Some(ospf6::compute(t));
        }
        self.ospf6.clone().unwrap_or_default()
    }

    /// EIGRP for IPv6's view of the lab, recomputed when what it depends on changes.
    pub fn eigrp6_state(&mut self, t: &Topology) -> eigrp6::Eigrp6State {
        self.eigrp6_refresh(t);
        self.eigrp6.clone().unwrap_or_default()
    }

    /// A device's dynamic IPv6 routes (OSPFv3, EIGRP for IPv6, RIPng), as routing-table lines.
    pub fn dynamic_routes6(&mut self, t: &Topology, d: &Device) -> Vec<v6::Route6Entry> {
        let mut out = self.dynamic_routes6_without_bgp(t, d);
        out.extend(self.bgp6_routes(t, d).into_iter().map(|r| v6::Route6Entry {
            code: 'B',
            net: r.net,
            iface: Some(r.iface),
            next_hop: Some(r.via).filter(|v| !v.is_unspecified()),
            distance: r.distance,
            tag: 0,
        }));
        out
    }

    /// [`Sim::dynamic_routes6`] without BGP's routes: what BGP resolves its next hops through.
    pub(crate) fn dynamic_routes6_without_bgp(&mut self, t: &Topology, d: &Device) -> Vec<v6::Route6Entry> {
        let mut out = Vec::new();
        if d.eigrp6.is_some() {
            let st = self.eigrp6_state(t);
            out.extend(st.routes.get(&d.id).into_iter().flatten().map(|r| v6::Route6Entry {
                code: 'D',
                net: r.net,
                iface: Some(r.iface.clone()),
                next_hop: Some(r.via),
                distance: eigrp::DISTANCE,
                tag: 0,
            }));
            out.extend(st.summaries.get(&d.id).into_iter().flatten().map(|(net, _)| v6::Route6Entry {
                code: 'D',
                net: *net,
                iface: Some(eigrp::NULL0.to_string()),
                next_hop: None,
                distance: 5,
                tag: 0,
            }));
        }
        if rip6::running(d) {
            let st = self.rip6_state(t);
            let have: std::collections::BTreeSet<netlabcraft_core::Ipv6Net> = out.iter().map(|r| r.net).collect();
            out.extend(st.routes.get(&d.id).into_iter().flatten().filter(|r| !have.contains(&r.net)).map(|r| v6::Route6Entry {
                code: 'R',
                net: r.net,
                iface: Some(r.iface.clone()),
                next_hop: Some(r.via),
                distance: 120,
                tag: 0,
            }));
        }
        if d.ospf6.is_none() {
            return out;
        }
        let st = self.ospf6_state(t);
        // The lower administrative distance wins a prefix both protocols know.
        let have: std::collections::BTreeSet<netlabcraft_core::Ipv6Net> = out.iter().filter(|r| r.distance <= 110).map(|r| r.net).collect();
        out.retain(|r| !(r.code == 'R' && st.routes.get(&d.id).is_some_and(|l| l.iter().any(|o| o.net == r.net))));
        out.extend(st.routes.get(&d.id).into_iter().flatten().filter(|r| !have.contains(&r.net)).map(|r| v6::Route6Entry {
            code: if r.external {
                'E'
            } else if r.inter_area {
                'I'
            } else {
                'O'
            },
            net: r.net,
            iface: Some(r.iface.clone()),
            next_hop: Some(r.via),
            distance: 110,
            tag: 0,
        }));
        out
    }

    pub fn ospf_state(&mut self, t: &Topology) -> ospf::OspfState {
        self.sync_session_routes(t);
        let f = ospf::fingerprint(t);
        if self.ospf.is_none() || self.ospf_for != f {
            self.ospf_for = f;
            self.ospf = Some(self.ospf_compute(t));
            self.ospf_restamp(t);
        }
        self.ospf.clone().unwrap_or_default()
    }

    // ---- port security ----

    /// Admits a source address on a secured port, or applies the violation mode.
    fn port_security(&mut self, d: &Device, port: usize, src: MacAddr) -> Result<(), String> {
        let Some(ps) = d.ports.get(port).and_then(|p| p.port_security.as_ref()) else { return Ok(()) };
        if ps.macs.contains(&src) {
            return Ok(());
        }
        let st = self.st(d.id);
        let learned = st.secure.entry(port).or_default();
        if learned.contains(&src) {
            return Ok(());
        }
        if ps.macs.len() + learned.len() < usize::from(ps.max.max(1)) {
            learned.push(src);
            if ps.sticky {
                self.events.push(PortEvent::Sticky { device: d.id, port, mac: src });
            }
            return Ok(());
        }
        match ps.violation {
            netlabcraft_model::Violation::Protect => Err(format!("port security: {src} is one address too many (dropped)")),
            netlabcraft_model::Violation::Restrict => {
                *self.st(d.id).violations.entry(port).or_insert(0) += 1;
                Err(format!("port security: {src} is one address too many (dropped and counted)"))
            }
            netlabcraft_model::Violation::Shutdown => {
                *self.st(d.id).violations.entry(port).or_insert(0) += 1;
                if !self.events.contains(&PortEvent::ErrDisabled { device: d.id, port }) {
                    self.events.push(PortEvent::ErrDisabled { device: d.id, port });
                    let name = d.ports.get(port).map_or(String::new(), |p| p.name.clone());
                    self.log(d.id, &format!("{name}: port security violation by {src}; port shut down (err-disabled)"));
                }
                Err(format!("port security violation from {src}: the port is shut down (err-disabled)"))
            }
        }
    }

    /// Lab changes the simulation decided (err-disabled ports, sticky addresses).
    pub fn take_events(&mut self) -> Vec<PortEvent> {
        std::mem::take(&mut self.events)
    }

    /// Whether a violation already shut this port in this run (before the lab records it).
    fn err_disabled_now(&self, d: DeviceId, port: usize) -> bool {
        self.events.iter().any(|e| match e {
            PortEvent::ErrDisabled { device, port: p } | PortEvent::ErrDisabledBy { device, port: p, .. } => *device == d && *p == port,
            _ => false,
        })
    }

    // ---- spanning tree ----

    fn refresh_stp(&mut self, t: &Topology) {
        let f = stp::fingerprint(t);
        if f != self.stp_for {
            self.stp_for = f;
            for (v, tree) in std::mem::take(&mut self.stp) {
                self.stp_prev.insert(v, tree);
            }
            self.chmaps.clear();
            // A topology change: switches flush what they learned, as a topology-change
            // notification makes them do, so no address points at a path that is gone.
            for st in self.state.values_mut() {
                st.macs.clear();
            }
        }
    }

    /// The spanning tree of a VLAN for this topology.
    pub fn spanning_tree(&mut self, t: &Topology, vlan: VlanId) -> &stp::VlanTree {
        self.refresh_stp(t);
        self.stp_tree(t, vlan)
    }

    /// The tree of a VLAN (computed once per topology). Ports that just became root or
    /// designated, without portfast or rapid spanning tree, start listening and learning.
    fn stp_tree(&mut self, t: &Topology, vlan: VlanId) -> &stp::VlanTree {
        let v = vlan.get();
        if !self.stp.contains_key(&v) {
            let tree = stp::compute(t, vlan);
            if let Some(prev) = self.stp_prev.remove(&v) {
                // Switches whose tree changed: a port that is not an edge port started or
                // stopped forwarding. The port that began it is the first one found.
                let mut changed: BTreeMap<DeviceId, usize> = BTreeMap::new();
                for ((dev, p), info) in &tree.ports {
                    let key = (v, *dev, *p);
                    if !info.role.forwards() {
                        self.stp_since.remove(&key);
                        let was_forwarding = prev.ports.get(&(*dev, *p)).is_some_and(|i| i.role.forwards());
                        if was_forwarding && !t.device(*dev).is_some_and(|d| l2sec::edge_port(t, d, *p)) {
                            changed.entry(*dev).or_insert(*p);
                        }
                        continue;
                    }
                    // An EtherChannel is one port whichever member leads it now.
                    let members: Vec<usize> = t
                        .device(*dev)
                        .and_then(|d| {
                            let group = d.ports.get(*p)?.channel?.number;
                            Some((0..d.ports.len()).filter(|i| d.ports.get(*i).and_then(|x| x.channel).is_some_and(|g| g.number == group)).collect())
                        })
                        .unwrap_or_else(|| vec![*p]);
                    let was = members.iter().any(|m| prev.ports.get(&(*dev, *m)).is_some_and(|i| i.role.forwards()));
                    // Portfast ports and access-point radios forward at once; so do rapid ports
                    // on a point-to-point link to another rapid switch, after the proposal and
                    // agreement handshake (802.1w), and rapid ports facing a host or router,
                    // which hear no BPDU and become edge ports by themselves (802.1D-2004
                    // AutoEdge). Anything else listens and learns.
                    let edge = t.device(*dev).is_some_and(|d| {
                        l2sec::edge_port(t, d, *p)
                            || d.ports.get(*p).is_some_and(|x| ifname::is_wireless(&x.name))
                            || (d.rapid_stp && !stp::faces_switch(t, *dev, *p))
                    });
                    let rapid = stp::rapid_link(t, *dev, *p);
                    if !was && !edge {
                        changed.entry(*dev).or_insert(*p);
                    }
                    if !was && !edge && !rapid {
                        self.stp_since.insert(key, self.now);
                    }
                    if !was && !edge && rapid && info.role == stp::Role::Designated && self.rstp_handshakes.len() < 4_096 {
                        self.rstp_handshakes.push(key);
                    }
                }
                for (dev, p) in changed {
                    self.note_topology_change(dev, v, p);
                }
            }
            self.stp.insert(v, tree);
        }
        self.stp.entry(v).or_insert_with(|| stp::compute(t, vlan))
    }

    /// A port that is still listening or learning: `"LIS"` the first 15 s, `"LRN"` the next 15.
    pub fn stp_transition(&self, dev: DeviceId, port: usize, vlan: VlanId) -> Option<&'static str> {
        let since = *self.stp_since.get(&(vlan.get(), dev, port))?;
        match self.now.saturating_sub(since) {
            0..15_000_000 => Some("LIS"),
            15_000_000..30_000_000 => Some("LRN"),
            _ => None,
        }
    }

    /// Ends every listening and learning period at once (a lab built offline starts converged;
    /// the time bar's fast-forward does the same).
    pub fn converge_stp(&mut self) {
        self.stp_since.clear();
    }

    /// Whether a port is listening or learning in any VLAN (an amber light).
    pub fn stp_converging(&self, dev: DeviceId, port: usize) -> bool {
        self.stp_since.iter().any(|((_, d, p), since)| *d == dev && *p == port && self.now.saturating_sub(*since) < 30_000_000)
    }

    fn chmap(&mut self, t: &Topology, d: &Device) -> channel::PortMap {
        self.chmaps.entry(d.id).or_insert_with(|| channel::PortMap::new(t, d)).clone()
    }

    fn stp_forwards(&mut self, t: &Topology, dev: DeviceId, port: usize, vlan: VlanId) -> bool {
        self.stp_tree(t, vlan).forwards(dev, port) && self.stp_transition(dev, port, vlan).is_none()
    }

    // ---- switching (IEEE 802.1D learning, 802.1Q tagging) ----

    /// [`Sim::switch_in`], counting a frame the switch received and did not forward as an input
    /// drop of the port it came in by.
    fn switch_in_counted(&mut self, t: &Topology, d: &Device, at: End, f: Frame, pcp: u8, hops: u8) -> Result<(), String> {
        let r = self.switch_in(t, d, at.port, f, pcp, hops);
        if r.is_err() {
            self.count_in_drop(at);
        }
        r
    }

    fn switch_in(&mut self, t: &Topology, d: &Device, in_port: usize, f: Frame, pcp: u8, hops: u8) -> Result<(), String> {
        if hops >= MAX_SWITCH_HOPS {
            self.storm = true;
            return Err(format!("switching loop: the frame crossed {MAX_SWITCH_HOPS} switches (no spanning tree)"));
        }
        // EAPOL is 802.1X's: a controlled port answers it, any other port stops it.
        if f.ethertype == netlabcraft_wire::wlan::ETHERTYPE_EAPOL {
            return self.dot1x_switch_in(t, d, in_port, &f);
        }
        // Spanning tree takes its BPDUs (the tree itself is computed), LLDP its advertisements.
        if netlabcraft_wire::control::link_local(f.dst) {
            self.debug_link_local(d, in_port, &f);
            return self.l2_bpdu_in(t, d, in_port, &f);
        }
        // Off a lightweight AP's radio, a centrally switched host's frame goes to the controller.
        if let Some(r) = self.central_in(t, d, in_port, &f) {
            return r;
        }
        if let Some(why) = self.dot1x_ingress(d, in_port, f.src) {
            return Err(why);
        }
        let sp = &d.ports.get(in_port).ok_or("no port")?.switchport;
        let vlan = match if t.is_trunk(End { device: d.id, port: in_port }) { SwitchportMode::Trunk } else { SwitchportMode::Access } {
            SwitchportMode::Access | SwitchportMode::DynamicAuto | SwitchportMode::DynamicDesirable => {
                // A phone tags its own traffic in the port's voice VLAN.
                if let Some(v) = sp.voice_vlan.filter(|v| f.vlan == Some(v.get())) {
                    v
                } else if f.vlan.is_some_and(|v| v != sp.access_vlan.get()) {
                    return Err("tagged frame on an access port".into());
                } else {
                    // Off an access point's radio: the VLAN of the sender's WLAN.
                    self.dot1x_vlan(d, in_port)
                        .unwrap_or_else(|| wlan::radio_vlan(t, End { device: d.id, port: in_port }, f.src).unwrap_or(sp.access_vlan))
                }
            }
            SwitchportMode::Trunk => {
                let v = match f.vlan {
                    Some(v) => VlanId::new(v).ok_or("invalid VLAN tag")?,
                    None => sp.native_vlan,
                };
                if !sp.allowed.contains(v) {
                    return Err(format!("VLAN {v} not allowed on this trunk"));
                }
                v
            }
        };
        if !t.switch_has_vlan(d, vlan) {
            return Err(format!("VLAN {vlan} does not exist on this switch"));
        }
        let chm = self.chmap(t, d);
        if chm.suspended(in_port) {
            return Err("port suspended: it can't join its EtherChannel".into());
        }
        if !self.stp_forwards(t, d.id, chm.logical(in_port), vlan) {
            if let Some(state) = self.stp_transition(d.id, chm.logical(in_port), vlan) {
                let what = if state == "LIS" { "listening" } else { "learning" };
                return Err(format!("port still {what} (spanning tree, VLAN {vlan}): it forwards 30 s after coming up"));
            }
            return Err(format!("port blocked by spanning tree (VLAN {vlan})"));
        }
        self.storm_in(t, d, in_port, vlan, &f)?;
        self.l2_switch_in(d, in_port, vlan, &f)?;
        let f = self.snoop_option82(d, in_port, vlan, f)?;
        let (f, cos) = self.mls_qos_in(t, d, in_port, f, pcp);
        self.psec_age(d, in_port, f.src);
        self.port_security(d, in_port, f.src)?;
        self.igmp_learn(t, d, in_port, vlan, &f);
        self.switch_forward_cos(t, d, Some(in_port), vlan, f, hops, cos)
    }

    /// Learns, delivers to the switch's own VLAN interface when addressed to it, and forwards
    /// within `vlan`. `in_port` is `None` for frames the switch itself sends.
    fn switch_forward(&mut self, t: &Topology, d: &Device, in_port: Option<usize>, vlan: VlanId, f: Frame, hops: u8) -> Result<(), String> {
        self.switch_forward_cos(t, d, in_port, vlan, f, hops, 0)
    }

    /// [`Sim::switch_forward`] with the 802.1p priority (CoS) tagged frames leave with.
    #[allow(clippy::too_many_arguments)]
    fn switch_forward_cos(
        &mut self,
        t: &Topology,
        d: &Device,
        in_port: Option<usize>,
        vlan: VlanId,
        f: Frame,
        hops: u8,
        cos: u8,
    ) -> Result<(), String> {
        let now = self.now;
        // A bundle is one port: learn on it, never send back into it, flood it once.
        let chm = self.chmap(t, d);
        let in_port = in_port.map(|p| chm.logical(p));
        let st = self.st(d.id);
        if let Some(p) = in_port
            && !f.src.is_group()
            && (st.macs.len() < MAX_MAC_ENTRIES || st.macs.contains_key(&(vlan.get(), f.src)))
        {
            st.macs.insert((vlan.get(), f.src), MacEntry { port: p, learned_us: now });
        }
        let known = if f.dst.is_group() {
            None
        } else {
            st.macs.get(&(vlan.get(), f.dst)).filter(|e| now.saturating_sub(e.learned_us) < mac_aging_us(d)).map(|e| e.port)
        };
        // The switch's own VLAN interface.
        if in_port.is_some()
            && f.ethertype != netlabcraft_wire::ipv6::ETHERTYPE_IPV6
            && let Some(svi) = up_ifaces(t, d).into_iter().find(|i| i.vlan == Some(vlan.get()))
        {
            if f.dst == svi.mac {
                return match f.ethertype {
                    ETHERTYPE_ARP => self.arp_in(t, d, &svi, &f.payload),
                    ETHERTYPE_IPV4 => self.ip_in(t, d, &svi, &f.payload),
                    other => Err(format!("ethertype 0x{other:04x} not understood")),
                };
            }
            if f.dst.is_broadcast() && f.ethertype == ETHERTYPE_ARP {
                let _ = self.arp_in(t, d, &svi, &f.payload);
            }
            // IPv4 broadcasts (a DHCP request, for one) reach the switch's own interface too,
            // and keep flooding the VLAN.
            if f.dst.is_broadcast() && f.ethertype == ETHERTYPE_IPV4 {
                let _ = self.ip_in(t, d, &svi, &f.payload);
            }
        }
        // IPv6 for the VLAN interface: its own address, or a group it may have joined (and
        // the frame still floods on).
        if in_port.is_some()
            && f.ethertype == netlabcraft_wire::ipv6::ETHERTYPE_IPV6
            && let Some(svi6) = v6::up_ifaces6(t, d).into_iter().find(|i| i.port == SVI_PORT && i.vlan == Some(vlan.get()))
        {
            if f.dst == svi6.mac {
                return self.ip6_on(t, d, &svi6, &f);
            }
            if f.dst.is_group() {
                let _ = self.ip6_on(t, d, &svi6, &f);
            }
        }
        // A controller tunnels frames for its centrally switched hosts to their APs.
        let (handled, tunnelled) = self.central_out(t, d, vlan, &f);
        if handled {
            return Ok(());
        }
        // IGMP snooping: multicast data and IGMP reports go only to member and router ports.
        let snooped = if known.is_none() { self.igmp_outs(d, vlan, &f) } else { None };
        let outs: Vec<usize> = match known {
            // An access point relays between hosts on its radio.
            Some(p) if Some(p) == in_port && !is_ap_radio(t, End { device: d.id, port: p }) => {
                return Err("destination is on the arrival port (filtered)".into());
            }
            Some(p) => vec![p],
            None => (0..d.ports.len())
                .filter(|&p| {
                    (Some(p) != in_port || is_ap_radio(t, End { device: d.id, port: p }))
                        && !chm.hidden(p)
                        && !chm.suspended(p)
                        && self.dot1x_carries(d, p, vlan).unwrap_or_else(|| carries(t, d, p, vlan))
                        && !vtp::pruned(t, d, p, vlan)
                        && snooped.as_ref().is_none_or(|s| s.contains(&p))
                })
                .collect(),
        };
        let outs: Vec<usize> = outs.into_iter().filter(|&p| self.stp_forwards(t, d.id, p, vlan)).collect();
        self.note_switch(d, vlan, known, &outs, f.dst);
        let mut sent = 0;
        for p in outs {
            let p = chm.pick_frame(p, &f, d.l2.load_balance);
            let Some(port) = d.ports.get(p) else { continue };
            let end = End { device: d.id, port: p };
            let trunk = t.is_trunk(end);
            // An access port tags its voice VLAN for the phone on it.
            let tag = if trunk {
                (port.switchport.native_vlan != vlan).then_some(vlan.get())
            } else {
                (port.switchport.voice_vlan == Some(vlan)).then_some(vlan.get())
            };
            let only = is_ap_radio(t, end).then_some(vlan);
            let mut bytes = f.retagged(tag).encode();
            netlabcraft_wire::qos::set_frame_pcp(&mut bytes, cos);
            if self.emit_hops_in(t, end, bytes, hops + 1, only) {
                sent += 1;
            }
        }
        if sent == 0 && !tunnelled && snooped.is_none() { Err(format!("no up port in VLAN {vlan} to forward to")) } else { Ok(()) }
    }

    /// Sends a frame out of a layer-3 interface: a port, or a switch's VLAN interface.
    fn l3_emit(&mut self, t: &Topology, d: &Device, ifc: &L3If, frame: Frame) {
        if loopback::is_loopback(ifc.port) {
            return;
        }
        if vpn::is_tunnel(ifc.port) {
            if frame.ethertype == ETHERTYPE_IPV4 {
                let _ = self.gre_out(t, d, ifc, frame.payload);
            }
            return;
        }
        if ifc.port == SVI_PORT {
            if let Some(v) = ifc.vlan.and_then(VlanId::new) {
                let _ = self.switch_forward(t, d, None, v, frame.retagged(None), 0);
            }
        } else {
            self.emit_frame(t, d, ifc.port, &frame);
        }
    }

    /// Sends a frame out of a port: as is on Ethernet, re-framed (HDLC or PPP) on serial.
    pub(crate) fn emit_frame(&mut self, t: &Topology, d: &Device, port: usize, frame: &Frame) {
        let end = End { device: d.id, port };
        match d.ports.get(port).filter(|p| ifname::is_serial(&p.name)) {
            Some(p) => {
                if let Ok(bytes) = netlabcraft_wire::serial::encode(framing(p), frame.ethertype, &frame.payload) {
                    self.emit(t, end, bytes);
                }
            }
            None => {
                self.emit(t, end, frame.encode());
            }
        }
    }

    // ---- hubs: physical-layer repeaters ----

    fn hub_in(&mut self, t: &Topology, d: &Device, in_port: usize, bytes: &[u8], hops: u8) -> Result<(), String> {
        if hops >= MAX_SWITCH_HOPS {
            self.storm = true;
            return Err(format!("loop: the frame crossed {MAX_SWITCH_HOPS} hubs or switches"));
        }
        let mut sent = 0;
        // A provider cloud passes a frame only to the port its arrival port is joined to.
        let cloud = d.catalogue_model().cloud();
        let partner = d.cloud_partner(in_port);
        if cloud && partner.is_none() {
            let name = d.ports.get(in_port).map_or("?", |p| p.name.as_str());
            return Err(format!("{name} is not joined to another port in the cloud"));
        }
        for p in (0..d.ports.len()).filter(|&p| p != in_port && (!cloud || Some(p) == partner)) {
            if self.emit_hops(t, End { device: d.id, port: p }, bytes.to_vec(), hops + 1) {
                sent += 1;
            }
        }
        if sent == 0 { Err("no other port is up".into()) } else { Ok(()) }
    }

    // ---- hosts and routers ----

    fn l3_in(&mut self, t: &Topology, d: &Device, in_port: usize, f: Frame) -> Result<(), String> {
        if f.ethertype == netlabcraft_wire::cell::ETHERTYPE_CELL {
            return self.cell_in(t, d, in_port, &f);
        }
        if f.ethertype == netlabcraft_wire::ipv6::ETHERTYPE_IPV6 {
            return self.ip6_in(t, d, in_port, &f);
        }
        // Spanning-tree BPDUs and LLDP stay on the link (neighbours are computed).
        if netlabcraft_wire::control::link_local(f.dst) {
            self.debug_link_local(d, in_port, &f);
            return Ok(());
        }
        // PPPoE discovery and session frames, which a dialer takes before it has an address.
        if f.ethertype == netlabcraft_wire::pppoe::ETHERTYPE_DISCOVERY || f.ethertype == netlabcraft_wire::pppoe::ETHERTYPE_SESSION {
            self.debug_pppoe(d, in_port, &f);
            return self.pppoe_in(t, d, in_port, &f);
        }
        // A host (or a router's `ip address dhcp` port) waiting for DHCP takes answers before
        // it has an address.
        if self.state.get(&d.id).is_some_and(|s| s.dhcp_xid.is_some() && (d.kind.is_host() || s.dhcp_port == Some(in_port)))
            && (f.dst.is_broadcast() || d.ports.get(in_port).is_some_and(|p| p.mac == f.dst))
            && let Some(msg) = dhcp_in_frame(&f)
        {
            return self.dhcp_client_in(d, msg);
        }
        let ifc = l3_ifaces_all(d).into_iter().find(|i| i.port == in_port && i.vlan == f.vlan).ok_or_else(|| match f.vlan {
            Some(v) => format!("no subinterface for VLAN {v}"),
            None => "the interface has no IP address".to_string(),
        })?;
        // Unicast to us, broadcast, or an IPv4 multicast group (the IP layer decides on those).
        let ipv4_group = f.dst.is_group() && f.dst.0[..3] == [0x01, 0x00, 0x5e] && f.ethertype == ETHERTYPE_IPV4;
        let virtual_mac = !f.dst.is_group()
            && f.dst != ifc.mac
            && (self.hsrp_active(t, d, Some(&ifc.name)).iter().any(|(_, m)| *m == f.dst) || self.fhrp_macs(t, d, &ifc.name).contains(&f.dst));
        if f.dst != ifc.mac && !f.dst.is_broadcast() && !ipv4_group && !virtual_mac {
            return Err("not addressed to this device".into());
        }
        self.note(if f.dst.is_group() {
            explain::Step::Broadcast { iface: ifc.name.clone() }
        } else {
            explain::Step::ForMe { iface: ifc.name.clone() }
        });
        // What is handled from here on, answers included, belongs to the interface's VRF.
        let saved = std::mem::replace(&mut self.cur_vrf, ifc.vrf.clone());
        let r = match f.ethertype {
            ETHERTYPE_ARP => self.arp_in(t, d, &ifc, &f.payload),
            ETHERTYPE_IPV4 => self.ip_in(t, d, &ifc, &f.payload),
            netlabcraft_wire::mpls::ETHERTYPE_MPLS => self.mpls_in(t, d, &ifc, &f.payload),
            other => Err(format!("ethertype 0x{other:04x} not understood")),
        };
        self.cur_vrf = saved;
        r
    }

    fn arp_in(&mut self, t: &Topology, d: &Device, ifc: &L3If, payload: &[u8]) -> Result<(), String> {
        let a = Arp::decode(payload).map_err(|e| e.to_string())?;
        if self.debug_on(d.id, DebugKind::Arp) {
            let line = if a.op == ArpOp::Request {
                format!("who has {}? {} ({}) asks on {}", a.target_ip, a.sender_ip, a.sender_mac.dotted(), ifc.name)
            } else {
                format!("{} is at {}, answer received on {}", a.sender_ip, a.sender_mac.dotted(), ifc.name)
            };
            self.debug_log(d.id, DebugKind::Arp, &line);
        }
        // An off-subnet sender is only accepted as the answer to our own question (a proxy
        // ARP reply for a route out of this interface).
        let asked = a.op == ArpOp::Reply && self.st(d.id).asked_mut(ifc.vrf.as_deref()).contains_key(&a.sender_ip);
        if !ifc.net.contains(a.sender_ip) && !asked {
            return Err(format!("ARP from {} is not on {}", a.sender_ip, ifc.net.network()));
        }
        // An HSRP virtual address this router is active for answers with the virtual MAC.
        let virtual_mac = match self.hsrp_active(t, d, Some(&ifc.name)).into_iter().find(|(ip, _)| *ip == a.target_ip).map(|(_, m)| m) {
            Some(m) => Some(m),
            None => self.fhrp_arp(t, d, &ifc.name, a.target_ip, a.sender_mac, a.op == ArpOp::Request),
        };
        let for_me = a.target_ip == ifc.net.addr
            || virtual_mac.is_some()
            || (nat_side(d, ifc) == Some(netlabcraft_model::NatSide::Outside) && Sim::nat_owns(d, ifc.vrf.as_deref(), a.target_ip))
            || (netlabcraft_model::firewall::is_firewall(d) && Sim::fw_owns(d, ifc, a.target_ip));
        let now = self.now;
        let st = self.st(d.id);
        let table = st.arp_mut(ifc.vrf.as_deref());
        if (for_me || table.contains_key(&a.sender_ip)) && (table.len() < MAX_ARP_ENTRIES || table.contains_key(&a.sender_ip)) {
            table.insert(a.sender_ip, ArpEntry { mac: a.sender_mac, learned_us: now, iface: ifc.name.clone() });
        }
        // Packets that were waiting for this address can go now.
        let ready: Vec<Pending> = {
            let (ready, keep) = std::mem::take(&mut st.pending).into_iter().partition(|p| p.next_hop == a.sender_ip && p.iface.name == ifc.name);
            st.pending = keep;
            ready
        };
        for p in ready {
            let frame = Frame { dst: a.sender_mac, src: p.iface.mac, vlan: p.iface.vlan, ethertype: ETHERTYPE_IPV4, payload: p.datagram };
            self.l3_emit(t, d, &p.iface, frame);
        }
        if !for_me {
            // Proxy ARP (RFC 1027, on by default on routers): answer for an address we route
            // out of another interface.
            let proxied = a.op == ArpOp::Request
                && d.kind == DeviceKind::Router
                && d.ports.get(ifc.port).is_some_and(|p| !p.proxy_arp_off)
                && !ifc.net.contains(a.target_ip)
                && self.route(t, d, a.target_ip).is_some_and(|(out, _)| out.name != ifc.name);
            // A central office server also answers for the mobile devices it admitted: they share
            // its pool's network, but a tower never carries one device's frames to another's
            // sector, so they reach each other through the server.
            let cell_proxy = a.op == ArpOp::Request
                && d.is_central_office()
                && a.target_ip != a.sender_ip
                && t.core_clients(d.id).iter().any(|(_, _, lease)| lease.address.addr == a.target_ip && ifc.net.contains(a.target_ip));
            if !proxied && !cell_proxy {
                return Err(format!("ARP for {}, not this device", a.target_ip));
            }
        }
        if a.op == ArpOp::Request {
            let mac = virtual_mac.unwrap_or(ifc.mac);
            let reply = Arp { op: ArpOp::Reply, sender_mac: mac, sender_ip: a.target_ip, target_mac: a.sender_mac, target_ip: a.sender_ip };
            // A GLBP gateway naming another router's forwarder sends from its own address, so
            // switches keep learning that MAC where its forwarder is.
            let src = if mac.0[..3] == [0x00, 0x07, 0xb4] && !self.fhrp_macs(t, d, &ifc.name).contains(&mac) { ifc.mac } else { mac };
            let frame = Frame { dst: a.sender_mac, src, vlan: ifc.vlan, ethertype: ETHERTYPE_ARP, payload: reply.encode() };
            self.l3_emit(t, d, ifc, frame);
        }
        Ok(())
    }

    fn ip_in(&mut self, t: &Topology, d: &Device, ifc: &L3If, payload: &[u8]) -> Result<(), String> {
        // A fragment of a datagram for this device waits for the rest (RFC 791 reassembly).
        let whole;
        let payload = if netlabcraft_wire::ipfrag::is_fragment(payload) && Sim::addressed_here(d, payload) {
            let now = self.now;
            match self.st(d.id).reasm.add(payload, now) {
                Ok(Some(w)) => {
                    self.bump(d.id, "reassembled");
                    whole = w;
                    &whole[..]
                }
                Ok(None) => {
                    self.bump(d.id, "fragments held for reassembly");
                    return Ok(());
                }
                Err(e) => return Err(format!("fragment dropped: {e}")),
            }
        } else {
            payload
        };
        let mut ip = Ipv4::decode(payload).map_err(|e| e.to_string())?;
        self.bump(d.id, "received");
        // IGMP and multicast data at a host.
        if ip.dst.is_multicast()
            && d.kind.is_host()
            && let Some(r) = self.host_multicast_in(t, d, ifc, ip.clone())
        {
            return r;
        }
        // Routing-protocol messages to the link's routers (OSPF, RIP); hosts ignore them.
        let udp_port = if ip.protocol == PROTO_UDP { Udp::decode(&ip.payload, ip.src, ip.dst).ok().map(|u| u.dst_port) } else { None };
        let rip = udp_port == Some(netlabcraft_wire::control::RIP_PORT);
        let hsrp = udp_port == Some(netlabcraft_wire::control::HSRP_PORT);
        let ospf_unicast = ip.protocol == netlabcraft_wire::control::PROTO_OSPF && ip.dst == ifc.net.addr;
        if (ip.dst.octets()[..3] == [224, 0, 0]) || (rip && ip.dst == Ipv4Addr::BROADCAST) || ospf_unicast {
            // A VRF's routing protocols run in its own simulation (see `vrf.rs`).
            if d.kind.is_host() || ifc.vrf.is_some() {
                return Ok(());
            }
            let debug = self.state.get(&d.id).map_or((false, false, false, false), |s| {
                (s.debug_on(DebugKind::Rip), s.debug_on(DebugKind::OspfHello), s.debug_on(DebugKind::OspfAdj), s.debug_on(DebugKind::OspfEvents))
            });
            if ip.protocol == netlabcraft_wire::control::PROTO_OSPF && d.ospf.is_some() && self.debug_on(d.id, DebugKind::OspfPacket) {
                let p = &ip.payload;
                let kind = match p.get(1) {
                    Some(1) => "hello",
                    Some(2) => "database description",
                    Some(3) => "link-state request",
                    Some(4) => "link-state update",
                    Some(5) => "link-state acknowledgement",
                    _ => "packet of an unknown type",
                };
                let word = |at: usize| p.get(at..at + 4).and_then(|b| <[u8; 4]>::try_from(b).ok());
                let rid = word(4).map_or("?".to_string(), |b| Ipv4Addr::from(b).to_string());
                let area = word(8).map_or(0, u32::from_be_bytes);
                let auth = p.get(14..16).and_then(|b| <[u8; 2]>::try_from(b).ok()).map_or(0, u16::from_be_bytes);
                let text = format!(
                    "{kind} from {} to {} on {}, {} bytes, router ID {rid}, area {area}, authentication type {auth}",
                    ip.src,
                    ip.dst,
                    ifc.name,
                    p.len()
                );
                self.debug_log(d.id, DebugKind::OspfPacket, &text);
            }
            // Message-digest packets carry a sequence number that never goes back: one below the
            // highest heard from that sender under that key is a replay and is thrown away.
            if ip.protocol == netlabcraft_wire::control::PROTO_OSPF
                && d.ospf.is_some()
                && let Some(netlabcraft_wire::control::OspfAuth::Md5 { key_id, seq, .. }) = netlabcraft_wire::control::ospf_auth_of(&ip.payload)
                && ospf::auth_problem(d, ifc, &ip.payload, self.clock(d.id).0).is_none()
            {
                let key = (ifc.name.clone(), ip.src, key_id);
                let last = self.state.get(&d.id).and_then(|s| s.ospf_seq.get(&key).copied());
                if let Some(why) = ospf::replay_problem(last, &ip.payload) {
                    let state = self.st(d.id);
                    state.ospf_replays = state.ospf_replays.saturating_add(1);
                    if debug.2 || debug.3 {
                        self.log(d.id, &format!("OSPF packet: dropped from {} on {}: {why}", ip.src, ifc.name));
                    }
                    return Ok(());
                }
                self.st(d.id).ospf_seq.insert(key, seq);
            }
            if ip.protocol == netlabcraft_wire::control::PROTO_OSPF && d.ospf.is_some() {
                self.ospf_rx(t, d, ifc, &ip);
            }
            if (debug.1 || debug.2 || debug.3)
                && ip.protocol == netlabcraft_wire::control::PROTO_OSPF
                && d.ospf.is_some()
                && let Ok(h) = netlabcraft_wire::control::OspfHello::decode(&ip.payload)
            {
                if debug.1 {
                    let msg = format!(
                        "OSPF hello: from {} (router ID {}, area {}) on {}, {} neighbour{} listed",
                        ip.src,
                        h.router_id,
                        h.area,
                        ifc.name,
                        h.neighbors.len(),
                        if h.neighbors.len() == 1 { "" } else { "s" }
                    );
                    self.log(d.id, &msg);
                }
                // Why the sender can't become a neighbour: an adjacency matter, and (when the
                // hello was rejected) an event too.
                let problem = ospf::auth_problem(d, ifc, &ip.payload, self.clock(d.id).0)
                    .map(|why| format!("authentication fails: {why}"))
                    .or_else(|| ospf::hello_problem(d, ifc, &h));
                if let Some(why) = problem {
                    if debug.1 {
                        self.log(d.id, &format!("OSPF hello: no adjacency with {} on {}: {why}", ip.src, ifc.name));
                    }
                    if debug.2 {
                        self.log(d.id, &format!("OSPF adjacency: {} on {} stays Down: {why}", h.router_id, ifc.name));
                    }
                    if debug.3 {
                        self.log(d.id, &format!("OSPF event: hello from {} on {} rejected, no neighbour state is created", ip.src, ifc.name));
                    }
                }
            }
            if ip.protocol == netlabcraft_wire::eigrp::PROTO_EIGRP
                && d.eigrp.is_some()
                && self.state.get(&d.id).is_some_and(|s| s.debug_on(DebugKind::Eigrp))
                && let Ok(p) = netlabcraft_wire::eigrp::EigrpPacket::decode(&ip.payload)
            {
                let msg = match netlabcraft_wire::eigrp::EigrpHello::decode(&ip.payload) {
                    Ok(h) => format!("EIGRP debug: hello from {} on {}, AS {}, hold time {} s", ip.src, ifc.name, h.asn, h.hold_secs),
                    Err(_) if p.opcode == netlabcraft_wire::eigrp::OPCODE_HELLO => {
                        format!("EIGRP debug: acknowledgement of {} from {} on {}, AS {}", p.ack, ip.src, ifc.name, p.asn)
                    }
                    Err(_) => format!(
                        "EIGRP debug: {} #{} from {} on {}, AS {}, {} route{}",
                        netlabcraft_wire::eigrp::opcode_name(p.opcode),
                        p.seq,
                        ip.src,
                        ifc.name,
                        p.asn,
                        p.routes().count(),
                        if p.routes().count() == 1 { "" } else { "s" }
                    ),
                };
                self.log(d.id, &msg);
            }
            if debug.0 && rip && d.rip.is_some() {
                let entries = Udp::decode(&ip.payload, ip.src, ip.dst).ok().and_then(|u| netlabcraft_wire::control::rip_decode(&u.payload).ok());
                if let Some((v, routes)) = entries {
                    let listed: Vec<String> = routes
                        .iter()
                        .take(8)
                        .map(|r| {
                            let tag = if r.tag == 0 { String::new() } else { format!(" tag {}", r.tag) };
                            format!("{}/{} metric {}{tag}", r.net, netlabcraft_core::mask_to_prefix(r.mask).unwrap_or(0), r.metric)
                        })
                        .collect();
                    let more = if routes.len() > 8 { format!(" and {} more", routes.len() - 8) } else { String::new() };
                    self.log(d.id, &format!("RIP debug: version {v} update from {} on {}: {}{more}", ip.src, ifc.name, listed.join(", ")));
                }
            }
            if ip.protocol == netlabcraft_wire::pim::PROTO_PIM
                && d.pim.routing
                && self.debug_on(d.id, DebugKind::Pim)
                && let Ok(m) = netlabcraft_wire::pim::Pim::decode(&ip.payload)
            {
                self.debug_log(d.id, DebugKind::Pim, &format!("{} from {} on {}", m.describe(), ip.src, ifc.name));
            }
            if hsrp
                && self.debug_on(d.id, DebugKind::Standby)
                && let Some(h) =
                    Udp::decode(&ip.payload, ip.src, ip.dst).ok().and_then(|u| netlabcraft_wire::control::HsrpHello::decode(&u.payload).ok())
            {
                let who = if h.active { "the active router" } else { "the standby router" };
                self.debug_log(
                    d.id,
                    DebugKind::Standby,
                    &format!(
                        "hello from {} on {}: {who} of group {} (virtual address {}, priority {})",
                        ip.src, ifc.name, h.group, h.virtual_ip, h.priority
                    ),
                );
            }
            if ip.protocol == netlabcraft_wire::vrrp::PROTO_VRRP
                && self.debug_on(d.id, DebugKind::Vrrp)
                && let Ok(v) = netlabcraft_wire::vrrp::Vrrp::decode(&ip.payload, ip.src, ip.dst)
            {
                self.debug_log(
                    d.id,
                    DebugKind::Vrrp,
                    &format!("advertisement from {} on {}: group {}, priority {}, version {}", ip.src, ifc.name, v.vrid, v.priority, v.version),
                );
            }
            return match (ip.protocol, rip) {
                (netlabcraft_wire::control::PROTO_OSPF, _) if d.ospf.is_some() => Ok(()),
                (netlabcraft_wire::control::PROTO_OSPF, _) => Err("OSPF is not running here".into()),
                (netlabcraft_wire::eigrp::PROTO_EIGRP, _) if d.eigrp.is_some() => Ok(()),
                (netlabcraft_wire::eigrp::PROTO_EIGRP, _) => Err("EIGRP is not running here".into()),
                (netlabcraft_wire::pim::PROTO_PIM, _) if d.pim.routing => Ok(()),
                (netlabcraft_wire::pim::PROTO_PIM, _) => Err("multicast routing is off here".into()),
                (netlabcraft_wire::igmp::PROTO_IGMP, _) => Ok(()),
                (netlabcraft_wire::vrrp::PROTO_VRRP, _) if !d.fhrp.vrrp.is_empty() => Ok(()),
                (netlabcraft_wire::vrrp::PROTO_VRRP, _) => Err("VRRP is not running here".into()),
                (_, true) if d.rip.is_some() => Ok(()),
                (_, true) => Err("RIP is not running here".into()),
                _ if hsrp => Ok(()),
                _ => Err(format!("not listening to {}", ip.dst)),
            };
        }
        if netlabcraft_model::firewall::is_firewall(d) {
            return self.fw_ip_in(t, d, ifc, ip, payload);
        }
        // Multicast data at a router that may route it.
        if ip.dst.is_multicast() && d.routes_ip() {
            return self.mcast_in(t, d, ifc, ip);
        }
        let mut from_outside = false;
        let marked;
        let mut payload = payload;
        // The reply of a session classic inspection opened passes the access lists.
        let inspected = d.routes_ip() && self.cbac_return(d, &ip, payload)?;
        if d.routes_ip() {
            if !inspected {
                self.acl_check(t, d, ifc, &ip, payload, true)?;
                self.note_acl(d, ifc, true);
            }
            // An input service policy: may re-mark the packet, or police it away.
            if !d.qos.applied.is_empty() {
                marked = self.qos_apply(d, &ifc.name, true, payload.to_vec()).inspect_err(|_| self.count_qos_drop(d, ifc.port, true))?;
                payload = &marked;
            }
            // NAT, outside to inside: undo the translation before deciding where it goes.
            if nat_side(d, ifc) == Some(netlabcraft_model::NatSide::Outside)
                && let Some(back) = self.nat_untranslate(d, &ip)
            {
                self.note(explain::Step::NatIn { from: ip.dst, to: back.dst });
                ip = back;
                from_outside = true;
            }
        }
        let mine = l3_ifaces_all(d).iter().any(|i| i.vrf == ifc.vrf && i.net.addr == ip.dst)
            || self.hsrp_active(t, d, None).iter().any(|(v, _)| *v == ip.dst)
            || self.ra_owns(d, ip.dst);
        if mine || ip.dst == Ipv4Addr::BROADCAST || (ifc.net.prefix < 31 && ip.dst == ifc.net.broadcast()) {
            if mine {
                self.zfw_check(d, Some(ifc), None, &ip, payload)?;
            }
            self.note(explain::Step::Delivered { dst: ip.dst });
            return self.local_in(t, d, ifc, ip);
        }
        // A VRRP master that doesn't own the virtual address takes no packets for it (accept
        // mode off, RFC 5798 §6.4.3); it only forwards what is sent through it.
        if !d.fhrp.vrrp.is_empty() && self.fhrp_roles(t).vrrp.get(&d.id).into_iter().flatten().any(|r| r.virtual_ip == ip.dst && !r.owner) {
            return Err(format!("VRRP: {} is a virtual address this router doesn't own; it takes no packets for it (accept mode off)", ip.dst));
        }
        if !d.routes_ip() {
            return Err(format!("{} is not this device's address", ip.dst));
        }
        if ip.ttl <= 1 {
            self.bump(d.id, "TTL expired");
            self.icmp_error(t, d, ifc, &ip, Icmp::TimeExceeded { original: Icmp::quote(payload) });
            return Err("TTL expired in transit".into());
        }
        let fwd = Ipv4 { ttl: ip.ttl - 1, ..ip.clone() };
        // For a remote-access VPN client's address: sealed into its tunnel instead of routed.
        if d.kind == DeviceKind::Router
            && let Some(r) = self.ra_forward(t, d, &fwd)
        {
            self.bump(d.id, "forwarded");
            return r;
        }
        let debug = self.debug_packet_wanted(d, &ip);
        // Policy-based routing decides before the routing table is asked.
        let policy = self.policy_route(t, d, Some(ifc), &ip);
        let mark = policy.as_ref().and_then(|p| p.dscp);
        let routed = match policy.and_then(|p| p.route) {
            Some(r) => Some(r),
            None => self.route_flow(t, d, ip.src, ip.dst),
        };
        match routed {
            Some((out, nh)) => {
                if debug {
                    let via = if nh == ip.dst { String::new() } else { format!(" via {nh}") };
                    self.log(d.id, &format!("IP debug: {} → {}, in {}, routed out {}{via}", ip.src, ip.dst, ifc.name, out.name));
                }
                self.note(explain::Step::Routed { dst: ip.dst, out: out.name.clone(), via: (nh != ip.dst).then_some(nh), ttl: fwd.ttl });
                self.zfw_check(d, Some(ifc), Some(&out), &ip, payload)?;
                if !inspected {
                    self.acl_check(t, d, &out, &ip, payload, false)?;
                    self.note_acl(d, &out, false);
                }
                self.cbac_open(d, ifc, &out, &ip, payload);
                let mut fwd = fwd;
                if !from_outside
                    && nat_side(d, ifc) == Some(netlabcraft_model::NatSide::Inside)
                    && nat_side(d, &out) == Some(netlabcraft_model::NatSide::Outside)
                    && let Some(tr) = self.nat_translate(d, &fwd)?
                {
                    self.note(explain::Step::NatOut { from: fwd.src, to: tr.src });
                    fwd = tr;
                }
                self.bump(d.id, "forwarded");
                self.netflow_note(d, ifc, &out, nh, &ip, payload.len());
                let mut bytes = netlabcraft_wire::ipfrag::keep_fragment_bits(payload, qos::keep_ds(payload, fwd.encode()));
                if let Some(m) = mark {
                    let _ = netlabcraft_wire::qos::set_dscp(&mut bytes, m);
                }
                // `ip tcp adjust-mss` on either interface: SYNs announce no more than that.
                let mss = [&ifc.name, &out.name].iter().filter_map(|n| d.security.adjust_mss.get(n.as_str()).copied()).min();
                if let Some(m) = mss
                    && let Some(c) = netlabcraft_wire::ipfrag::clamp_mss(&bytes, m)
                {
                    self.bump(d.id, "TCP MSS adjusted");
                    bytes = c;
                }
                self.transmit(t, d, &out, nh, bytes)
            }
            None => {
                self.bump(d.id, "no route");
                if debug {
                    self.log(d.id, &format!("IP debug: {} → {}, in {}, no route: dropped", ip.src, ip.dst, ifc.name));
                }
                self.icmp_error(t, d, ifc, &ip, Icmp::Unreachable { code: netlabcraft_wire::UNREACH_NET, original: Icmp::quote(payload) });
                Err(format!("no route to {}", ip.dst))
            }
        }
    }

    fn local_in(&mut self, t: &Topology, d: &Device, ifc: &L3If, ip: Ipv4) -> Result<(), String> {
        self.bump(
            d.id,
            match (ip.protocol, ip.payload.first()) {
                (PROTO_ICMP, Some(8)) => "delivered: ICMP echo request",
                (PROTO_ICMP, Some(0)) => "delivered: ICMP echo reply",
                (PROTO_ICMP, _) => "delivered: ICMP other",
                (PROTO_TCP, _) => "delivered: TCP",
                (PROTO_UDP, _) => "delivered: UDP",
                _ => "delivered: other",
            },
        );
        if ip.protocol == netlabcraft_wire::pim::PROTO_PIM && d.routes_ip() {
            return self.pim_unicast_in(t, d, &ip);
        }
        if hostfw::blocks4(d, &ip) {
            self.bump(d.id, "dropped by the firewall");
            return Err(format!("dropped by this device's firewall (from {})", ip.src));
        }
        if ip.protocol == netlabcraft_wire::vpn::PROTO_ESP
            && let Some(r) = if d.kind == DeviceKind::Router { self.ra_server_in(t, d, ifc, &ip) } else { self.ra_client_in(t, d, ifc, &ip) }
        {
            return r;
        }
        if d.kind == DeviceKind::Router && ip.protocol == netlabcraft_wire::vpn::PROTO_GRE {
            return self.gre_in(t, d, &ip);
        }
        if d.kind == DeviceKind::Router && (ip.protocol == netlabcraft_wire::vpn::PROTO_ESP || ip.protocol == netlabcraft_wire::ah::PROTO_AH) {
            return self.esp_in(t, d, ifc, &ip);
        }
        if ip.protocol == PROTO_TCP {
            return self.tcp_in(t, d, &ip);
        }
        if ip.protocol == PROTO_UDP {
            let u = Udp::decode(&ip.payload, ip.src, ip.dst).map_err(|e| e.to_string())?;
            if d.kind == DeviceKind::Router && u.dst_port == netlabcraft_wire::ike::ISAKMP_PORT && u.src_port == netlabcraft_wire::ike::ISAKMP_PORT {
                return self.ike_in(t, d, &ip, &u.payload);
            }
            if let Some(r) = self.voice_udp_in(t, d, &ip, &u) {
                return r;
            }
            if u.src_port == netlabcraft_wire::radius::RADIUS_PORT && self.dot1x_wired.contains_key(&u.dst_port) {
                return self.dot1x_radius_answer(t, d, &u);
            }
            if let Some(r) = self.wlan_udp_in(t, d, &ip, &u) {
                return r;
            }
            if let Some(r) = self.mgmt_udp_in(t, d, ifc, &ip, &u) {
                return r;
            }
            if let Some(r) = self.ra_udp_in(t, d, ifc, &ip, &u) {
                return r;
            }
            return match (u.dst_port, d.kind) {
                (dhcp::SERVER_PORT, k) if k == DeviceKind::Router || (k == DeviceKind::Switch && d.routes_ip()) => {
                    let msg = Dhcp::decode(&u.payload).map_err(|e| e.to_string())?;
                    // RFC 3046 §2.1.1 and §2.2: relay information with no relay address came
                    // from a switch on the client's segment; only a trusted interface takes it.
                    let client = matches!(msg.kind, DhcpKind::Discover | DhcpKind::Request | DhcpKind::Release);
                    let trusted = d.l2.relay_trust_all || d.ports.get(ifc.port).is_some_and(|p| p.l2.relay_trusted);
                    if client && msg.relay.is_unspecified() && msg.relay_info.is_some() && !trusted {
                        return Err(format!(
                            "DHCP {}: relay information (option 82) with relay address 0.0.0.0 on untrusted {}; dropped (`ip dhcp relay information trusted` takes it)",
                            msg.kind.name(),
                            ifc.name
                        ));
                    }
                    match msg.kind {
                        DhcpKind::Offer | DhcpKind::Ack | DhcpKind::Nak => self.dhcp_relay_down(t, d, msg),
                        _ if msg.relay.is_unspecified() => {
                            let helpers = helpers_of(d, ifc);
                            let local_pool = d.dhcp_pools.iter().any(|p| p.vrf == ifc.vrf && p.network.is_some_and(|n| n.contains(ifc.net.addr)));
                            if !helpers.is_empty() && !local_pool {
                                self.dhcp_relay_up(t, d, ifc, msg, &helpers)
                            } else {
                                self.dhcp_server_in(t, d, ifc, msg)
                            }
                        }
                        _ => self.dhcp_server_in(t, d, ifc, msg),
                    }
                }
                (dhcp::SERVER_PORT, DeviceKind::Server) if d.services.dhcp.on => {
                    let msg = Dhcp::decode(&u.payload).map_err(|e| e.to_string())?;
                    match msg.kind {
                        DhcpKind::Discover | DhcpKind::Request | DhcpKind::Release => self.dhcp_server_in(t, d, ifc, msg),
                        _ => Err("not a client message".into()),
                    }
                }
                (dns::PORT, DeviceKind::Server) if d.services.dns.on => {
                    let q = dns::Dns::decode(&u.payload).map_err(|e| e.to_string())?;
                    if q.response {
                        return Err("a DNS answer sent to a server".into());
                    }
                    let found = d.services.dns.lookup(&q.name);
                    let ans = dns::Dns {
                        id: q.id,
                        response: true,
                        rcode: if found.is_some() { 0 } else { dns::NXDOMAIN },
                        name: q.name,
                        answers: found.into_iter().collect(),
                    };
                    let src = if ip.dst == Ipv4Addr::BROADCAST { ifc.net.addr } else { ip.dst };
                    let reply = Udp { src_port: dns::PORT, dst_port: u.src_port, payload: ans.encode() };
                    let out = Ipv4 {
                        id: self.ip_id(),
                        ttl: default_ttl(d.kind),
                        protocol: PROTO_UDP,
                        src,
                        dst: ip.src,
                        payload: reply.encode(src, ip.src),
                    };
                    self.send_ip(t, d, out)
                }
                (port, k) if (k.is_host() || matches!(k, DeviceKind::Router | DeviceKind::Switch)) && u.src_port == dns::PORT => {
                    let ans = dns::Dns::decode(&u.payload).map_err(|e| e.to_string())?;
                    let st = self.st(d.id);
                    if st.dns_wait != Some((port, ans.id)) {
                        return Err("DNS answer nobody asked for".into());
                    }
                    st.dns_answer = Some(ans);
                    Ok(())
                }
                (dhcp::CLIENT_PORT, k) if k.is_host() => {
                    let msg = Dhcp::decode(&u.payload).map_err(|e| e.to_string())?;
                    self.dhcp_client_in(d, msg)
                }
                (port, _) => Err(format!("no service on UDP port {port}")),
            };
        }
        if ip.protocol != PROTO_ICMP {
            return Err(format!("no service for IP protocol {}", ip.protocol));
        }
        let icmp = Icmp::decode(&ip.payload).map_err(|e| e.to_string())?;
        let now = self.now;
        let mut note = |id: u16, seq: u16, kind: IcmpKind| {
            let st = self.st(d.id);
            if st.icmp.len() < 4_096 {
                st.icmp.push(IcmpEvent { at: now, from: ip.src, id, seq, kind });
            }
        };
        match icmp {
            Icmp::EchoRequest { id, seq, data } => {
                if self.state.get(&d.id).is_some_and(|s| s.debug_on(DebugKind::Icmp)) {
                    self.log(d.id, &format!("ICMP debug: echo request from {} to {} (id {id}, seq {seq})", ip.src, ip.dst));
                }
                let src = if ip.dst == Ipv4Addr::BROADCAST || ip.dst == ifc.net.broadcast() || ip.dst.is_multicast() { ifc.net.addr } else { ip.dst };
                let reply = Ipv4 {
                    id: self.ip_id(),
                    ttl: default_ttl(d.kind),
                    protocol: PROTO_ICMP,
                    src,
                    dst: ip.src,
                    payload: Icmp::EchoReply { id, seq, data }.encode(),
                };
                self.send_ip_df(t, d, reply, false)
            }
            Icmp::EchoReply { id, seq, .. } => {
                note(id, seq, IcmpKind::Reply);
                if self.state.get(&d.id).is_some_and(|s| s.debug_on(DebugKind::Icmp)) {
                    self.log(d.id, &format!("ICMP debug: echo reply from {} (id {id}, seq {seq})", ip.src));
                }
                Ok(())
            }
            Icmp::TimeExceeded { original } => {
                if let Some((id, seq)) = Icmp::quoted_echo(&original) {
                    note(id, seq, IcmpKind::TimeExceeded);
                }
                Ok(())
            }
            Icmp::Unreachable { code, original } => {
                if let Some((id, seq)) = Icmp::quoted_echo(&original) {
                    note(id, seq, IcmpKind::Unreachable(code));
                }
                if code == netlabcraft_wire::ipfrag::UNREACH_FRAG_NEEDED {
                    self.pmtu_learn(t, d, &ip.payload);
                }
                Ok(())
            }
        }
    }

    /// Sends an ICMP error about `offending` back to its source. Never about another ICMP error.
    fn icmp_error(&mut self, t: &Topology, d: &Device, ifc: &L3If, offending: &Ipv4, msg: Icmp) {
        if offending.protocol == PROTO_ICMP && !matches!(Icmp::decode(&offending.payload), Ok(Icmp::EchoRequest { .. } | Icmp::EchoReply { .. })) {
            return;
        }
        // `no ip unreachables` on the interface the packet came in by keeps the router from sending
        // destination-unreachable messages (time-exceeded ones are another setting's business).
        if matches!(msg, Icmp::Unreachable { .. })
            && d.knobs.iface.get(&ifc.name).and_then(|lines| lines.get("ip unreachables")).is_some_and(|l| l.starts_with("no "))
        {
            return;
        }
        // `ip icmp rate-limit unreachable MS`: at most one destination-unreachable message per interval.
        if matches!(msg, Icmp::Unreachable { .. })
            && let Some(ms) = knob_number(d, "ip icmp rate-limit unreachable").filter(|ms| *ms > 0)
        {
            let now = self.now;
            let st = self.st(d.id);
            if st.last_unreachable_us.is_some_and(|last| now.saturating_sub(last) < ms.saturating_mul(1_000)) {
                return;
            }
            st.last_unreachable_us = Some(now);
        }
        let err =
            Ipv4 { id: self.ip_id(), ttl: default_ttl(d.kind), protocol: PROTO_ICMP, src: ifc.net.addr, dst: offending.src, payload: msg.encode() };
        let _ = self.send_ip(t, d, err);
    }

    fn ip_id(&mut self) -> u16 {
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        self.next_ip_id
    }

    /// Routes and sends a datagram this device originates.
    fn send_ip(&mut self, t: &Topology, d: &Device, ip: Ipv4) -> Result<(), String> {
        self.send_ip_df(t, d, ip, true)
    }

    /// Routes and sends a datagram this device originates, with "don't fragment" set or not.
    fn send_ip_df(&mut self, t: &Topology, d: &Device, ip: Ipv4, df: bool) -> Result<(), String> {
        let origin = self.begin_origin();
        let r = self.send_ip_df_now(t, d, ip, df);
        self.end_origin(origin);
        r
    }

    fn send_ip_df_now(&mut self, t: &Topology, d: &Device, ip: Ipv4, df: bool) -> Result<(), String> {
        self.bump(d.id, "sent");
        if let Some(r) = self.ra_out(t, d, &ip, df) {
            return r;
        }
        // A host sends to a group straight out of its interface, with the group's own address.
        if ip.dst.is_multicast() && d.kind.is_host() {
            return self.send_multicast(t, d, &ip);
        }
        if ip.dst.is_multicast() && d.routes_ip() {
            return self.mcast_originate(t, d, ip);
        }
        let policy = self.policy_route(t, d, None, &ip);
        let mark = policy.as_ref().and_then(|p| p.dscp);
        let routed = match policy.and_then(|p| p.route) {
            Some(r) => Some(r),
            None => self.route_flow(t, d, ip.src, ip.dst),
        };
        let (out, nh) = routed.ok_or_else(|| format!("no route to {}", ip.dst))?;
        self.note_sends(ip.dst, &out, nh, ip.ttl);
        let mut raw = ip.encode();
        if let Some(m) = mark {
            let _ = netlabcraft_wire::qos::set_dscp(&mut raw, m);
        }
        if !df {
            netlabcraft_wire::ipfrag::set_dont_fragment(&mut raw, false);
        }
        self.zfw_check(d, None, Some(&out), &ip, &raw)?;
        self.transmit(t, d, &out, nh, raw)
    }

    /// Puts a datagram on the wire towards `nh`, resolving its MAC with ARP first.
    fn transmit(&mut self, t: &Topology, d: &Device, out: &L3If, nh: Ipv4Addr, datagram: Vec<u8>) -> Result<(), String> {
        // A loopback has nothing behind it: only its own address answers.
        if loopback::is_loopback(out.port) {
            return Err(format!("{nh} is not on {} (a loopback reaches no other address)", out.name));
        }
        // The IP MTU (`ip mtu`, else the default): larger datagrams are fragmented, or refused
        // when they say "don't fragment".
        let mtu = mtu::ip_mtu(d, out);
        // A PPPoE session carries at most 1,492 bytes of IP.
        let mtu = match self.pppoe_peer(t, d, out, nh) {
            Some(p) => mtu.min(p.mtu),
            None => mtu,
        };
        if datagram.len() > usize::from(mtu) {
            return self.transmit_mtu(t, d, out, nh, datagram, mtu);
        }
        // A packet that follows a route imported from a VPN goes out as an MPLS frame.
        let datagram = match self.mpls_impose(t, d, out, nh, datagram) {
            Ok(()) => return Ok(()),
            Err(back) => back,
        };
        // Into a GRE tunnel: encapsulated and routed again.
        if vpn::is_tunnel(out.port) {
            let datagram = if d.qos.applied.is_empty() {
                datagram
            } else {
                self.qos_apply(d, &out.name, false, datagram).inspect_err(|_| self.count_qos_drop(d, out.port, false))?
            };
            return self.gre_out(t, d, out, datagram);
        }
        // Protected by a crypto map on this interface: sent to the IPsec peer as ESP.
        if (!d.crypto.applied.is_empty() || vpn::has_protected_tunnel(d))
            && let Some((mut esp, peer)) = self.crypto_out(t, d, out, &datagram)?
        {
            let (o2, nh2) = self.route(t, d, peer).ok_or_else(|| format!("no route to IPsec peer {peer}"))?;
            self.esp_fits(t, d, &o2, &datagram, &mut esp)?;
            return self.transmit(t, d, &o2, nh2, esp);
        }
        // An output service policy, on the packet as it goes on the wire.
        self.tx_delay = 0;
        let datagram = if d.qos.applied.is_empty() {
            datagram
        } else {
            self.qos_apply(d, &out.name, false, datagram).inspect_err(|_| self.count_qos_drop(d, out.port, false))?
        };
        // A PPPoE session peer: a PPP packet in a session frame, no address to resolve.
        if self.pppoe_tx(t, d, out, nh, &datagram) {
            return Ok(());
        }
        // A serial link is point to point: no address to resolve.
        if out.port != SVI_PORT && t.is_serial(End { device: d.id, port: out.port }) {
            let frame = Frame { dst: MacAddr::BROADCAST, src: out.mac, vlan: None, ethertype: ETHERTYPE_IPV4, payload: datagram };
            self.l3_emit(t, d, out, frame);
            return Ok(());
        }
        if nh == Ipv4Addr::BROADCAST || (out.net.prefix < 31 && nh == out.net.broadcast()) {
            let frame = Frame { dst: MacAddr::BROADCAST, src: out.mac, vlan: out.vlan, ethertype: ETHERTYPE_IPV4, payload: datagram };
            self.l3_emit(t, d, out, frame);
            return Ok(());
        }
        let now = self.now;
        let known = self
            .st(d.id)
            .arp_mut(out.vrf.as_deref())
            .get(&nh)
            .filter(|e| now.saturating_sub(e.learned_us) < ARP_AGING_US && e.iface == out.name)
            .map(|e| e.mac);
        if let Some(mac) = known {
            self.note(explain::Step::ArpKnown { ip: nh, mac });
            let frame = Frame { dst: mac, src: out.mac, vlan: out.vlan, ethertype: ETHERTYPE_IPV4, payload: datagram };
            self.l3_emit(t, d, out, frame);
            return Ok(());
        }
        // A notification the device itself raises (a trap) waits too: it is sent only once.
        let host = !d.routes_ip() || self.hold_for_arp;
        self.note(explain::Step::ArpAsk { ip: nh, iface: out.name.clone() });
        let st = self.st(d.id);
        st.pending.retain(|p| now.saturating_sub(p.since) < ARP_WAIT_US);
        // Hosts hold the packet until ARP answers; routers drop it, as real routers do.
        if host && st.pending.len() < MAX_PENDING {
            st.pending.push(Pending { next_hop: nh, iface: out.clone(), datagram, since: now });
        }
        let asked = st.asked_mut(out.vrf.as_deref());
        let ask = asked.get(&nh).is_none_or(|at| now.saturating_sub(*at) >= ARP_RETRY_US);
        if ask {
            if asked.len() > MAX_ARP_ENTRIES {
                asked.clear();
            }
            asked.insert(nh, now);
            let req = Arp { op: ArpOp::Request, sender_mac: out.mac, sender_ip: out.net.addr, target_mac: MacAddr::ZERO, target_ip: nh };
            let frame = Frame { dst: MacAddr::BROADCAST, src: out.mac, vlan: out.vlan, ethertype: ETHERTYPE_ARP, payload: req.encode() };
            self.l3_emit(t, d, out, frame);
            self.debug_log(d.id, DebugKind::Arp, &format!("asking who has {nh} on {}", out.name));
        }
        if host { Ok(()) } else { Err(format!("waiting for ARP of {nh}; packet dropped")) }
    }

    // ---- DHCP ----

    /// The address a pool gives `mac`: its current lease, else the address it already uses
    /// (leases aren't saved with the lab), else the first free one. Like real servers, an
    /// address some device already uses is never offered (conflict detection).
    fn dhcp_pick(
        &self,
        t: &Topology,
        d: &Device,
        pool: &netlabcraft_model::DhcpPool,
        mac: MacAddr,
        allowed: Option<&[Ipv4Addr]>,
    ) -> Option<Ipv4Addr> {
        let net = pool.network?.network();
        let vrf = pool.vrf.as_deref();
        let leases = self.state.get(&d.id).and_then(|s| s.leases_in(vrf));
        let elsewhere = self.state.get(&d.id).map(|s| s.leased_elsewhere(vrf)).unwrap_or_default();
        if let Some((ip, _)) = leases.and_then(|l| l.iter().find(|(ip, l)| l.mac == mac && net.contains(**ip))) {
            return Some(*ip);
        }
        let in_use: Vec<(Ipv4Addr, MacAddr)> = t
            .devices
            .iter()
            .flat_map(|x| {
                x.ports
                    .iter()
                    .flat_map(|p| p.ip.map(|n| (n.addr, p.mac)).into_iter().chain(p.subifs.iter().filter_map(|s| s.ip.map(|n| (n.addr, p.mac)))))
                    .chain(x.svis.iter().filter_map(|s| s.ip.map(|n| (n.addr, svi_mac(x)))))
            })
            .filter(|held| !elsewhere.contains(held))
            .collect();
        if let Some((ip, _)) =
            in_use.iter().find(|(ip, m)| *m == mac && net.contains(*ip) && leases.is_none_or(|l| l.get(ip).is_none_or(|x| x.mac == mac)))
        {
            return Some(*ip);
        }
        let mut mine: Vec<Ipv4Addr> = l3_ifaces(d).iter().map(|i| i.net.addr).collect();
        mine.extend(in_use.iter().map(|(ip, _)| *ip));
        if let Some(list) = allowed {
            return list.iter().copied().find(|ip| !mine.contains(ip) && leases.is_none_or(|l| !l.contains_key(ip)));
        }
        let first = u32::from(net.addr).saturating_add(1);
        let last = u32::from(net.broadcast()).saturating_sub(1);
        (first..=last).take(MAX_POOL_SCAN as usize).map(Ipv4Addr::from).find(|ip| {
            !mine.contains(ip)
                && !d.dhcp_excluded.iter().any(|(a, b)| (u32::from(*a)..=u32::from(*b)).contains(&u32::from(*ip)))
                && leases.is_none_or(|l| !l.contains_key(ip))
        })
    }

    fn dhcp_server_in(&mut self, t: &Topology, d: &Device, ifc: &L3If, msg: Dhcp) -> Result<(), String> {
        let anchor = if msg.relay.is_unspecified() { ifc.net.addr } else { msg.relay };
        // A server's pools are ranges (start address, count); a router's are whole networks.
        let (pool, allowed): (netlabcraft_model::DhcpPool, Option<Vec<Ipv4Addr>>) = if d.kind == DeviceKind::Server {
            let sp = d
                .services
                .dhcp
                .pools
                .iter()
                .find(|p| Ipv4Net::with_mask(p.start, p.mask).is_ok_and(|n| n.contains(anchor)))
                .ok_or_else(|| format!("no DHCP pool for {}", ifc.net.network()))?;
            let net = Ipv4Net::with_mask(sp.start, sp.mask).map_err(|e| e.to_string())?.network();
            let nz = |a: Ipv4Addr| (!a.is_unspecified()).then_some(a);
            (
                netlabcraft_model::DhcpPool {
                    name: sp.name.clone(),
                    network: Some(net),
                    default_router: nz(sp.gateway),
                    dns: nz(sp.dns),
                    ..Default::default()
                },
                Some(sp.addresses().collect()),
            )
        } else if netlabcraft_model::firewall::is_firewall(d) {
            let (pool, allowed) = Sim::fw_dhcp_pool(d, ifc)?;
            (pool, Some(allowed))
        } else {
            if d.knobs.is_off("service dhcp") {
                return Err("the DHCP service is turned off (no service dhcp)".to_string());
            }
            let p = d
                .dhcp_pools
                .iter()
                .find(|p| p.vrf == ifc.vrf && p.network.is_some_and(|n| n.contains(anchor)))
                .ok_or_else(|| format!("no DHCP pool for {}", ifc.net.network()))?
                .clone();
            (p, None)
        };
        let net = pool.network.ok_or("pool without network")?;
        self.dhcp_srv_in(d.id, msg.kind, msg.client_mac, &ifc.name);
        let mut reply = Dhcp::new(DhcpKind::Offer, msg.xid, msg.client_mac);
        reply.server_id = Some(ifc.net.addr);
        reply.mask = Some(net.mask());
        reply.router = pool.default_router;
        reply.dns = pool.dns;
        reply.lease_secs = Some(pool.lease_secs.unwrap_or(86_400));
        reply.domain = pool.domain.clone();
        reply.tftp = d.voice.option150.get(&pool.name).copied();
        // Relay agent information comes back as it came (RFC 3046 §2.2).
        reply.relay_info = msg.relay_info.clone();
        match msg.kind {
            DhcpKind::Discover => {
                reply.your_ip = self
                    .dhcp_pick(t, d, &pool, msg.client_mac, allowed.as_deref())
                    .ok_or_else(|| format!("pool {} has no free address", pool.name))?;
                if allowed.is_none() {
                    self.dhcp_note_conflicts(t, d, net, reply.your_ip, msg.client_mac, pool.vrf.as_deref());
                }
            }
            DhcpKind::Request => {
                if msg.server_id.is_some_and(|s| !l3_ifaces_all(d).iter().any(|i| i.vrf == ifc.vrf && i.net.addr == s)) {
                    return Err("request for another DHCP server".into());
                }
                let wanted = msg.requested.unwrap_or(msg.client_ip);
                let ok = self.dhcp_pick(t, d, &pool, msg.client_mac, allowed.as_deref()).is_some_and(|p| p == wanted)
                    || self
                        .state
                        .get(&d.id)
                        .and_then(|s| s.leases_in(pool.vrf.as_deref()))
                        .is_some_and(|l| l.get(&wanted).is_some_and(|x| x.mac == msg.client_mac));
                if ok {
                    let now = self.now;
                    self.st(d.id)
                        .leases_mut(pool.vrf.as_deref())
                        .insert(wanted, Lease { mac: msg.client_mac, pool: pool.name.clone(), since_us: now });
                    if self.state.get(&d.id).is_some_and(|s| s.debug_on(DebugKind::Dhcp)) {
                        self.log(d.id, &format!("DHCP debug: {wanted} given to {} from pool {}", msg.client_mac, pool.name));
                    }
                    reply.kind = DhcpKind::Ack;
                    reply.your_ip = wanted;
                } else {
                    reply = Dhcp::new(DhcpKind::Nak, msg.xid, msg.client_mac);
                    reply.server_id = Some(ifc.net.addr);
                    reply.relay_info = msg.relay_info.clone();
                }
            }
            DhcpKind::Release => {
                let mac = msg.client_mac;
                if self.state.get(&d.id).is_some_and(|s| s.debug_on(DebugKind::Dhcp)) {
                    self.log(d.id, &format!("DHCP debug: {mac} released its address"));
                }
                self.st(d.id).leases_mut(pool.vrf.as_deref()).retain(|_, l| l.mac != mac);
                return Ok(());
            }
            _ => return Err("not a client message".into()),
        }
        self.dhcp_srv_out(d.id, reply.kind, msg.client_mac, reply.your_ip);
        if !msg.relay.is_unspecified() {
            // Through a relay: answer the relay agent, which broadcasts on the client's segment.
            reply.relay = msg.relay;
            let udp = Udp { src_port: dhcp::SERVER_PORT, dst_port: dhcp::SERVER_PORT, payload: reply.encode() };
            let ip = Ipv4 {
                id: self.ip_id(),
                ttl: 255,
                protocol: PROTO_UDP,
                src: ifc.net.addr,
                dst: msg.relay,
                payload: udp.encode(ifc.net.addr, msg.relay),
            };
            return self.send_ip(t, d, ip);
        }
        let udp = Udp { src_port: dhcp::SERVER_PORT, dst_port: dhcp::CLIENT_PORT, payload: reply.encode() };
        let ip = Ipv4 {
            id: self.ip_id(),
            ttl: 255,
            protocol: PROTO_UDP,
            src: ifc.net.addr,
            dst: Ipv4Addr::BROADCAST,
            payload: udp.encode(ifc.net.addr, Ipv4Addr::BROADCAST),
        };
        self.transmit(t, d, ifc, Ipv4Addr::BROADCAST, ip.encode())
    }

    /// Relay agent, client side: forward a client's broadcast to the helper addresses.
    fn dhcp_relay_up(&mut self, t: &Topology, d: &Device, ifc: &L3If, mut msg: Dhcp, helpers: &[Ipv4Addr]) -> Result<(), String> {
        msg.relay = ifc.net.addr;
        for h in helpers {
            let udp = Udp { src_port: dhcp::SERVER_PORT, dst_port: dhcp::SERVER_PORT, payload: msg.encode() };
            let ip = Ipv4 { id: self.ip_id(), ttl: 255, protocol: PROTO_UDP, src: ifc.net.addr, dst: *h, payload: udp.encode(ifc.net.addr, *h) };
            self.send_ip(t, d, ip)?;
        }
        Ok(())
    }

    /// Relay agent, server side: broadcast the server's answer on the client's segment.
    fn dhcp_relay_down(&mut self, t: &Topology, d: &Device, msg: Dhcp) -> Result<(), String> {
        let ifc = l3_ifaces_all(d)
            .into_iter()
            .find(|i| i.vrf == self.cur_vrf && i.net.addr == msg.relay)
            .ok_or("DHCP answer for a relay address this router doesn't have")?;
        let udp = Udp { src_port: dhcp::SERVER_PORT, dst_port: dhcp::CLIENT_PORT, payload: msg.encode() };
        let ip = Ipv4 {
            id: self.ip_id(),
            ttl: 255,
            protocol: PROTO_UDP,
            src: ifc.net.addr,
            dst: Ipv4Addr::BROADCAST,
            payload: udp.encode(ifc.net.addr, Ipv4Addr::BROADCAST),
        };
        self.transmit(t, d, &ifc, Ipv4Addr::BROADCAST, ip.encode())
    }

    fn dhcp_client_in(&mut self, d: &Device, msg: Dhcp) -> Result<(), String> {
        let st = self.st(d.id);
        if st.dhcp_xid != Some(msg.xid) {
            return Err("DHCP answer for another client".into());
        }
        if st.dhcp_inbox.len() < 16 {
            st.dhcp_inbox.push(msg);
        }
        Ok(())
    }

    fn dhcp_send(&mut self, t: &Topology, d: &Device, msg: &Dhcp) {
        let at = self.state.get(&d.id).and_then(|s| s.dhcp_port).unwrap_or(0);
        let Some(port) = d.ports.get(at) else { return };
        let src = Ipv4Addr::UNSPECIFIED;
        let udp = Udp { src_port: dhcp::CLIENT_PORT, dst_port: dhcp::SERVER_PORT, payload: msg.encode() };
        let ip =
            Ipv4 { id: self.ip_id(), ttl: 128, protocol: PROTO_UDP, src, dst: Ipv4Addr::BROADCAST, payload: udp.encode(src, Ipv4Addr::BROADCAST) };
        let frame = Frame { dst: MacAddr::BROADCAST, src: port.mac, vlan: None, ethertype: ETHERTYPE_IPV4, payload: ip.encode() };
        self.emit(t, End { device: d.id, port: at }, frame.encode());
    }

    fn dhcp_wait(&mut self, t: &Topology, dev: DeviceId, kinds: &[DhcpKind]) -> Option<Dhcp> {
        let deadline = self.now.saturating_add(2_000_000);
        let has = |s: &Sim| s.state.get(&dev).is_some_and(|st| st.dhcp_inbox.iter().any(|m| kinds.contains(&m.kind)));
        self.advance(t, deadline, has);
        let st = self.st(dev);
        let i = st.dhcp_inbox.iter().position(|m| kinds.contains(&m.kind))?;
        Some(st.dhcp_inbox.remove(i))
    }

    /// Runs a DHCP exchange for a host (DISCOVER, OFFER, REQUEST, ACK). The caller applies the
    /// result to the lab.
    pub fn dhcp_acquire(&mut self, t: &Topology, dev: DeviceId) -> Result<DhcpResult, SimError> {
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        if !d.kind.is_host() {
            return Err(SimError::NoSource("only hosts ask for addresses with DHCP".into()));
        }
        self.dhcp_acquire_port(t, dev, 0)
    }

    /// The same exchange from one port (`ip address dhcp` on a router or a routed port).
    pub fn dhcp_acquire_port(&mut self, t: &Topology, dev: DeviceId, port: usize) -> Result<DhcpResult, SimError> {
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        if !port_up(t, End { device: dev, port }) {
            return Err(SimError::NoSource("the network cable is not connected".into()));
        }
        let mac = d.ports.get(port).map(|p| p.mac).unwrap_or_default();
        self.seq += 1;
        let xid = (self.seq as u32) ^ (u32::from(mac.0[4]) << 8) ^ u32::from(mac.0[5]) << 16;
        {
            let st = self.st(dev);
            st.dhcp_xid = Some(xid);
            st.dhcp_port = Some(port);
            st.dhcp_inbox.clear();
        }
        let result = (|| {
            // A client asks again when the first DISCOVER goes unanswered (a relay may still
            // have been resolving its server's address).
            let mut offer = None;
            for _ in 0..2 {
                self.dhcp_send(t, d, &Dhcp::new(DhcpKind::Discover, xid, mac));
                offer = self.dhcp_wait(t, dev, &[DhcpKind::Offer]);
                if offer.is_some() {
                    break;
                }
            }
            let offer = offer.ok_or_else(|| SimError::NoSource("no DHCP server answered".into()))?;
            let mut req = Dhcp::new(DhcpKind::Request, xid, mac);
            req.requested = Some(offer.your_ip);
            req.server_id = offer.server_id;
            self.dhcp_send(t, d, &req);
            let ack = self
                .dhcp_wait(t, dev, &[DhcpKind::Ack, DhcpKind::Nak])
                .ok_or_else(|| SimError::NoSource("the DHCP server stopped answering".into()))?;
            if ack.kind == DhcpKind::Nak {
                return Err(SimError::NoSource("the DHCP server refused the request".into()));
            }
            let mask = ack.mask.or(offer.mask).unwrap_or(Ipv4Addr::new(255, 255, 255, 0));
            let address = Ipv4Net::with_mask(ack.your_ip, mask).map_err(|e| SimError::NoSource(e.to_string()))?;
            Ok(DhcpResult {
                address,
                router: ack.router,
                dns: ack.dns,
                server: ack.server_id,
                tftp: ack.tftp.or(offer.tftp),
                domain: ack.domain.clone().or(offer.domain),
                lease_secs: ack.lease_secs.or(offer.lease_secs),
            })
        })();
        let st = self.st(dev);
        st.dhcp_xid = None;
        st.dhcp_port = None;
        st.dhcp_inbox.clear();
        result
    }

    /// Forgets a DHCP server's leases (`clear ip dhcp binding *`).
    pub fn clear_leases(&mut self, d: DeviceId) {
        if let Some(st) = self.state.get_mut(&d) {
            st.leases.clear();
            st.vrf_leases.clear();
        }
    }

    // ---- TCP, HTTP and DNS ----

    /// TCP arriving at this device: the web server (port 80 on servers with HTTP on), or a
    /// segment for one of this host's client connections.
    fn tcp_in(&mut self, t: &Topology, d: &Device, ip: &Ipv4) -> Result<(), String> {
        let seg = Tcp::decode(&ip.payload, ip.src, ip.dst).map_err(|e| e.to_string())?;
        if let Some(r) = self.bgp_in(d, ip, &seg) {
            return r;
        }
        if let Some(r) = self.ftp_server_in(t, d, ip, &seg) {
            return r;
        }
        if let Some(r) = self.mail_server_in(t, d, ip, &seg) {
            return r;
        }
        if let Some(r) = self.tacacs_server_in(t, d, ip, &seg) {
            return r;
        }
        if let Some(r) = self.automation_server_in(t, d, IpAddr::V4(ip.src), IpAddr::V4(ip.dst), &seg) {
            return r;
        }
        if seg.dst_port == 80 && (d.kind == DeviceKind::Server || d.iot.service) {
            return self.http_server_in(t, d, ip, &seg);
        }
        if matches!(seg.dst_port, 22 | 23) && matches!(d.kind, DeviceKind::Router | DeviceKind::Switch) {
            return self.login_server_in(t, d, ip, &seg);
        }
        if d.kind == DeviceKind::Router && t.octal_at_port(d.id, seg.dst_port).is_some() {
            return self.async_server_in(t, d, ip, &seg);
        }
        let st = self.st(d.id);
        if !st.tcp_wait.contains(&(seg.dst_port, seg.src_port)) {
            if seg.flags & tcp::RST == 0 {
                let rst = Tcp {
                    src_port: seg.dst_port,
                    dst_port: seg.src_port,
                    seq: seg.ack,
                    ack: seg.seq.wrapping_add(1),
                    flags: tcp::RST | tcp::ACK,
                    window: 0,
                    payload: Vec::new(),
                };
                let out = Ipv4 {
                    id: self.ip_id(),
                    ttl: default_ttl(d.kind),
                    protocol: PROTO_TCP,
                    src: ip.dst,
                    dst: ip.src,
                    payload: rst.encode(ip.dst, ip.src),
                };
                let _ = self.send_ip(t, d, out);
            }
            return Err(format!("no service on TCP port {}", seg.dst_port));
        }
        if st.tcp_inbox.len() < 64 {
            st.tcp_inbox.push(seg);
        }
        Ok(())
    }

    fn tcp_send(&mut self, t: &Topology, d: &Device, src: Ipv4Addr, dst: Ipv4Addr, seg: &Tcp) -> Result<(), String> {
        // SYNs announce the largest segment a 1500-byte Ethernet MTU carries (RFC 9293 §3.7.1).
        let payload = if seg.flags & tcp::SYN != 0 {
            netlabcraft_wire::ipfrag::tcp_with_mss(&seg.encode(src, dst), 1_460, src, dst)
        } else {
            seg.encode(src, dst)
        };
        self.note_sent(d.id, src, dst, seg);
        let out = Ipv4 { id: self.ip_id(), ttl: default_ttl(d.kind), protocol: PROTO_TCP, src, dst, payload };
        self.send_ip(t, d, out)
    }

    /// A stateless little web server: SYN → SYN-ACK, request → page + FIN, FIN → ACK.
    fn http_server_in(&mut self, t: &Topology, d: &Device, ip: &Ipv4, seg: &Tcp) -> Result<(), String> {
        let reply =
            |flags: u8, seq: u32, ack: u32, payload: Vec<u8>| Tcp { src_port: 80, dst_port: seg.src_port, seq, ack, flags, window: 65_535, payload };
        let isn = 50_000u32;
        if !d.services.http.on {
            let rst = reply(tcp::RST | tcp::ACK, 0, seg.seq.wrapping_add(1), Vec::new());
            self.tcp_send(t, d, ip.dst, ip.src, &rst)?;
            return Err("the web service is off".into());
        }
        if seg.flags & tcp::SYN != 0 {
            self.note_peer_mss(d.id, ip);
            return self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::SYN | tcp::ACK, isn, seg.seq.wrapping_add(1), Vec::new()));
        }
        if !seg.payload.is_empty() {
            let request = String::from_utf8_lossy(&seg.payload).to_string();
            let path = request.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
            let name = path.trim_start_matches('/');
            let name = if name.is_empty() { "index.html" } else { name };
            let iot = name.strip_prefix("iot/").and_then(|rest| self.iot_http(d, ip.src, rest));
            let (status, body) = match (iot, d.services.http.files.iter().find(|f| f.name.eq_ignore_ascii_case(name))) {
                (Some(answer), _) => answer,
                (None, Some(f)) => ("200 OK", f.content.clone()),
                (None, None) => {
                    ("404 Not Found", format!("<html><body><h1>Not found</h1><p>This server has no file named {name}.</p></body></html>"))
                }
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nServer: NetLabCraft\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let ack = seg.seq.wrapping_add(seg.payload.len() as u32);
            let mut seq = isn.wrapping_add(1);
            let bytes = response.into_bytes();
            // Segments within the MSS the client announced and the path MTU.
            let chunks: Vec<&[u8]> = bytes.chunks(self.send_mss(d.id, ip.src, seg.src_port)).collect();
            let last = chunks.len().saturating_sub(1);
            for (i, c) in chunks.into_iter().enumerate() {
                let flags = if i == last { tcp::PSH | tcp::ACK | tcp::FIN } else { tcp::ACK };
                self.tcp_send(t, d, ip.dst, ip.src, &reply(flags, seq, ack, c.to_vec()))?;
                seq = seq.wrapping_add(c.len() as u32);
            }
            return Ok(());
        }
        if seg.flags & tcp::FIN != 0 {
            return self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::ACK, seg.ack, seg.seq.wrapping_add(1), Vec::new()));
        }
        Ok(())
    }

    /// Reverse Telnet to an asynchronous line: SYN-ACK when the line has an octal cable, takes
    /// Telnet and is free, RST otherwise (the session itself runs in the console layer).
    fn async_server_in(&mut self, t: &Topology, d: &Device, ip: &Ipv4, seg: &Tcp) -> Result<(), String> {
        let reply = |flags: u8, seq: u32, ack: u32| Tcp {
            src_port: seg.dst_port,
            dst_port: seg.src_port,
            seq,
            ack,
            flags,
            window: 4128,
            payload: Vec::new(),
        };
        if seg.flags & tcp::SYN != 0 {
            if self.async_accepts(t, d, seg.dst_port) {
                self.note_tcp(d.id, (ip.dst, seg.dst_port), (ip.src, seg.src_port));
                return self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::SYN | tcp::ACK, 7_000, seg.seq.wrapping_add(1)));
            }
            self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::RST | tcp::ACK, 0, seg.seq.wrapping_add(1)))?;
            return Err(format!(
                "line {} does not accept a reverse Telnet now",
                seg.dst_port.saturating_sub(netlabcraft_model::cable::ASYNC_BASE_PORT)
            ));
        }
        if seg.flags & tcp::FIN != 0 || !seg.payload.is_empty() {
            let len = (seg.payload.len() as u32).max(u32::from(seg.flags & tcp::FIN != 0));
            return self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::ACK, seg.ack, seg.seq.wrapping_add(len)));
        }
        Ok(())
    }

    /// Remote logins: SYN-ACK when the vty lines accept the protocol, RST otherwise; data and
    /// FINs are acknowledged (the session itself runs in the console layer).
    fn login_server_in(&mut self, t: &Topology, d: &Device, ip: &Ipv4, seg: &Tcp) -> Result<(), String> {
        let proto = if seg.dst_port == 22 { netlabcraft_model::RemoteProto::Ssh } else { netlabcraft_model::RemoteProto::Telnet };
        let reply = |flags: u8, seq: u32, ack: u32| Tcp {
            src_port: seg.dst_port,
            dst_port: seg.src_port,
            seq,
            ack,
            flags,
            window: 4128,
            payload: Vec::new(),
        };
        if seg.flags & tcp::SYN != 0 {
            // `access-class`: the vty lines only take logins its list permits.
            if let Some(name) = &d.access.vty.access_class
                && let Some(acl) = d.acls.iter().find(|a| a.name == *name)
            {
                let key = netlabcraft_model::acl::PacketKey {
                    src_port: Some(seg.src_port),
                    dst_port: Some(seg.dst_port),
                    tcp_flags: Some(seg.flags),
                    ..netlabcraft_model::acl::PacketKey::bare(PROTO_TCP, ip.src, ip.dst)
                };
                let (permit, hit) = acl.evaluate(&key);
                *self.st(d.id).acl_hits.entry((name.clone(), acl.hit_key(hit))).or_insert(0) += 1;
                if !permit {
                    self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::RST | tcp::ACK, 0, seg.seq.wrapping_add(1)))?;
                    return Err(format!("login from {} refused by access-class {name}", ip.src));
                }
            }
            if d.access.accepts(proto) {
                self.note_tcp(d.id, (ip.dst, seg.dst_port), (ip.src, seg.src_port));
                return self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::SYN | tcp::ACK, 7_000, seg.seq.wrapping_add(1)));
            }
            self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::RST | tcp::ACK, 0, seg.seq.wrapping_add(1)))?;
            return Err(format!("{} logins are not accepted here", proto.name()));
        }
        if seg.flags & tcp::FIN != 0 || !seg.payload.is_empty() {
            let len = (seg.payload.len() as u32).max(u32::from(seg.flags & tcp::FIN != 0));
            return self.tcp_send(t, d, ip.dst, ip.src, &reply(tcp::ACK, seg.ack, seg.seq.wrapping_add(len)));
        }
        Ok(())
    }

    /// Opens a TCP connection (SYN, SYN-ACK, ACK) and closes it again; tells whether the far end
    /// accepted. Used by Telnet and SSH, whose sessions then run in the console layer.
    pub fn tcp_connect(&mut self, t: &Topology, dev: DeviceId, dst: Ipv4Addr, port: u16) -> Result<(), SimError> {
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        // A connection to one of our own addresses never touches a cable.
        if l3_ifaces(d).iter().any(|i| i.net.addr == dst) {
            let proto = if port == 22 { netlabcraft_model::RemoteProto::Ssh } else { netlabcraft_model::RemoteProto::Telnet };
            let open = (matches!(port, 22 | 23) && matches!(d.kind, DeviceKind::Router | DeviceKind::Switch) && d.access.accepts(proto))
                || self.async_accepts(t, d, port);
            return if open { Ok(()) } else { Err(SimError::NoSource(format!("{dst} refused the connection"))) };
        }
        let src = self.source_for(t, d, dst)?;
        let local = self.next_port();
        let seg = |flags: u8, seq: u32, ack: u32| Tcp { src_port: local, dst_port: port, seq, ack, flags, window: 65_535, payload: Vec::new() };
        {
            let st = self.st(dev);
            st.tcp_wait.push((local, port));
        }
        let result = (|| {
            let mut answer = None;
            for _ in 0..4 {
                let _ = self.tcp_send(t, d, src, dst, &seg(tcp::SYN, 3_000, 0));
                answer = self.tcp_wait(t, dev, |s| s.dst_port == local && s.flags & (tcp::SYN | tcp::RST) != 0);
                if answer.is_some() {
                    break;
                }
            }
            let a = answer.ok_or_else(|| SimError::NoSource(format!("{dst} did not answer (connection timed out)")))?;
            if a.flags & tcp::RST != 0 {
                return Err(SimError::NoSource(format!("{dst} refused the connection")));
            }
            let _ = self.tcp_send(t, d, src, dst, &seg(tcp::ACK, 3_001, a.seq.wrapping_add(1)));
            Ok(())
        })();
        let st = self.st(dev);
        st.tcp_wait.retain(|w| *w != (local, port));
        st.tcp_inbox.retain(|s| s.dst_port != local);
        if result.is_ok() {
            self.note_tcp(dev, (src, local), (dst, port));
        }
        result
    }

    fn next_port(&mut self) -> u16 {
        self.seq += 1;
        49_152 + (self.seq % 16_000) as u16
    }

    /// Resolves a name with the host's DNS server (an address resolves to itself).
    pub fn dns_resolve(&mut self, t: &Topology, dev: DeviceId, name: &str) -> Result<Ipv4Addr, SimError> {
        if let Ok(a) = name.parse::<Ipv4Addr>() {
            return Ok(a);
        }
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        // A connected VPN Client takes the name server the concentrator pushed.
        let server = self
            .ra_client(dev)
            .and_then(|sa| sa.dns)
            .or(d.dns)
            .ok_or_else(|| SimError::NoSource(format!("{name}: this host has no DNS server configured")))?;
        let src = self.source_for(t, d, server)?;
        for _ in 0..2 {
            let port = self.next_port();
            let id = self.ip_id();
            {
                let st = self.st(dev);
                st.dns_wait = Some((port, id));
                st.dns_answer = None;
            }
            let q = Udp { src_port: port, dst_port: dns::PORT, payload: dns::Dns::query(id, name).encode() };
            let ip = Ipv4 { id: self.ip_id(), ttl: default_ttl(d.kind), protocol: PROTO_UDP, src, dst: server, payload: q.encode(src, server) };
            let _ = self.send_ip(t, d, ip);
            let deadline = self.now.saturating_add(2_000_000);
            self.advance(t, deadline, |s| s.state.get(&dev).is_some_and(|st| st.dns_answer.is_some()));
            let st = self.st(dev);
            st.dns_wait = None;
            if let Some(a) = st.dns_answer.take() {
                return a.answers.first().copied().ok_or_else(|| SimError::NoSource(format!("{name}: the DNS server doesn't know this name")));
            }
        }
        Err(SimError::NoSource(format!("{name}: the DNS server {server} didn't answer")))
    }

    fn tcp_wait(&mut self, t: &Topology, dev: DeviceId, want: impl Fn(&Tcp) -> bool) -> Option<Tcp> {
        let deadline = self.now.saturating_add(2_000_000);
        let have = |s: &Sim| s.state.get(&dev).is_some_and(|st| st.tcp_inbox.iter().any(&want));
        self.advance(t, deadline, have);
        let st = self.st(dev);
        let i = st.tcp_inbox.iter().position(&want)?;
        Some(st.tcp_inbox.remove(i))
    }

    /// Fetches `path` from the web server at `server` over TCP port 80. Returns the status line
    /// and the body.
    pub fn http_get(&mut self, t: &Topology, dev: DeviceId, server: Ipv4Addr, host: &str, path: &str) -> Result<(String, String), SimError> {
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        let src = self.source_for(t, d, server)?;
        let port = self.next_port();
        let isn = 1_000u32;
        let seg = |flags: u8, seq: u32, ack: u32, payload: Vec<u8>| Tcp { src_port: port, dst_port: 80, seq, ack, flags, window: 65_535, payload };
        {
            let st = self.st(dev);
            st.tcp_wait.push((port, 80));
        }
        let result = (|| {
            // The handshake (tried twice: the first SYN can be lost while routers resolve ARP).
            let mut synack = None;
            for _ in 0..4 {
                let _ = self.tcp_send(t, d, src, server, &seg(tcp::SYN, isn, 0, Vec::new()));
                synack = self.tcp_wait(t, dev, |s| s.dst_port == port && s.flags & (tcp::SYN | tcp::RST) != 0);
                if synack.is_some() {
                    break;
                }
            }
            let synack = synack.ok_or_else(|| SimError::NoSource(format!("{server} did not answer (request timed out)")))?;
            if synack.flags & tcp::RST != 0 {
                return Err(SimError::NoSource(format!("{server} refused the connection (no web service)")));
            }
            let srv_seq = synack.seq.wrapping_add(1);
            let _ = self.tcp_send(t, d, src, server, &seg(tcp::ACK, isn + 1, srv_seq, Vec::new()));
            let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetLabCraft\r\nConnection: close\r\n\r\n").into_bytes();
            let req_len = request.len() as u32;
            let _ = self.tcp_send(t, d, src, server, &seg(tcp::PSH | tcp::ACK, isn + 1, srv_seq, request));
            let mut body = Vec::new();
            let mut last_seq = srv_seq;
            loop {
                // The next segment in sequence (one sent again in pieces after "fragmentation
                // needed" may come after later ones); any, when that one never comes.
                let next = last_seq;
                let any = |s: &Tcp| s.dst_port == port && (!s.payload.is_empty() || s.flags & tcp::FIN != 0);
                let s = match self.tcp_wait(t, dev, |s| any(s) && s.seq == next) {
                    Some(s) => Some(s),
                    None => self.tcp_wait(t, dev, any),
                };
                let Some(s) = s else {
                    return Err(SimError::NoSource("the server stopped answering".into()));
                };
                last_seq = s.seq.wrapping_add(s.payload.len() as u32);
                body.extend_from_slice(&s.payload);
                if s.flags & tcp::FIN != 0 || body.len() > 200_000 {
                    break;
                }
            }
            let _ = self.tcp_send(t, d, src, server, &seg(tcp::FIN | tcp::ACK, isn + 1 + req_len, last_seq.wrapping_add(1), Vec::new()));
            let text = String::from_utf8_lossy(&body).to_string();
            let (head, content) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
            let status = head.lines().next().unwrap_or("").split_once(' ').map_or("", |x| x.1).to_string();
            Ok((status, content.to_string()))
        })();
        let st = self.st(dev);
        st.tcp_wait.retain(|w| *w != (port, 80));
        st.tcp_inbox.retain(|s| s.dst_port != port);
        result
    }

    // ---- ping and traceroute ----

    /// The address a device sources its own traffic to `dst` from.
    pub fn source_for(&mut self, t: &Topology, d: &Device, dst: Ipv4Addr) -> Result<Ipv4Addr, SimError> {
        // A PC with its VPN Client connected sends what goes through the tunnel from its VPN address.
        if let Some(a) = self.ra_source(d, dst) {
            return Ok(a);
        }
        // A group is reached out of the host's first interface.
        if dst.is_multicast()
            && d.kind.is_host()
            && let Some(i) = self.host_multicast_iface(t, d)
        {
            return Ok(i.net.addr);
        }
        // A multicast router sends to a group out of its interfaces that run PIM.
        if dst.is_multicast()
            && let Some(a) = self.router_multicast_source(t, d)
        {
            return Ok(a);
        }
        let mut ifs = l3_ifaces_all(d);
        ifs.retain(|i| i.vrf == self.cur_vrf);
        // A host with two radios (Wi-Fi and cellular) uses the one that is up, Wi-Fi first.
        let up = if d.kind.is_host() { up_ifaces(t, d) } else { Vec::new() };
        let Some(first) = up.first().or(ifs.first()) else {
            return Err(SimError::NoSource(format!("{} has no IP address configured", d.name)));
        };
        // A host always sources from its one address; with its cable out the echo just times out.
        if d.kind.is_host() && (first.net.contains(dst) || host_gateway(d, first).is_some_and(|g| first.net.contains(g))) {
            return Ok(first.net.addr);
        }
        self.route(t, d, dst).map(|(i, _)| i.net.addr).ok_or_else(|| SimError::NoSource(format!("{} has no route to {dst}", d.name)))
    }

    #[allow(clippy::too_many_arguments)]
    fn probe(
        &mut self,
        t: &Topology,
        dev: DeviceId,
        dst: Ipv4Addr,
        ttl: u8,
        seq: u16,
        size: usize,
        timeout: u64,
        source: Option<Ipv4Addr>,
        df: bool,
        vrf: Option<String>,
    ) -> Result<Probe, SimError> {
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        let src = match source {
            Some(s) => s,
            None => {
                let saved = std::mem::replace(&mut self.cur_vrf, vrf.clone());
                let found = self.source_for(t, d, dst);
                self.cur_vrf = saved;
                found?
            }
        };
        self.next_echo_id = self.next_echo_id.wrapping_add(1);
        let id = self.next_echo_id;
        let ip = Ipv4 {
            id: self.ip_id(),
            ttl,
            protocol: PROTO_ICMP,
            src,
            dst,
            payload: Icmp::EchoRequest { id, seq, data: vec![0xab; size.min(17_996)] }.encode(),
        };
        // An echo to ourselves never touches a cable.
        if l3_ifaces_all(d).iter().any(|i| i.vrf == vrf && i.net.addr == dst) {
            return Ok(Probe::Reply { from: dst.into(), rtt_us: 0 });
        }
        let sent = self.now;
        let saved = std::mem::replace(&mut self.cur_vrf, vrf.clone());
        let sent_ok = self.send_ip_df(t, d, ip, df);
        self.cur_vrf = saved;
        if sent_ok.is_err() && !d.routes_ip() {
            return Ok(Probe::Timeout);
        }
        let matches = |s: &Sim| s.state.get(&dev).is_some_and(|st| st.icmp.iter().any(|e| e.id == id && e.seq == seq));
        self.advance(t, sent.saturating_add(timeout), matches);
        let st = self.st(dev);
        let found = st.icmp.iter().position(|e| e.id == id && e.seq == seq);
        let ev = found.map(|i| st.icmp.remove(i));
        st.icmp.retain(|e| sent.saturating_sub(e.at) < 60_000_000);
        Ok(match ev {
            Some(IcmpEvent { kind: IcmpKind::Reply, from, at, .. }) => Probe::Reply { from: from.into(), rtt_us: at.saturating_sub(sent) },
            Some(IcmpEvent { kind: IcmpKind::TimeExceeded, from, at, .. }) => {
                Probe::TtlExceeded { from: from.into(), rtt_us: at.saturating_sub(sent) }
            }
            Some(IcmpEvent { kind: IcmpKind::Unreachable(code), from, .. }) => Probe::Unreachable { from: from.into(), code },
            None => Probe::Timeout,
        })
    }

    /// Sends `count` echo requests one after another, each waiting for its answer or timeout.
    pub fn ping(&mut self, t: &Topology, dev: DeviceId, dst: Ipv4Addr, opts: PingOptions) -> Result<Vec<Probe>, SimError> {
        let count = opts.count.clamp(1, 1_000);
        let kind = t.device(dev).ok_or(SimError::NoDevice(dev))?.kind;
        let ttl = opts.ttl.unwrap_or(default_ttl(kind)).max(1);
        let mut out = Vec::with_capacity(usize::from(count));
        for seq in 1..=count {
            out.push(self.probe(t, dev, dst, ttl, seq, opts.size, opts.timeout_us, opts.source, opts.df, None)?);
        }
        Ok(out)
    }

    /// [`Sim::ping`] with the echo requests routed in a VRF (`ping vrf NAME`).
    pub fn ping_vrf(&mut self, t: &Topology, dev: DeviceId, vrf: &str, dst: Ipv4Addr, opts: PingOptions) -> Result<Vec<Probe>, SimError> {
        let d = t.device(dev).ok_or(SimError::NoDevice(dev))?;
        if d.vrf(vrf).is_none() {
            return Err(SimError::NoSource(format!("{} has no VRF {vrf}", d.name)));
        }
        self.vrf_sync(t);
        let count = opts.count.clamp(1, 1_000);
        let ttl = opts.ttl.unwrap_or(default_ttl(d.kind)).max(1);
        let mut out = Vec::with_capacity(usize::from(count));
        for seq in 1..=count {
            out.push(self.probe(t, dev, dst, ttl, seq, opts.size, opts.timeout_us, opts.source, opts.df, Some(vrf.to_string()))?);
        }
        Ok(out)
    }

    /// Probes with increasing TTL until the destination answers (or `max_hops`).
    pub fn traceroute(&mut self, t: &Topology, dev: DeviceId, dst: Ipv4Addr, max_hops: u8, timeout_us: u64) -> Result<Vec<Hop>, SimError> {
        let mut hops = Vec::new();
        for ttl in 1..=max_hops.clamp(1, 64) {
            let mut probes = Vec::new();
            for seq in 1..=3 {
                probes.push(self.probe(t, dev, dst, ttl, seq, 32, timeout_us, None, false, None)?);
            }
            let done = probes.iter().any(|p| matches!(p, Probe::Reply { .. } | Probe::Unreachable { .. }));
            hops.push(Hop { ttl, probes });
            if done {
                break;
            }
        }
        Ok(hops)
    }
}

fn default_ttl(kind: DeviceKind) -> u8 {
    if kind.is_host() { 128 } else { 255 }
}

/// Whether switch port `p` carries `vlan` (a routed port carries none).
fn carries(t: &Topology, d: &Device, p: usize, vlan: VlanId) -> bool {
    d.ports.get(p).filter(|_| d.is_switchport(p)).is_some_and(|port| {
        if t.is_trunk(End { device: d.id, port: p }) { port.switchport.allowed.contains(vlan) } else { port.switchport.access_carries(vlan) }
    }) || t.radio_carries(d, p, vlan)
}

/// The DHCP message inside a frame, if it is one for a client.
fn dhcp_in_frame(f: &Frame) -> Option<Dhcp> {
    if f.ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = Ipv4::decode(&f.payload).ok()?;
    if ip.protocol != PROTO_UDP {
        return None;
    }
    let u = Udp::decode(&ip.payload, ip.src, ip.dst).ok()?;
    if u.dst_port != dhcp::CLIENT_PORT {
        return None;
    }
    Dhcp::decode(&u.payload).ok()
}

/// The `ip helper-address` list of an interface.
fn helpers_of(d: &Device, ifc: &L3If) -> Vec<Ipv4Addr> {
    if ifc.port == SVI_PORT {
        return d.svis.iter().find(|s| Some(s.vlan.get()) == ifc.vlan).map(|s| s.helpers.clone()).unwrap_or_default();
    }
    let Some(p) = d.ports.get(ifc.port) else { return Vec::new() };
    match ifc.sub {
        Some(n) => p.subif(n).map(|s| s.helpers.clone()).unwrap_or_default(),
        None => p.helpers.clone(),
    }
}

/// The NAT side of an interface.
fn nat_side(d: &Device, ifc: &L3If) -> Option<netlabcraft_model::NatSide> {
    if ifc.port == SVI_PORT {
        return d.svis.iter().find(|s| Some(s.vlan.get()) == ifc.vlan)?.nat;
    }
    let p = d.ports.get(ifc.port)?;
    match ifc.sub {
        Some(n) => p.subif(n)?.nat,
        None => p.nat,
    }
}

/// The per-flow id NAT translates: the ICMP echo identifier, or the UDP source port (outbound)
/// / destination port (inbound).
fn flow_id(ip: &Ipv4, outbound: bool) -> Option<u16> {
    match ip.protocol {
        PROTO_ICMP => match Icmp::decode(&ip.payload).ok()? {
            Icmp::EchoRequest { id, .. } | Icmp::EchoReply { id, .. } => Some(id),
            _ => None,
        },
        PROTO_UDP => Udp::decode(&ip.payload, ip.src, ip.dst).ok().map(|u| if outbound { u.src_port } else { u.dst_port }),
        PROTO_TCP => Tcp::decode(&ip.payload, ip.src, ip.dst).ok().map(|u| if outbound { u.src_port } else { u.dst_port }),
        _ => None,
    }
}

/// The packet with its source (outbound) or destination (inbound) address, and the flow id if
/// given, replaced. Checksums are recomputed on encode.
fn rewrite(ip: &Ipv4, outbound: bool, addr: Ipv4Addr, id: Option<u16>) -> Ipv4 {
    let mut out = ip.clone();
    if outbound {
        out.src = addr;
    } else {
        out.dst = addr;
    }
    match ip.protocol {
        PROTO_ICMP => {
            if let (Some(new), Ok(icmp)) = (id, Icmp::decode(&ip.payload)) {
                let icmp = match icmp {
                    Icmp::EchoRequest { seq, data, .. } => Icmp::EchoRequest { id: new, seq, data },
                    Icmp::EchoReply { seq, data, .. } => Icmp::EchoReply { id: new, seq, data },
                    other => other,
                };
                out.payload = icmp.encode();
            }
        }
        PROTO_UDP => {
            if let Ok(mut u) = Udp::decode(&ip.payload, ip.src, ip.dst) {
                if let Some(new) = id {
                    if outbound {
                        u.src_port = new;
                    } else {
                        u.dst_port = new;
                    }
                }
                out.payload = u.encode(out.src, out.dst);
            }
        }
        PROTO_TCP => {
            if let Ok(mut u) = Tcp::decode(&ip.payload, ip.src, ip.dst) {
                if let Some(new) = id {
                    if outbound {
                        u.src_port = new;
                    } else {
                        u.dst_port = new;
                    }
                }
                out.payload = u.encode(out.src, out.dst);
            }
        }
        _ => {}
    }
    out
}

/// What a datagram looks like to an access list: protocol, addresses, ports, ICMP type and TCP
/// flags.
pub(crate) fn acl_key(ip: &Ipv4) -> netlabcraft_model::acl::PacketKey {
    let mut key = netlabcraft_model::acl::PacketKey::bare(ip.protocol, ip.src, ip.dst);
    match ip.protocol {
        PROTO_UDP => {
            if let Ok(u) = Udp::decode(&ip.payload, ip.src, ip.dst) {
                key.src_port = Some(u.src_port);
                key.dst_port = Some(u.dst_port);
            }
        }
        PROTO_TCP => {
            if let Ok(u) = Tcp::decode(&ip.payload, ip.src, ip.dst) {
                key.src_port = Some(u.src_port);
                key.dst_port = Some(u.dst_port);
                key.tcp_flags = Some(u.flags);
            }
        }
        PROTO_ICMP => {
            key.icmp_type = ip.payload.first().copied();
            key.icmp_code = ip.payload.get(1).copied();
        }
        _ => {}
    }
    key
}
