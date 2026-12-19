//! MPLS and layer-3 VPNs: label bindings, label-switched forwarding and VPN routes between the
//! VRFs of provider edge routers.
//!
//! Like the routing protocols here, everything is worked out from the lab as if converged:
//!
//! * **Labels.** A router that runs `mpls ip` on an interface binds a label to every route of its
//!   IGP table, in the order of the prefixes, starting at 16; a connected prefix is advertised with
//!   the implicit null label (the neighbour pops it: penultimate hop popping). A neighbour on the
//!   other end of an `mpls ip` link is an LDP peer; the label a router sends for a prefix is the
//!   one its next hop bound to it. No LDP messages are sent: the bindings are derived from the
//!   routing tables, so a capture shows no hello, no session and no label mapping.
//! * **VPN routes.** A router with `address-family vpnv4` on an established iBGP session exports
//!   every route of each VRF that has a route distinguisher and `route-target export` values, and
//!   a peer imports the ones whose route targets match a `route-target import` of one of its VRFs.
//!   The VPN label is one per VRF (the egress router looks the destination up in that VRF). The
//!   VPN routes are not carried in BGP UPDATE messages.
//! * **Data path.** A packet whose best route in a VRF is an imported one leaves the ingress router
//!   as an MPLS frame (EtherType 0x8847) with the transport label of the next hop (none when it is
//!   adjacent) over the VPN label; routers on the way swap or pop the top label; the egress router
//!   pops the VPN label and routes the packet in that VRF.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use netlabcraft_core::{DeviceId, Ipv4Net, MacAddr};
use netlabcraft_model::{Device, End, Topology};
use netlabcraft_wire::mpls::{self, Entry};
use netlabcraft_wire::{Arp, ArpOp, ETHERTYPE_ARP, Frame};

use crate::bgp::SessionState;
use crate::{ARP_AGING_US, ARP_RETRY_US, L3If, RouteEntry, SVI_PORT, Sim, l3_ifaces, loopback, up_ifaces};

/// What a router does with a label it receives for a prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Out {
    /// The next hop asked for the label to be removed (implicit null).
    Pop,
    /// Replace it with the next hop's label.
    Swap(u32),
    /// The next hop is no LDP peer: nothing to send.
    Untagged,
}

/// One prefix with a label binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fec {
    pub net: Ipv4Net,
    /// The label this router bound; `None` is the implicit null of a connected prefix.
    pub local: Option<u32>,
    /// What to do with a packet that arrives with the label: the action, the interface and the
    /// next hop. `None` for a connected prefix.
    pub out: Option<(Out, String, Ipv4Addr)>,
}

/// The label of a VRF's routes on the router that exports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnLabel {
    pub label: u32,
    pub vrf: String,
}

/// A router's labels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub fecs: Vec<Fec>,
    pub vpn: Vec<VpnLabel>,
}

/// An LDP peer, as `show mpls ldp neighbor` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdpNeighbor {
    pub name: String,
    pub peer_id: Ipv4Addr,
    pub local_id: Ipv4Addr,
    /// This router's interface and the neighbour's address on it.
    pub links: Vec<(String, Ipv4Addr)>,
    /// Every address of the neighbour.
    pub addresses: Vec<Ipv4Addr>,
}

/// A prefix and every binding for it, as `show mpls ldp bindings` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub net: Ipv4Net,
    pub local: Option<u32>,
    /// Each peer's LDP identifier and the label it bound (`None`: implicit null).
    pub remote: Vec<(Ipv4Addr, Option<u32>)>,
}

/// One row of `show mpls forwarding-table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwdRow {
    pub local: u32,
    pub out: Option<Out>,
    pub what: String,
    pub iface: String,
    pub next_hop: Option<Ipv4Addr>,
}

/// A route of a VPN: where it starts, which VRF holds it, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnRoute {
    pub origin: DeviceId,
    pub vrf: String,
    pub rd: String,
    pub net: Ipv4Net,
    /// The address of the router that exports the route (on an imported route) or the next hop
    /// inside the VRF (on a local one, `0.0.0.0` when connected).
    pub next_hop: Ipv4Addr,
    pub label: u32,
    pub rts: Vec<String>,
    pub metric: u32,
}

/// What `show ip bgp vpnv4` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnView {
    /// The routes this router exports.
    pub local: Vec<VpnRoute>,
    /// The routes imported into each VRF.
    pub imported: Vec<(String, VpnRoute)>,
}

/// The device that has this address on a global interface, and the interface.
fn owner_of(t: &Topology, addr: Ipv4Addr) -> Option<(&Device, L3If)> {
    t.devices.iter().find_map(|nd| l3_ifaces(nd).into_iter().find(|i| i.net.addr == addr).map(|i| (nd, i)))
}

impl Sim {
    /// The routes of a router's IGP table that get a label, in the order the labels are given.
    fn local_fecs(&mut self, t: &Topology, d: &Device) -> Vec<(RouteEntry, Option<u32>)> {
        if d.mpls.interfaces.is_empty() || !d.routes_ip() {
            return Vec::new();
        }
        let mut rows: Vec<RouteEntry> = self.routing_table(t, d).into_iter().filter(|r| r.code != 'L' && r.code != 'B').collect();
        rows.sort_by_key(|r| (r.net.addr, r.net.prefix));
        rows.dedup_by(|a, b| a.net == b.net);
        let mut next = mpls::FIRST_LABEL;
        rows.into_iter()
            .map(|r| {
                let local = if r.code == 'C' {
                    None
                } else {
                    let l = next;
                    next += 1;
                    Some(l)
                };
                (r, local)
            })
            .collect()
    }

    /// What the next hop of a route told this router to do with the route's label.
    fn label_out(
        &mut self,
        t: &Topology,
        d: &Device,
        net: Ipv4Net,
        via: Ipv4Addr,
        iface: &str,
        cache: &mut BTreeMap<DeviceId, Vec<(Ipv4Net, Option<u32>)>>,
    ) -> Out {
        if !d.mpls.runs_on(iface) {
            return Out::Untagged;
        }
        let Some((nd, nif)) = owner_of(t, via) else { return Out::Untagged };
        if !nd.mpls.runs_on(&nif.name) {
            return Out::Untagged;
        }
        if !cache.contains_key(&nd.id) {
            let rows = self.local_fecs(t, nd).into_iter().map(|(r, l)| (r.net, l)).collect();
            cache.insert(nd.id, rows);
        }
        match cache.get(&nd.id).and_then(|rows| rows.iter().find(|(n, _)| *n == net)) {
            Some((_, None)) => Out::Pop,
            Some((_, Some(l))) => Out::Swap(*l),
            None => Out::Untagged,
        }
    }

    /// A router's labels: one per prefix of its IGP table and one per exporting VRF.
    pub fn mpls_plan(&mut self, t: &Topology, d: &Device) -> Plan {
        if d.mpls.interfaces.is_empty() {
            return Plan::default();
        }
        let mine = self.local_fecs(t, d);
        let mut cache = BTreeMap::new();
        let mut fecs = Vec::new();
        let mut labelled = 0u32;
        for (row, local) in &mine {
            if local.is_some() {
                labelled += 1;
            }
            let out = match (row.via, row.iface.as_deref()) {
                (Some(via), Some(iface)) if row.code != 'C' => Some((self.label_out(t, d, row.net, via, iface, &mut cache), iface.to_string(), via)),
                _ => None,
            };
            fecs.push(Fec { net: row.net, local: *local, out });
        }
        let mut names: Vec<&str> = d.vrfs.iter().filter(|v| v.rd.is_some() && !v.export.is_empty()).map(|v| v.name.as_str()).collect();
        names.sort_unstable();
        let base = mpls::FIRST_LABEL + labelled;
        let vpn = names.into_iter().zip(base..).map(|(n, label)| VpnLabel { label, vrf: n.to_string() }).collect();
        Plan { fecs, vpn }
    }

    /// The routers on the other end of an `mpls ip` link.
    pub fn ldp_neighbors(&mut self, t: &Topology, d: &Device) -> Vec<LdpNeighbor> {
        let mine: Vec<L3If> = up_ifaces(t, d).into_iter().filter(|i| d.mpls.runs_on(&i.name)).collect();
        let Some(local_id) = d.ldp_router_id() else { return Vec::new() };
        let mut out = Vec::new();
        for nd in &t.devices {
            if nd.id == d.id || !nd.routes_ip() || nd.mpls.interfaces.is_empty() {
                continue;
            }
            let theirs: Vec<L3If> = up_ifaces(t, nd).into_iter().filter(|i| nd.mpls.runs_on(&i.name)).collect();
            let mut links = Vec::new();
            for i in &mine {
                for j in &theirs {
                    if i.net.addr != j.net.addr && i.net.prefix == j.net.prefix && i.net.contains(j.net.addr) {
                        links.push((i.name.clone(), j.net.addr));
                    }
                }
            }
            let Some(peer_id) = nd.ldp_router_id() else { continue };
            if links.is_empty() {
                continue;
            }
            let mut addresses: Vec<Ipv4Addr> = l3_ifaces(nd).into_iter().map(|i| i.net.addr).collect();
            addresses.sort_unstable();
            addresses.dedup();
            out.push(LdpNeighbor { name: nd.name.clone(), peer_id, local_id, links, addresses });
        }
        out.sort_by_key(|n| n.peer_id);
        out
    }

    /// Every prefix with the label this router bound and the ones its peers bound.
    pub fn ldp_bindings(&mut self, t: &Topology, d: &Device) -> Vec<Binding> {
        let plan = self.mpls_plan(t, d);
        let peers: Vec<(Ipv4Addr, Vec<(Ipv4Net, Option<u32>)>)> = self
            .ldp_neighbors(t, d)
            .into_iter()
            .filter_map(|n| {
                let nd = t.devices.iter().find(|x| x.ldp_router_id() == Some(n.peer_id) && x.name == n.name)?;
                Some((n.peer_id, self.local_fecs(t, nd).into_iter().map(|(r, l)| (r.net, l)).collect()))
            })
            .collect();
        plan.fecs
            .into_iter()
            .map(|f| {
                let remote = peers.iter().filter_map(|(id, rows)| rows.iter().find(|(n, _)| *n == f.net).map(|(_, l)| (*id, *l))).collect();
                Binding { net: f.net, local: f.local, remote }
            })
            .collect()
    }

    /// The rows of `show mpls forwarding-table`.
    pub fn mpls_forwarding(&mut self, t: &Topology, d: &Device) -> Vec<FwdRow> {
        let plan = self.mpls_plan(t, d);
        let mut rows = Vec::new();
        for f in &plan.fecs {
            if let (Some(local), Some((out, iface, nh))) = (f.local, &f.out) {
                rows.push(FwdRow { local, out: Some(*out), what: f.net.to_string(), iface: iface.clone(), next_hop: Some(*nh) });
            }
        }
        for v in &plan.vpn {
            rows.push(FwdRow { local: v.label, out: None, what: format!("{}[V]", v.vrf), iface: format!("aggregate/{}", v.vrf), next_hop: None });
        }
        rows.sort_by_key(|r| r.local);
        rows
    }

    /// A VRF's routing table as its own simulation has it, without the VPN routes.
    pub(crate) fn vrf_local_table(&mut self, t: &Topology, d: &Device, vrf: &str) -> Option<Vec<RouteEntry>> {
        d.vrf(vrf)?;
        self.vrf_sync(t);
        let (sim, topo) = self.vrf_inner(t, vrf)?;
        let vd = topo.device(d.id)?;
        Some(sim.routing_table(topo, vd))
    }

    /// The routers this router exchanges VPN-IPv4 routes with: the other end's id and the address
    /// this router has configured for it.
    fn vpn_peers(&mut self, t: &Topology, d: &Device) -> Vec<(DeviceId, Ipv4Addr)> {
        let Some(cfg) = d.bgp.as_ref() else { return Vec::new() };
        if !cfg.neighbors.iter().any(|n| n.vpnv4) {
            return Vec::new();
        }
        let view = self.bgp_state(t);
        let Some(me) = view.routers.get(&d.id) else { return Vec::new() };
        let mut out = Vec::new();
        for n in &me.neighbors {
            if n.state != SessionState::Established {
                continue;
            }
            let (Some(peer), Some(nc)) = (n.peer, cfg.neighbor(n.addr)) else { continue };
            if !(nc.vpnv4 && nc.vpnv4_extended) || nc.remote_as != Some(cfg.asn) {
                continue;
            }
            let Some(pcfg) = t.device(peer).and_then(|pd| pd.bgp.as_ref()) else { continue };
            let back =
                view.routers.get(&peer).and_then(|r| r.neighbors.iter().find(|x| x.peer == Some(d.id) && x.state == SessionState::Established));
            if back.is_some_and(|b| pcfg.neighbor(b.addr).is_some_and(|c| c.vpnv4 && c.vpnv4_extended)) {
                out.push((peer, n.addr));
            }
        }
        out
    }

    /// The routes of the VRFs of a router that export them.
    pub fn vpn_exports(&mut self, t: &Topology, pd: &Device) -> Vec<VpnRoute> {
        if pd.mpls.interfaces.is_empty() {
            return Vec::new();
        }
        let plan = self.mpls_plan(t, pd);
        let mut out = Vec::new();
        for v in &pd.vrfs {
            let (Some(rd), false) = (&v.rd, v.export.is_empty()) else { continue };
            let Some(label) = plan.vpn.iter().find(|l| l.vrf == v.name).map(|l| l.label) else { continue };
            for r in self.vrf_local_table(t, pd, &v.name).unwrap_or_default() {
                if r.code == 'L' {
                    continue;
                }
                out.push(VpnRoute {
                    origin: pd.id,
                    vrf: v.name.clone(),
                    rd: rd.clone(),
                    net: r.net,
                    next_hop: r.via.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    label,
                    rts: v.export.clone(),
                    metric: r.metric,
                });
            }
        }
        out
    }

    /// The routes the other routers export that this VRF imports.
    pub fn vpn_imports(&mut self, t: &Topology, d: &Device, vrf: &str) -> Vec<VpnRoute> {
        let Some(v) = d.vrf(vrf) else { return Vec::new() };
        if v.import.is_empty() || d.mpls.interfaces.is_empty() {
            return Vec::new();
        }
        let mut found: BTreeMap<String, VpnRoute> = BTreeMap::new();
        for (peer, addr) in self.vpn_peers(t, d) {
            let Some(pd) = t.device(peer) else { continue };
            for mut r in self.vpn_exports(t, pd) {
                if r.rts.iter().any(|x| v.import.contains(x)) {
                    r.next_hop = addr;
                    found.entry(r.net.to_string()).or_insert(r);
                }
            }
        }
        found.into_values().collect()
    }

    /// The VPN routes a router exports and imports.
    pub fn vpn_view(&mut self, t: &Topology, d: &Device) -> VpnView {
        let local = self.vpn_exports(t, d);
        let mut imported = Vec::new();
        for v in &d.vrfs {
            for r in self.vpn_imports(t, d, &v.name) {
                imported.push((v.name.clone(), r));
            }
        }
        VpnView { local, imported }
    }

    /// The transport label for a packet to the router at `pe` that leaves by `out`: `Some(None)`
    /// when it needs none (the next hop pops it, or the router is adjacent), `None` when the way
    /// is not label-switched.
    fn transport_label(&mut self, t: &Topology, d: &Device, out: &L3If, pe: Ipv4Addr) -> Option<Option<u32>> {
        if !d.mpls.runs_on(&out.name) {
            return None;
        }
        let plan = self.mpls_plan(t, d);
        let f = plan.fecs.iter().filter(|f| f.net.contains(pe)).max_by_key(|f| f.net.prefix)?;
        match &f.out {
            Some((Out::Swap(l), _, _)) => Some(Some(*l)),
            Some((Out::Pop, _, _)) => Some(None),
            Some((Out::Untagged, _, _)) => None,
            None => f.local.is_none().then_some(None),
        }
    }

    /// Where a packet in a VRF goes when the best route to its destination is one imported from a
    /// VPN: out of the interface towards the exporting router, with the labels to impose kept for
    /// [`Sim::transmit`].
    pub(crate) fn vpn_route(&mut self, t: &Topology, d: &Device, vrf: &str, src: Ipv4Addr, dst: Ipv4Addr) -> Option<(L3If, Ipv4Addr)> {
        self.mpls_pending = None;
        let v = d.vrf(vrf)?;
        if v.import.is_empty() {
            return None;
        }
        let best = self.vpn_imports(t, d, vrf).into_iter().filter(|r| r.net.contains(dst)).max_by_key(|r| r.net.prefix)?;
        let local = self.vrf_local_table(t, d, vrf).unwrap_or_default();
        if local.iter().any(|x| x.net.contains(dst) && x.net.prefix >= best.net.prefix) {
            return None;
        }
        let saved = self.cur_vrf.take();
        let found = self.route_flow(t, d, src, best.next_hop);
        self.cur_vrf = saved;
        let (out, nh) = found?;
        let transport = self.transport_label(t, d, &out, best.next_hop)?;
        let mut stack: Vec<u32> = transport.into_iter().collect();
        stack.push(best.label);
        self.mpls_pending = Some((dst, stack));
        Some((out, nh))
    }

    /// Puts a datagram on the wire with the labels [`Sim::vpn_route`] chose, when it is the one.
    /// Returns the datagram back when no labels are waiting for it.
    pub(crate) fn mpls_impose(&mut self, t: &Topology, d: &Device, out: &L3If, nh: Ipv4Addr, datagram: Vec<u8>) -> Result<(), Vec<u8>> {
        let Some((dst, labels)) = self.mpls_pending.take() else { return Err(datagram) };
        if out.vrf.is_some() || crate::vpn::is_tunnel(out.port) || datagram.get(16..20) != Some(&dst.octets()[..]) {
            return Err(datagram);
        }
        let ttl = datagram.get(8).copied().unwrap_or(64);
        let body = mpls::encode(&labels, ttl, &datagram);
        self.bump(d.id, "MPLS imposed");
        // A frame that cannot be sent leaves no trace beyond the event log, as for a dropped packet.
        let _ = self.mpls_transmit(t, d, out, nh, body);
        Ok(())
    }

    /// Sends an MPLS frame to the next hop, resolving its MAC with ARP first (a frame that has to
    /// wait for ARP is dropped, as an IP packet is on a router).
    fn mpls_transmit(&mut self, t: &Topology, d: &Device, out: &L3If, nh: Ipv4Addr, body: Vec<u8>) -> Result<(), String> {
        if loopback::is_loopback(out.port) {
            return Err(format!("{nh} is not on {}", out.name));
        }
        let frame = |dst: MacAddr, payload: Vec<u8>| Frame { dst, src: out.mac, vlan: out.vlan, ethertype: mpls::ETHERTYPE_MPLS, payload };
        if out.port != SVI_PORT && t.is_serial(End { device: d.id, port: out.port }) {
            let f = Frame { vlan: None, ..frame(MacAddr::BROADCAST, body) };
            self.l3_emit(t, d, out, f);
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
            self.l3_emit(t, d, out, frame(mac, body));
            return Ok(());
        }
        let asked = self.st(d.id).asked_mut(out.vrf.as_deref());
        let ask = asked.get(&nh).is_none_or(|at| now.saturating_sub(*at) >= ARP_RETRY_US);
        if ask {
            asked.insert(nh, now);
            let req = Arp { op: ArpOp::Request, sender_mac: out.mac, sender_ip: out.net.addr, target_mac: MacAddr::ZERO, target_ip: nh };
            let f = Frame { dst: MacAddr::BROADCAST, src: out.mac, vlan: out.vlan, ethertype: ETHERTYPE_ARP, payload: req.encode() };
            self.l3_emit(t, d, out, f);
        }
        Err(format!("waiting for ARP of {nh}; frame dropped"))
    }

    /// An MPLS frame that came in on `ifc`: a VPN label of this router ends it in a VRF, any
    /// other label is swapped or popped on the way to the next hop.
    pub(crate) fn mpls_in(&mut self, t: &Topology, d: &Device, ifc: &L3If, payload: &[u8]) -> Result<(), String> {
        let (stack, rest) = mpls::decode(payload).map_err(|e| e.to_string())?;
        if !d.routes_ip() || !d.mpls.runs_on(&ifc.name) {
            return Err(format!("MPLS is not enabled on {}", ifc.name));
        }
        let top = stack[0];
        let plan = self.mpls_plan(t, d);
        self.bump(d.id, "MPLS switched");
        if let Some(v) = plan.vpn.iter().find(|v| v.label == top.label) {
            if stack.len() != 1 || rest.first().is_none_or(|b| b >> 4 != 4) {
                return Err(format!("label {} is a VPN label and ends the stack on an IPv4 packet", top.label));
            }
            let mut vi = ifc.clone();
            vi.vrf = Some(v.vrf.clone());
            let saved = std::mem::replace(&mut self.cur_vrf, Some(v.vrf.clone()));
            let r = self.ip_in(t, d, &vi, rest);
            self.cur_vrf = saved;
            return r;
        }
        let Some((out, iface, nh)) = plan.fecs.iter().find(|f| f.local == Some(top.label)).and_then(|f| f.out.clone()) else {
            return Err(format!("no binding for label {}", top.label));
        };
        if top.ttl <= 1 {
            return Err("MPLS TTL expired in transit".into());
        }
        let ttl = top.ttl - 1;
        let outif = up_ifaces(t, d).into_iter().find(|i| i.name == iface).ok_or_else(|| format!("{iface} is down"))?;
        let mut entries: Vec<Entry> = stack[1..].to_vec();
        match out {
            Out::Swap(l) => entries.insert(0, Entry { label: l, tc: top.tc, bottom: false, ttl }),
            Out::Pop => {}
            Out::Untagged => return Err(format!("label {} has no outgoing label", top.label)),
        }
        if entries.is_empty() {
            return self.transmit(t, d, &outif, nh, rest.to_vec());
        }
        let body = mpls::encode_entries(&entries, rest);
        self.mpls_transmit(t, d, &outif, nh, body)
    }
}
