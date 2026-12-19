//! MPLS and layer-3 VPNs: `mpls ip`, `mpls ldp router-id`, `address-family vpnv4` lines of BGP in
//! the running configuration, and the `show` commands for labels and VPN routes. The labels and
//! the VPN routes are the simulator's (`netlabcraft_sim::mpls`).

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use netlabcraft_core::parse_ip;
use netlabcraft_model::bgp::Bgp;
use netlabcraft_model::mpls::MAX_INTERFACES;
use netlabcraft_model::routing::loopback_number;
use netlabcraft_model::{Device, DeviceKind, ifname};
use netlabcraft_sim::mpls::{Out, VpnRoute};

use super::{Ctx, R};
use crate::grammar::Id;

const ROUTERS_ONLY: &str = "% MPLS needs a router";

fn out_word(o: Option<Out>) -> String {
    match o {
        Some(Out::Pop) => "Pop Label".into(),
        Some(Out::Swap(l)) => l.to_string(),
        Some(Out::Untagged) | None => "No Label".into(),
    }
}

fn label_word(l: Option<u32>) -> String {
    l.map_or("imp-null".into(), |l| l.to_string())
}

/// The LDP router id a line names: an address of this router or one of its loopbacks.
fn router_id(d: &Device, text: &str) -> Result<Ipv4Addr, String> {
    let text = text.trim();
    if let Some(n) = loopback_number(text) {
        return d
            .loopbacks
            .iter()
            .find(|l| l.number == n)
            .and_then(|l| l.ip)
            .map(|net| net.addr)
            .ok_or_else(|| format!("% {text} has no IPv4 address"));
    }
    let a = parse_ip(text).map_err(|e| format!("% {e}"))?;
    if a.is_unspecified() || a.is_multicast() || a.is_broadcast() {
        return Err("% That is not a unicast address".into());
    }
    Ok(a)
}

pub(super) fn command(c: &mut Ctx, id: Id, args: &[String]) -> R {
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("").trim().to_string();
    if c.d()?.kind != DeviceKind::Router {
        return Err(ROUTERS_ONLY.into());
    }
    match id {
        Id::MplsIp | Id::NoMplsIp => {
            let names = super::routing::if_names(c)?;
            let d = c.dm()?;
            for n in names {
                if id == Id::MplsIp {
                    if !d.mpls.interfaces.contains(&n) && d.mpls.interfaces.len() >= MAX_INTERFACES {
                        return Err(format!("% At most {MAX_INTERFACES} interfaces run MPLS"));
                    }
                    d.mpls.interfaces.insert(n);
                } else {
                    d.mpls.interfaces.remove(&n);
                }
            }
            Ok(String::new())
        }
        Id::MplsLdpRouterId => {
            let a = router_id(c.d()?, &arg(0))?;
            c.dm()?.mpls.router_id = Some(a);
            Ok(String::new())
        }
        Id::NoMplsLdpRouterId => {
            c.dm()?.mpls.router_id = None;
            Ok(String::new())
        }
        Id::ShowMplsInterfaces => {
            let d = c.d()?;
            if d.mpls.interfaces.is_empty() {
                return Ok("No interface runs MPLS (`mpls ip`).".into());
            }
            let mut s = format!("{:<28} {:<12} {:<7} {:<7} {:<7} Operational\n", "Interface", "IP", "Tunnel", "BGP", "Static");
            for n in &d.mpls.interfaces {
                let _ = writeln!(s, "{:<28} {:<12} {:<7} {:<7} {:<7} Yes", n, "Yes (ldp)", "No", "No", "No");
            }
            Ok(s.trim_end().to_string())
        }
        Id::ShowMplsLdpNeighbor => {
            let t = &*c.t;
            let d = t.device(c.dev).ok_or("% That device no longer exists")?;
            let rows = c.sim.ldp_neighbors(t, d);
            if rows.is_empty() {
                return Ok("No LDP neighbour: `mpls ip` on both ends of a link makes two routers neighbours.".into());
            }
            let mut s = String::new();
            for n in rows {
                let _ = writeln!(s, "    Peer LDP Ident: {}:0; Local LDP Ident {}:0", n.peer_id, n.local_id);
                let _ = writeln!(s, "        State: Oper; Downstream (labels come from the routing tables: no LDP message is sent)");
                let _ = writeln!(s, "        LDP discovery sources:");
                for (iface, addr) in &n.links {
                    let _ = writeln!(s, "          {iface}, Src IP addr: {addr}");
                }
                let _ = writeln!(s, "        Addresses bound to peer LDP Ident:");
                for chunk in n.addresses.chunks(2) {
                    let line: Vec<String> = chunk.iter().map(|a| format!("{:<16}", a.to_string())).collect();
                    let _ = writeln!(s, "          {}", line.concat().trim_end());
                }
            }
            Ok(s.trim_end().to_string())
        }
        Id::ShowMplsLdpBindings => {
            let t = &*c.t;
            let d = t.device(c.dev).ok_or("% That device no longer exists")?;
            let rows = c.sim.ldp_bindings(t, d);
            if rows.is_empty() {
                return Ok("No label bindings: run `mpls ip` on an interface first.".into());
            }
            let mut s = String::new();
            for (i, b) in rows.iter().enumerate() {
                let _ = writeln!(s, "  lib entry: {}, rev {}", b.net, i + 2);
                let _ = writeln!(s, "        local binding:  label: {}", label_word(b.local));
                for (id, l) in &b.remote {
                    let _ = writeln!(s, "        remote binding: lsr: {id}:0, label: {}", label_word(*l));
                }
            }
            Ok(s.trim_end().to_string())
        }
        Id::ShowMplsForwarding => {
            let t = &*c.t;
            let d = t.device(c.dev).ok_or("% That device no longer exists")?;
            let rows = c.sim.mpls_forwarding(t, d);
            if rows.is_empty() {
                return Ok("The label forwarding table is empty (`mpls ip` on the interfaces towards the neighbours).".into());
            }
            let mut s = format!("{:<10} {:<10} {:<18} {:<14} Next Hop\n", "Local", "Outgoing", "Prefix", "Outgoing");
            let _ = writeln!(s, "{:<10} {:<10} {:<18} interface", "Label", "Label", "or Tunnel Id");
            for r in rows {
                let iface = if r.iface.starts_with("aggregate/") { r.iface.clone() } else { ifname::short(&r.iface) };
                let nh = r.next_hop.map_or(String::new(), |a| a.to_string());
                let _ = writeln!(s, "{:<10} {:<10} {:<18} {:<14} {nh}", r.local, out_word(r.out), r.what, iface);
            }
            Ok(s.trim_end().to_string())
        }
        Id::ShowIpBgpVpnv4All | Id::ShowIpBgpVpnv4Vrf => {
            let t = &*c.t;
            let d = t.device(c.dev).ok_or("% That device no longer exists")?;
            let only = (id == Id::ShowIpBgpVpnv4Vrf).then(|| arg(0));
            if let Some(name) = &only
                && d.vrf(name).is_none()
            {
                return Err(format!("% VRF {name} does not exist"));
            }
            let view = c.sim.vpn_view(t, d);
            Ok(vpn_table(d, &view.local, &view.imported, only.as_deref()))
        }
        _ => Err("% Not an MPLS command".into()),
    }
}

fn vpn_row(local: bool, r: &VpnRoute) -> String {
    let flags = if local { "*> " } else { "*>i" };
    let (pref, weight) = if local { (String::new(), 32768) } else { ("100".to_string(), 0) };
    format!("{flags}{:<18} {:<18} {:>6} {:>6} {:>6} ?", r.net.to_string(), r.next_hop.to_string(), r.metric, pref, weight)
}

/// `show ip bgp vpnv4 all` (or one VRF): the routes grouped by route distinguisher.
fn vpn_table(d: &Device, local: &[VpnRoute], imported: &[(String, VpnRoute)], only: Option<&str>) -> String {
    let mut groups: Vec<(String, Option<String>, Vec<String>)> = Vec::new();
    let mut add = |rd: &str, vrf: Option<&str>, row: String| {
        if let Some(g) = groups.iter_mut().find(|g| g.0 == rd) {
            if g.1.is_none() {
                g.1 = vrf.map(str::to_string);
            }
            g.2.push(row);
        } else {
            groups.push((rd.to_string(), vrf.map(str::to_string), vec![row]));
        }
    };
    for r in local.iter().filter(|r| only.is_none_or(|v| r.vrf == v)) {
        add(&r.rd, Some(&r.vrf), vpn_row(true, r));
    }
    for (vrf, r) in imported.iter().filter(|(v, _)| only.is_none_or(|o| v == o)) {
        let own = d.vrf(vrf).filter(|v| v.rd.as_deref() == Some(r.rd.as_str())).map(|v| v.name.as_str());
        add(&r.rd, own, vpn_row(false, r));
    }
    if groups.is_empty() {
        return "No VPN route: a VRF needs `rd` and `route-target`, and the two routers an iBGP session with `address-family vpnv4`.".into();
    }
    let mut s = format!("BGP table version is 1, local router ID is {}\n", netlabcraft_sim::bgp::router_id(d));
    s.push_str("Status codes: s suppressed, d damped, h history, * valid, > best, i - internal\nOrigin codes: i - IGP, e - EGP, ? - incomplete\n\n");
    let _ = writeln!(s, "{:<19}{:<19} {:>6} {:>6} {:>6} Path", "   Network", "Next Hop", "Metric", "LocPrf", "Weight");
    for (rd, vrf, rows) in groups {
        match vrf {
            Some(v) => {
                let _ = writeln!(s, "Route Distinguisher: {rd} (default for vrf {v})");
            }
            None => {
                let _ = writeln!(s, "Route Distinguisher: {rd}");
            }
        }
        for r in rows {
            let _ = writeln!(s, "{r}");
        }
    }
    s.trim_end().to_string()
}

/// The global lines of the running configuration.
pub(crate) fn global_lines(s: &mut String, d: &Device) {
    if let Some(a) = d.mpls.router_id {
        let _ = writeln!(s, "mpls ldp router-id {a} force");
    }
}

/// The lines under one interface.
pub(crate) fn iface_lines(s: &mut String, d: &Device, name: &str) {
    if d.mpls.runs_on(name) {
        s.push_str(" mpls ip\n");
    }
}

/// The `address-family vpnv4` section of the BGP configuration.
pub(crate) fn bgp_lines(s: &mut String, b: &Bgp) {
    let on: Vec<_> = b.neighbors.iter().filter(|n| n.vpnv4).collect();
    if on.is_empty() {
        return;
    }
    let _ = writeln!(s, " address-family vpnv4");
    for n in on {
        let _ = writeln!(s, "  neighbor {} activate", n.addr);
        // Activating a neighbour turns extended communities on, so a replay needs the `no` line to
        // keep a session that switched them off.
        if n.vpnv4_extended {
            let _ = writeln!(s, "  neighbor {} send-community extended", n.addr);
        } else {
            let _ = writeln!(s, "  no neighbor {} send-community extended", n.addr);
        }
    }
    let _ = writeln!(s, " exit-address-family");
}
