//! CDP-style neighbour discovery: which router or switch is at the other end of each cable.
//!
//! Computed from the topology like the other protocols here: a neighbour is listed when both
//! devices run discovery (on by default; `no cdp run` turns it off for a device, `no cdp enable`
//! for one port) and the cable is up. Hosts don't take part.
//!
//! The advertisements themselves go on the wire too (`netlabcraft_wire::cdp`): each port of a device
//! that runs CDP sends one every `cdp timer` seconds (60 by default), with the hold time of `cdp
//! holdtime` (180 s), the first a few seconds after the lab starts. They are built from the device's state
//! when they are due, so `no cdp run` and `no cdp enable` silence them, and switches and routers
//! that receive one take it in quietly (it is a link-local group address, never forwarded).
//!
//! Entries age: each port keeps what it last heard for the sender's hold time (refreshed when the
//! sender's timer comes round), so a neighbour that goes silent with the cable still up stays listed,
//! its time left counting down, until the hold time runs out ([`Sim::cdp_silent`]).

use std::collections::BTreeMap;

use netlabcraft_core::{DeviceId, Ipv4Net};
use netlabcraft_model::{Device, DeviceKind, End, Topology};
use netlabcraft_wire::Frame;
use netlabcraft_wire::cdp::{self, Cdp};

use crate::{Sim, port_up};

/// The control tick CDP is considered at; each device sends at its own timer.
pub const CDP_EVERY_US: u64 = 1_000_000;
/// Seconds between advertisements by default (`cdp timer`).
pub const DEFAULT_TIMER_SECS: u64 = 60;
/// Seconds a neighbour keeps an advertisement by default (`cdp holdtime`).
pub const DEFAULT_HOLD_SECS: u8 = 180;
/// The second of the timer's period at which a device sends (a device announces itself soon after it starts).
const FIRST_AT_SECS: u64 = 5;

/// Seconds between the device's advertisements (`cdp timer`).
pub fn timer_secs(d: &Device) -> u64 {
    crate::knob_number(d, "cdp timer").filter(|n| *n > 0).unwrap_or(DEFAULT_TIMER_SECS)
}

/// Seconds a neighbour keeps the device's advertisement (`cdp holdtime`).
pub fn hold_secs(d: &Device) -> u8 {
    crate::knob_number(d, "cdp holdtime").map_or(DEFAULT_HOLD_SECS, |n| u8::try_from(n).unwrap_or(u8::MAX))
}

/// One neighbour seen on one of our ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub name: String,
    pub kind: DeviceKind,
    pub platform: String,
    /// Our port.
    pub local: String,
    /// Their port.
    pub remote: String,
    /// The address they advertise: their port's, else their first interface address.
    pub address: Option<Ipv4Net>,
}

fn speaks(d: &Device) -> bool {
    matches!(d.kind, DeviceKind::Router | DeviceKind::Switch) && !d.cdp_off
}

/// The neighbours a device hears.
pub fn neighbors(t: &Topology, d: &Device) -> Vec<Neighbor> {
    if !speaks(d) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (i, p) in d.ports.iter().enumerate() {
        let end = End { device: d.id, port: i };
        if p.cdp_off || !port_up(t, end) {
            continue;
        }
        let Some(q) = t.peer(end) else { continue };
        let Some(nd) = t.device(q.device).filter(|nd| speaks(nd)) else { continue };
        let Some(np) = nd.ports.get(q.port).filter(|np| !np.cdp_off) else { continue };
        let address = np.ip.or_else(|| crate::l3_ifaces(nd).first().map(|i| i.net));
        out.push(Neighbor {
            name: nd.name.clone(),
            kind: nd.kind,
            platform: nd.catalogue_model().label.to_string(),
            local: p.name.clone(),
            remote: np.name.clone(),
            address,
        });
    }
    out
}

/// What a device's port advertises, or `None` when it doesn't send.
pub fn advertisement(d: &Device, port: usize) -> Option<Cdp> {
    let p = d.ports.get(port).filter(|p| speaks(d) && !p.cdp_off)?;
    let capabilities = match d.kind {
        DeviceKind::Router => cdp::CAP_ROUTER,
        _ if d.ip_routing => cdp::CAP_ROUTER | cdp::CAP_SWITCH,
        _ => cdp::CAP_SWITCH,
    };
    let address = p.ip.or_else(|| crate::l3_ifaces(d).first().map(|i| i.net)).map(|n| n.addr);
    Some(Cdp {
        ttl: hold_secs(d),
        device_id: d.name.clone(),
        address,
        port_id: p.name.clone(),
        capabilities,
        software: format!("NetLabCraft {}", env!("CARGO_PKG_VERSION")),
        platform: d.catalogue_model().label.to_string(),
    })
}

/// What a port last heard from its neighbour, and when it forgets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Seen {
    pub neighbor: Neighbor,
    /// Simulated time (µs) the entry expires at: the sender's hold time after its last advertisement.
    pub until: u64,
}

impl Sim {
    /// Neighbours a device still lists though they no longer advertise (`no cdp run` or `no cdp enable`
    /// at their end, with the cable still up): each is kept until the hold time of its last
    /// advertisement runs out. The second value is the seconds left. A cable that goes down, or
    /// discovery turned off at this end, clears the entry at once.
    pub fn cdp_silent(&self, t: &Topology, d: &Device) -> Vec<(Neighbor, u64)> {
        if !speaks(d) {
            return Vec::new();
        }
        let live = neighbors(t, d);
        let mut out = Vec::new();
        for ((id, port), seen) in &self.cdp_seen {
            if *id != d.id || seen.until <= self.now || live.iter().any(|n| n.local == seen.neighbor.local) {
                continue;
            }
            let end = End { device: d.id, port: *port };
            if d.ports.get(*port).is_some_and(|p| !p.cdp_off) && port_up(t, end) && t.peer(end).is_some() {
                out.push((seen.neighbor.clone(), (seen.until - self.now).div_ceil(1_000_000)));
            }
        }
        out
    }

    /// Keeps the table of what each port heard: a neighbour that advertises refreshes its entry (at
    /// its own timer, and when it first appears), one that went silent keeps the old one until it expires.
    fn age_cdp(&mut self, t: &Topology, at: u64) {
        let second = at / 1_000_000;
        let mut live: BTreeMap<(DeviceId, usize), Neighbor> = BTreeMap::new();
        for d in t.devices.iter().filter(|d| speaks(d)) {
            for n in neighbors(t, d) {
                if let Some(i) = d.ports.iter().position(|p| p.name == n.local) {
                    live.insert((d.id, i), n);
                }
            }
        }
        // Forget what no longer applies: expired, receiver not listening, cable down.
        self.cdp_seen.retain(|(id, port), seen| {
            let Some(d) = t.device(*id).filter(|d| speaks(d)) else { return false };
            let end = End { device: *id, port: *port };
            seen.until > at && d.ports.get(*port).is_some_and(|p| !p.cdp_off) && port_up(t, end) && t.peer(end).is_some()
        });
        for (key, n) in live {
            let Some(sender) = t.devices.iter().find(|x| x.name == n.name) else { continue };
            let due = second % timer_secs(sender) == FIRST_AT_SECS % timer_secs(sender);
            let fresh = !self.cdp_seen.get(&key).is_some_and(|s| s.neighbor == n);
            if due || fresh {
                self.cdp_seen.insert(key, Seen { neighbor: n, until: at + u64::from(hold_secs(sender)) * 1_000_000 });
            }
        }
    }

    /// The advertisements due at control tick `at` (a microsecond time that is a whole second).
    pub(crate) fn send_cdp(&mut self, t: &Topology, at: u64) {
        self.age_cdp(t, at);
        let second = at / 1_000_000;
        let mut frames = Vec::new();
        for d in t.devices.iter().filter(|d| speaks(d)) {
            let timer = timer_secs(d);
            if second % timer != FIRST_AT_SECS % timer {
                continue;
            }
            for (i, p) in d.ports.iter().enumerate() {
                let Some(c) = advertisement(d, i) else { continue };
                let payload = c.encode();
                let ethertype = u16::try_from(payload.len()).unwrap_or(0);
                let f = Frame { dst: cdp::CDP_GROUP, src: p.mac, vlan: None, ethertype, payload };
                frames.push((End { device: d.id, port: i }, f.encode()));
            }
        }
        for (from, f) in frames {
            self.queue_at(t, from, f, at);
        }
    }
}
