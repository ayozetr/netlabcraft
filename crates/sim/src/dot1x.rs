//! IEEE 802.1X port-based access control on the wired ports of a switch.
//!
//! A switch with `dot1x system-auth-control` and a port set to `authentication port-control
//! auto` lets nothing through that port but EAPOL until the host on it has logged in. The switch
//! is a pass-through authenticator (IEEE 802.1X-2020 §8): the host's supplicant (a PC or server
//! with a login on its port, `dot1x.supplicant`) answers the switch's EAP identity request, and
//! every EAP message the host sends goes on to the authentication server's RADIUS service inside
//! an Access-Request (RFC 3579), exactly as the controller does for a WPA2-Enterprise network;
//! the Server's side is [`crate::peap`], so the login is the same PEAP tunnel with its optional
//! certificate. The server's answer decides the port: an accept opens it, a reject keeps it shut.
//!
//! A host that never answers (no supplicant) leaves the port in the guest VLAN once the switch
//! has asked three times (`authentication event no-response action authorize vlan N`); a host
//! the server refuses can be given the auth-fail VLAN (`authentication event fail action
//! authorize vlan N`). A VLAN given this way is not the port's configured access VLAN, and
//! lasts as long as the state does (a link change or `dot1x re-authenticate` starts over).
//!
//! With `authentication open` on a port, traffic passes before the login ends (the login still
//! runs and the guest and auth-fail VLANs still apply to the port's state).
//!
//! **MAC authentication bypass** (`mab`, with `authentication order dot1x mab` or `mab dot1x`):
//! a host that cannot run a supplicant is checked by its address. The switch asks the RADIUS
//! server with a PAP Access-Request whose user name and password are the host's MAC address as
//! twelve lowercase hex digits (the convention of the field); an accept authorizes the port, a
//! reject goes on to the next method of the order (or fails). In `dot1x mab` order the second
//! method starts when the host has not answered three identity requests, or when its login failed.
//!
//! **Host modes** (`authentication host-mode`): `single-host` (one host; a second MAC behind
//! the port is a violation: `authentication violation shutdown|restrict|protect|replace`),
//! `multi-host` (the first host's login opens the port for every host behind it),
//! `multi-auth` (each host logs in on its own and only authorized hosts pass) and
//! `multi-domain` (one data host and one voice host, each on its own). Several hosts share a port
//! behind a hub; EAPOL stops at the first bridge, so hosts behind a switch can only be checked
//! by MAB.
//!
//! **A VLAN from the server**: an Access-Accept with Tunnel-Type VLAN and a Tunnel-Private-Group-ID
//! (RFC 2868, set per user in the Server's AAA service) puts the host's port in that VLAN.
//!
//! **Timers**: `dot1x timeout quiet-period` (a failed login is tried again after it, unless an
//! auth-fail VLAN holds the port), `supp-timeout` (a host that stops answering mid-login fails),
//! `server-timeout` (a RADIUS server that does not answer fails the login) and, with
//! `authentication periodic`, `reauth-period` (an accepted host logs in again).
//!
//! The wireless side of 802.1X lives in [`crate::wlan`]; the frames are the same
//! ([`netlabcraft_wire::wlan::Eapol`]), here carried in Ethernet frames to the PAE group address.

use std::collections::{BTreeMap, BTreeSet};

use netlabcraft_core::{DeviceId, MacAddr, VlanId};
use netlabcraft_model::knobs::Scope;
use netlabcraft_model::l2sec::ErrCause;
use netlabcraft_model::wlan::mgmt_addr;
use netlabcraft_model::{Device, DeviceKind, End, SwitchportMode, Topology};
use netlabcraft_wire::radius::{ACCESS_ACCEPT, ACCESS_CHALLENGE, RADIUS_PORT, Radius};
use netlabcraft_wire::wlan::{EAP_FAILURE, EAP_IDENTITY, EAP_PEAP, EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, ETHERTYPE_EAPOL, Eap, Eapol, PEAP_START};
use netlabcraft_wire::{Frame, Udp};

use crate::{DebugKind, Sim, port_up};

/// The group address EAPOL frames from a supplicant go to (IEEE 802.1X-2020 §11.1.1).
pub const PAE_GROUP: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]);

/// How long, in simulated seconds, the switch waits between its identity requests unless
/// `dot1x timeout tx-period` says otherwise.
pub const DEFAULT_TX_PERIOD: u64 = 30;
/// Seconds a failed login waits before the switch starts it again (`dot1x timeout quiet-period`).
pub const DEFAULT_QUIET_PERIOD: u64 = 60;
/// Seconds the switch waits for the host to answer a request (`dot1x timeout supp-timeout`).
pub const DEFAULT_SUPP_TIMEOUT: u64 = 30;
/// Seconds the switch waits for the RADIUS server (`dot1x timeout server-timeout`).
pub const DEFAULT_SERVER_TIMEOUT: u64 = 30;
/// Seconds between the logins of an accepted host under `authentication periodic`.
pub const DEFAULT_REAUTH_PERIOD: u64 = 3600;
/// Requests the switch sends a host before it decides nobody is there (for the guest VLAN).
const REQUESTS: u64 = 3;
/// Most logins a switch keeps waiting for a RADIUS answer.
const MAX_WAITS: usize = 64;
/// Most hosts one controlled port tells apart.
const MAX_HOSTS: usize = 8;
const SECOND: u64 = 1_000_000;

/// What `authentication port-control` says about a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// The host has to log in.
    Auto,
    /// Always open, no login asked.
    ForceAuthorized,
    /// Always shut.
    ForceUnauthorized,
}

impl Control {
    pub fn name(self) -> &'static str {
        match self {
            Control::Auto => "auto",
            Control::ForceAuthorized => "force-authorized",
            Control::ForceUnauthorized => "force-unauthorized",
        }
    }
}

/// How a port came to be open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// `force-authorized`.
    Forced,
    /// The server accepted the host's login.
    Authenticated,
    /// The server accepted the host's MAC address (MAC authentication bypass).
    Mab,
    /// Nobody answered, and the guest VLAN took the port.
    GuestVlan(VlanId),
    /// The server refused the host, and the auth-fail VLAN took the port.
    AuthFailVlan(VlanId),
}

/// Whether a controlled port carries traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Authorized(Via),
    /// Shut, and why.
    Unauthorized(&'static str),
}

/// A way of checking a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Method {
    /// EAP over LAN: the host's supplicant logs in.
    #[default]
    Dot1x,
    /// MAC authentication bypass: the host's address is the login.
    Mab,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::Dot1x => "dot1x",
            Method::Mab => "mab",
        }
    }

    fn parse(w: &str) -> Option<Method> {
        match w {
            "dot1x" => Some(Method::Dot1x),
            "mab" => Some(Method::Mab),
            _ => None,
        }
    }
}

/// `authentication host-mode`: how many hosts a port serves and how each is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMode {
    Single,
    Multi,
    MultiAuth,
    MultiDomain,
}

impl HostMode {
    pub fn name(self) -> &'static str {
        match self {
            HostMode::Single => "single-host",
            HostMode::Multi => "multi-host",
            HostMode::MultiAuth => "multi-auth",
            HostMode::MultiDomain => "multi-domain",
        }
    }
}

/// `authentication violation`: what the port does about a second host on a single-host port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breach {
    Shutdown,
    Restrict,
    Protect,
    Replace,
}

impl Breach {
    pub fn name(self) -> &'static str {
        match self {
            Breach::Shutdown => "shutdown",
            Breach::Restrict => "restrict",
            Breach::Protect => "protect",
            Breach::Replace => "replace",
        }
    }
}

/// Where a login has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Phase {
    /// Asked for an identity; nothing answered yet.
    #[default]
    Waiting,
    /// The host answered and its login is going back and forth with the server.
    Running,
    Success,
    Failed,
}

/// Who the switch is waiting for while a login is under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Wait {
    #[default]
    Nobody,
    Host,
    Server,
}

/// One login of a controlled port: the port's own (the first host) or one of the other hosts of
/// a `multi-auth` or `multi-domain` port.
#[derive(Debug, Clone, Default)]
pub struct PortAuth {
    pub(crate) since: u64,
    pub(crate) phase: Phase,
    pub(crate) peer: Option<End>,
    pub(crate) mac: Option<MacAddr>,
    pub(crate) identity: String,
    pub(crate) radius_state: Option<Vec<u8>>,
    pub(crate) rx: u32,
    pub(crate) tx: u32,
    /// The host this login is for (the far end of the cable, or a host behind a hub), its address
    /// from the lab, whether it has a supplicant and EAPOL can reach it, and whether it is a phone.
    pub(crate) host: Option<End>,
    pub(crate) host_mac: Option<MacAddr>,
    pub(crate) supplicant: bool,
    pub(crate) eapol: bool,
    pub(crate) phone: bool,
    /// How the host was (or is being) checked, and which methods were tried.
    pub(crate) method: Method,
    pub(crate) dot1x_tried: bool,
    pub(crate) mab_tried: bool,
    /// The VLAN the server's accept named.
    pub(crate) vlan: Option<VlanId>,
    pub(crate) wait: Wait,
    pub(crate) wait_at: u64,
    pub(crate) decided_at: u64,
    /// The other hosts of a multi-auth or multi-domain port, by address (only on the port's own login).
    pub(crate) others: BTreeMap<MacAddr, PortAuth>,
    /// Hosts the violation rule turned away (only on the port's own login).
    pub(crate) violators: BTreeSet<MacAddr>,
}

/// A host's supplicant on one port.
#[derive(Debug, Clone, Default)]
pub struct Supp {
    pub(crate) peer: Option<End>,
    pub(crate) tunnel: Option<crate::peap::ClientTunnel>,
    pub(crate) result: Option<bool>,
    pub(crate) rx: u32,
    pub(crate) tx: u32,
}

/// A login the switch asked a RADIUS server about, by the switch's source port.
#[derive(Debug, Clone)]
pub(crate) struct WiredWait {
    switch: DeviceId,
    port: usize,
    /// The host's login on that port (`None`: the port's own).
    mac: Option<MacAddr>,
    mab: bool,
    authenticator: [u8; 16],
    secret: String,
}

/// What a person sees of a controlled port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub control: Control,
    pub verdict: Verdict,
    pub phase: &'static str,
    pub identity: String,
    pub mac: Option<MacAddr>,
    pub rx: u32,
    pub tx: u32,
    pub mode: HostMode,
    pub method: Method,
    /// The VLAN the server named for the host, if it did.
    pub assigned: Option<VlanId>,
    /// The other hosts of the port: address, method, status word and identity.
    pub others: Vec<HostInfo>,
    /// Hosts the violation rule turned away.
    pub violators: Vec<MacAddr>,
}

/// One host of a multi-auth or multi-domain port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub mac: MacAddr,
    pub method: Method,
    pub verdict: Verdict,
    pub identity: String,
    pub phone: bool,
}

/// What a host's login came to (the EAP identifier to answer with, whether it worked, the VLAN).
#[derive(Debug, Clone, Copy)]
struct Outcome {
    id: u8,
    ok: bool,
    vlan: Option<u16>,
}

/// A host cabled behind a controlled port.
#[derive(Debug, Clone, Copy)]
struct Behind {
    end: End,
    mac: MacAddr,
    supplicant: bool,
    /// EAPOL gets to it: only cables and hubs lie between (a bridge stops the frames).
    eapol: bool,
    phone: bool,
}

/// What is due for a login when its timer runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    /// The second method (MAC authentication bypass) starts.
    Mab,
    /// The RADIUS server did not answer.
    Server,
    /// The host stopped answering.
    Host,
    /// The login starts over.
    Restart,
}

/// The MAC address as MAC authentication bypass sends it: twelve lowercase hex digits, the
/// user name and the password of the request.
pub fn mab_name(mac: MacAddr) -> String {
    mac.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether the switch has 802.1X turned on (`dot1x system-auth-control`).
pub fn system_on(d: &Device) -> bool {
    d.kind == DeviceKind::Switch && d.knobs.get(Scope::Global, "dot1x system-auth-control").is_some()
}

/// What `authentication port-control` says about a switch port; `None` when 802.1X does not
/// control it (not set, a trunk, a routed port, or the switch has it off).
pub fn control(d: &Device, port: usize) -> Option<Control> {
    if !system_on(d) {
        return None;
    }
    let p = d.ports.get(port)?;
    if p.routed || !d.is_switchport(port) || p.switchport.mode == SwitchportMode::Trunk {
        return None;
    }
    let line = d.knobs.get(Scope::Iface(&p.name), "authentication port-control")?;
    match line.split_whitespace().last()? {
        "auto" => Some(Control::Auto),
        "force-authorized" => Some(Control::ForceAuthorized),
        "force-unauthorized" => Some(Control::ForceUnauthorized),
        _ => None,
    }
}

/// The last word of an interface setting.
fn last_word(d: &Device, port: usize, key: &str) -> Option<String> {
    let p = d.ports.get(port)?;
    d.knobs.get(Scope::Iface(&p.name), key)?.split_whitespace().last().map(str::to_string)
}

fn has(d: &Device, port: usize, key: &str) -> bool {
    d.ports.get(port).is_some_and(|p| d.knobs.get(Scope::Iface(&p.name), key).is_some())
}

fn vlan_setting(d: &Device, port: usize, key: &str) -> Option<VlanId> {
    VlanId::new(last_word(d, port, key)?.parse().ok()?)
}

/// The guest VLAN of a port (`authentication event no-response action authorize vlan N`).
pub fn guest_vlan(d: &Device, port: usize) -> Option<VlanId> {
    vlan_setting(d, port, "authentication event no-response action authorize vlan")
}

/// The auth-fail VLAN of a port (`authentication event fail action authorize vlan N`).
pub fn auth_fail_vlan(d: &Device, port: usize) -> Option<VlanId> {
    vlan_setting(d, port, "authentication event fail action authorize vlan")
}

/// Whether the port lets traffic through before the host has logged in (`authentication open`).
/// The login still runs; the port only stops being closed until it ends.
pub fn open_access(d: &Device, port: usize) -> bool {
    has(d, port, "authentication open")
}

/// A number of seconds from a setting, or its default.
fn seconds(d: &Device, port: usize, key: &str, default: u64) -> u64 {
    last_word(d, port, key).and_then(|w| w.parse::<u64>().ok()).filter(|n| *n > 0).unwrap_or(default)
}

/// Seconds between the switch's identity requests on a port.
pub fn tx_period(d: &Device, port: usize) -> u64 {
    seconds(d, port, "dot1x timeout tx-period", DEFAULT_TX_PERIOD)
}

/// Seconds a failed login waits before it starts over (`dot1x timeout quiet-period`).
pub fn quiet_period(d: &Device, port: usize) -> u64 {
    seconds(d, port, "dot1x timeout quiet-period", DEFAULT_QUIET_PERIOD)
}

/// Seconds the switch waits for the host (`dot1x timeout supp-timeout`).
pub fn supp_timeout(d: &Device, port: usize) -> u64 {
    seconds(d, port, "dot1x timeout supp-timeout", DEFAULT_SUPP_TIMEOUT)
}

/// Seconds the switch waits for the RADIUS server (`dot1x timeout server-timeout`).
pub fn server_timeout(d: &Device, port: usize) -> u64 {
    seconds(d, port, "dot1x timeout server-timeout", DEFAULT_SERVER_TIMEOUT)
}

/// Seconds between the logins of an accepted host (`dot1x timeout reauth-period`), used when
/// `authentication periodic` is set.
pub fn reauth_period(d: &Device, port: usize) -> u64 {
    seconds(d, port, "dot1x timeout reauth-period", DEFAULT_REAUTH_PERIOD)
}

/// Whether accepted hosts log in again after the re-authentication period.
pub fn periodic(d: &Device, port: usize) -> bool {
    has(d, port, "authentication periodic")
}

/// Whether MAC authentication bypass is on for the port (`mab`).
pub fn mab_on(d: &Device, port: usize) -> bool {
    has(d, port, "mab")
}

/// The methods the port tries, in order (`authentication order`; `dot1x mab` when it is not
/// set). MAC authentication bypass is left out unless `mab` is set.
pub fn methods(d: &Device, port: usize) -> Vec<Method> {
    let listed: Vec<Method> = d
        .ports
        .get(port)
        .and_then(|p| d.knobs.get(Scope::Iface(&p.name), "authentication order"))
        .map(|l| l.split_whitespace().skip(2).filter_map(|w| Method::parse(w.trim_end_matches(','))).collect())
        .unwrap_or_default();
    let mut v = if listed.is_empty() { vec![Method::Dot1x, Method::Mab] } else { listed };
    v.retain(|m| *m != Method::Mab || mab_on(d, port));
    if v.is_empty() {
        v.push(Method::Dot1x);
    }
    v
}

/// `authentication host-mode` of a port (`single-host` when it is not set).
pub fn host_mode(d: &Device, port: usize) -> HostMode {
    match last_word(d, port, "authentication host-mode").as_deref() {
        Some("multi-host") => HostMode::Multi,
        Some("multi-auth") => HostMode::MultiAuth,
        Some("multi-domain") => HostMode::MultiDomain,
        _ => HostMode::Single,
    }
}

/// `authentication violation` of a port (`shutdown` when it is not set).
pub fn breach(d: &Device, port: usize) -> Breach {
    match last_word(d, port, "authentication violation").as_deref() {
        Some("restrict") => Breach::Restrict,
        Some("protect") => Breach::Protect,
        Some("replace") => Breach::Replace,
        _ => Breach::Shutdown,
    }
}

/// Whether the switch can ask a RADIUS server about a login: `aaa new-model`, a RADIUS server,
/// and `aaa authentication dot1x default group radius`.
pub fn method_ready(d: &Device) -> bool {
    d.access.aaa
        && !d.access.radius_servers.is_empty()
        && d.knobs.get(Scope::Global, "aaa authentication dot1x default").is_some_and(|l| l.contains("radius"))
}

fn eapol_frame(src: MacAddr, dst: MacAddr, e: &Eapol) -> Frame {
    Frame { dst, src, vlan: None, ethertype: ETHERTYPE_EAPOL, payload: e.encode() }
}

fn port_name(d: &Device, port: usize) -> String {
    d.ports.get(port).map(|p| p.name.clone()).unwrap_or_default()
}

/// The port's own login and the others, with the key each is found by.
fn sessions(a: &PortAuth) -> impl Iterator<Item = (Option<MacAddr>, &PortAuth)> {
    std::iter::once((None, a)).chain(a.others.iter().map(|(m, s)| (Some(*m), s)))
}

/// The hosts cabled behind a controlled port: the one at the far end of the cable, or those
/// beyond hubs and switches. A frame for the PAE group stops at a switch, so hosts behind one
/// are told apart but cannot be sent EAPOL.
fn hosts_behind(t: &Topology, from: End) -> Vec<Behind> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<DeviceId> = BTreeSet::new();
    seen.insert(from.device);
    let mut todo: Vec<(End, bool)> = t.peer(from).map(|p| (p, true)).into_iter().collect();
    while let Some((e, eapol)) = todo.pop() {
        if out.len() >= MAX_HOSTS || !seen.insert(e.device) {
            continue;
        }
        let Some(dev) = t.device(e.device) else { continue };
        if dev.kind.is_host() {
            let Some(p) = dev.ports.get(e.port) else { continue };
            out.push(Behind { end: e, mac: p.mac, supplicant: p.supplicant.is_some(), eapol, phone: dev.kind == DeviceKind::Phone });
        } else if matches!(dev.kind, DeviceKind::Hub | DeviceKind::Switch) {
            let through = eapol && dev.kind == DeviceKind::Hub;
            for port in 0..dev.ports.len() {
                let me = End { device: dev.id, port };
                if port == e.port || !port_up(t, me) {
                    continue;
                }
                if let Some(next) = t.peer(me) {
                    todo.push((next, through));
                }
            }
        }
    }
    out.sort_by_key(|h| (h.end.device.0, h.end.port));
    out
}

/// When a login's timer runs out and what is due then (simulated microseconds).
fn session_due(d: &Device, port: usize, s: &PortAuth) -> Option<(u64, Due)> {
    match s.phase {
        Phase::Waiting if s.method == Method::Dot1x && !s.mab_tried && s.host_mac.is_some() && methods(d, port).contains(&Method::Mab) => {
            Some((s.since.saturating_add(tx_period(d, port).saturating_mul(REQUESTS).saturating_mul(SECOND)), Due::Mab))
        }
        Phase::Running => match s.wait {
            Wait::Server => Some((s.wait_at.saturating_add(server_timeout(d, port).saturating_mul(SECOND)), Due::Server)),
            Wait::Host => Some((s.wait_at.saturating_add(supp_timeout(d, port).saturating_mul(SECOND)), Due::Host)),
            Wait::Nobody => None,
        },
        Phase::Failed if auth_fail_vlan(d, port).is_none() => {
            Some((s.decided_at.saturating_add(quiet_period(d, port).saturating_mul(SECOND)), Due::Restart))
        }
        Phase::Success if periodic(d, port) => Some((s.decided_at.saturating_add(reauth_period(d, port).saturating_mul(SECOND)), Due::Restart)),
        _ => None,
    }
}

impl Sim {
    fn sess(&self, dev: DeviceId, port: usize, key: Option<MacAddr>) -> Option<&PortAuth> {
        let a = self.state.get(&dev)?.dot1x.get(&port)?;
        match key {
            None => Some(a),
            Some(m) => a.others.get(&m),
        }
    }

    fn sess_mut(&mut self, dev: DeviceId, port: usize, key: Option<MacAddr>) -> Option<&mut PortAuth> {
        let a = self.state.get_mut(&dev)?.dot1x.get_mut(&port)?;
        match key {
            None => Some(a),
            Some(m) => a.others.get_mut(&m),
        }
    }

    /// What one login says about its host.
    fn session_verdict(&self, d: &Device, port: usize, a: Option<&PortAuth>) -> Verdict {
        let Some(a) = a else { return Verdict::Unauthorized("the login has not started") };
        match a.phase {
            Phase::Success if a.method == Method::Mab => Verdict::Authorized(Via::Mab),
            Phase::Success => Verdict::Authorized(Via::Authenticated),
            Phase::Failed => match auth_fail_vlan(d, port) {
                Some(v) => Verdict::Authorized(Via::AuthFailVlan(v)),
                None => Verdict::Unauthorized("the server refused the login"),
            },
            Phase::Running => Verdict::Unauthorized("the login is under way"),
            Phase::Waiting => {
                let wait = tx_period(d, port).saturating_mul(REQUESTS).saturating_mul(SECOND);
                if self.now.saturating_sub(a.since) >= wait {
                    if a.method == Method::Dot1x && !a.mab_tried && a.host_mac.is_some() && methods(d, port).contains(&Method::Mab) {
                        Verdict::Unauthorized("nobody answered; the MAC address is checked next")
                    } else {
                        match guest_vlan(d, port) {
                            Some(v) => Verdict::Authorized(Via::GuestVlan(v)),
                            None => Verdict::Unauthorized("no supplicant answered"),
                        }
                    }
                } else {
                    Verdict::Unauthorized("waiting for the host to answer")
                }
            }
        }
    }

    /// The port's own verdict (the first host's login).
    fn dot1x_verdict(&self, d: &Device, port: usize) -> Option<(Control, Verdict)> {
        let ctl = control(d, port)?;
        let a = self.state.get(&d.id).and_then(|s| s.dot1x.get(&port));
        let v = match ctl {
            Control::ForceAuthorized => Verdict::Authorized(Via::Forced),
            Control::ForceUnauthorized => Verdict::Unauthorized("port-control is force-unauthorized"),
            Control::Auto => self.session_verdict(d, port, a),
        };
        Some((ctl, v))
    }

    /// The verdict for traffic of one host: in `multi-auth` and `multi-domain` each host has its
    /// own login, and a host the violation rule turned away has none.
    fn host_verdict(&self, d: &Device, port: usize, host: Option<MacAddr>) -> Option<(Control, Verdict)> {
        let (ctl, v) = self.dot1x_verdict(d, port)?;
        let (Some(host), Control::Auto) = (host, ctl) else { return Some((ctl, v)) };
        let Some(a) = self.state.get(&d.id).and_then(|s| s.dot1x.get(&port)) else { return Some((ctl, v)) };
        if a.violators.contains(&host) {
            return Some((ctl, Verdict::Unauthorized("another host owns the port (802.1X violation)")));
        }
        match host_mode(d, port) {
            HostMode::Single | HostMode::Multi => Some((ctl, v)),
            HostMode::MultiAuth | HostMode::MultiDomain => {
                if a.host_mac.is_none() || a.host_mac == Some(host) {
                    Some((ctl, v))
                } else {
                    let own = a.others.get(&host);
                    Some((ctl, own.map_or(Verdict::Unauthorized("this host has not started a login"), |s| self.session_verdict(d, port, Some(s)))))
                }
            }
        }
    }

    /// Whether any host of the port is authorized (for frames that go to every host).
    fn any_authorized(&self, d: &Device, port: usize) -> bool {
        let Some((ctl, v)) = self.dot1x_verdict(d, port) else { return true };
        if matches!(v, Verdict::Authorized(_)) {
            return true;
        }
        ctl == Control::Auto
            && self
                .state
                .get(&d.id)
                .and_then(|s| s.dot1x.get(&port))
                .is_some_and(|a| a.others.values().any(|s| matches!(self.session_verdict(d, port, Some(s)), Verdict::Authorized(_))))
    }

    /// What the console shows of a controlled port.
    pub fn dot1x_port(&self, d: &Device, port: usize) -> Option<PortInfo> {
        let (control, verdict) = self.dot1x_verdict(d, port)?;
        let a = self.state.get(&d.id).and_then(|s| s.dot1x.get(&port));
        Some(PortInfo {
            control,
            verdict,
            phase: match a.map(|a| a.phase) {
                None => "not started",
                Some(Phase::Waiting) => "waiting for the host",
                Some(Phase::Running) => "authenticating",
                Some(Phase::Success) => "authenticated",
                Some(Phase::Failed) => "failed",
            },
            identity: a.map(|a| a.identity.clone()).unwrap_or_default(),
            mac: a.and_then(|a| a.mac.or(a.host_mac)),
            rx: a.map_or(0, |a| a.rx),
            tx: a.map_or(0, |a| a.tx),
            mode: host_mode(d, port),
            method: a.map(|a| a.method).unwrap_or_default(),
            assigned: a.and_then(|a| a.vlan).filter(|_| matches!(verdict, Verdict::Authorized(Via::Authenticated | Via::Mab))),
            others: a
                .map(|a| {
                    a.others
                        .iter()
                        .map(|(m, s)| HostInfo {
                            mac: *m,
                            method: s.method,
                            verdict: self.session_verdict(d, port, Some(s)),
                            identity: s.identity.clone(),
                            phone: s.phone,
                        })
                        .collect()
                })
                .unwrap_or_default(),
            violators: a.map(|a| a.violators.iter().copied().collect()).unwrap_or_default(),
        })
    }

    /// The VLAN 802.1X gave a port in place of its access VLAN (guest, auth-fail or the one the
    /// server named), if it did.
    pub fn dot1x_vlan(&self, d: &Device, port: usize) -> Option<VlanId> {
        match self.dot1x_verdict(d, port)?.1 {
            Verdict::Authorized(Via::GuestVlan(v) | Via::AuthFailVlan(v)) => Some(v),
            Verdict::Authorized(Via::Authenticated | Via::Mab) => self.state.get(&d.id).and_then(|s| s.dot1x.get(&port)).and_then(|a| a.vlan),
            _ => None,
        }
    }

    /// Whether `vlan` is the one 802.1X gave the port; `None` when it gave it none.
    pub(crate) fn dot1x_carries(&self, d: &Device, port: usize, vlan: VlanId) -> Option<bool> {
        self.dot1x_vlan(d, port).map(|v| v == vlan)
    }

    /// Why a frame arriving on a controlled, unauthorized port is dropped; `None` when the port
    /// is open (or not controlled).
    pub(crate) fn dot1x_ingress(&self, d: &Device, port: usize, src: MacAddr) -> Option<String> {
        if !system_on(d) || open_access(d, port) {
            return None;
        }
        match self.host_verdict(d, port, Some(src)) {
            Some((_, Verdict::Unauthorized(why))) => Some(format!("802.1X: the port is not authorized ({why}); only EAPOL is accepted")),
            _ => None,
        }
    }

    /// Whether a frame leaving `from` is stopped because the port is controlled and not yet
    /// authorized (EAPOL always gets out; a unicast frame goes only to an authorized host).
    pub(crate) fn dot1x_egress_blocked(&self, t: &Topology, from: End, frame: &[u8]) -> bool {
        let Some(d) = t.device(from.device) else { return false };
        if !system_on(d) || open_access(d, from.port) || self.dot1x_verdict(d, from.port).is_none() {
            return false;
        }
        let f = Frame::decode(frame).ok();
        if f.as_ref().is_some_and(|f| f.ethertype == ETHERTYPE_EAPOL) {
            return false;
        }
        match f.filter(|f| f.dst.0.first().is_some_and(|b| b & 1 == 0)) {
            Some(f) => !matches!(self.host_verdict(d, from.port, Some(f.dst)), Some((_, Verdict::Authorized(_)))),
            None => !self.any_authorized(d, from.port),
        }
    }

    /// Forgets every login and supplicant state: each port starts over the next time the clock
    /// runs.
    pub fn forget_dot1x(&mut self) {
        for st in self.state.values_mut() {
            st.dot1x.clear();
            st.supp.clear();
        }
        self.dot1x_wired.clear();
    }

    /// `dot1x re-authenticate`: the port's login starts again. Whether the port was controlled.
    pub fn dot1x_reauthenticate(&mut self, d: DeviceId, port: usize) -> bool {
        let Some(a) = self.state.get_mut(&d).and_then(|s| s.dot1x.remove(&port)) else { return false };
        let hosts: Vec<End> = a.peer.into_iter().chain(a.host).chain(a.others.values().filter_map(|s| s.host)).collect();
        for h in hosts {
            if let Some(s) = self.state.get_mut(&h.device) {
                s.supp.remove(&h.port);
            }
        }
        a.peer.is_some()
    }

    /// A host's supplicant on a port: whether its login worked (`None`: not decided yet) and the
    /// EAPOL frames it received and sent.
    pub fn dot1x_supplicant(&self, d: DeviceId, port: usize) -> Option<(Option<bool>, u32, u32)> {
        self.state.get(&d).and_then(|s| s.supp.get(&port)).map(|s| (s.result, s.rx, s.tx))
    }

    /// Drops what no longer holds: a port that is not controlled, down, or cabled to something
    /// else, and a supplicant whose port went the same way.
    pub(crate) fn dot1x_sync(&mut self, t: &Topology) {
        for (id, st) in &mut self.state {
            let Some(d) = t.device(*id) else { continue };
            st.dot1x.retain(|port, a| {
                let end = End { device: *id, port: *port };
                control(d, *port) == Some(Control::Auto) && port_up(t, end) && a.peer == t.peer(end)
            });
            st.supp.retain(|port, s| {
                let end = End { device: *id, port: *port };
                d.ports.get(*port).is_some_and(|p| p.supplicant.is_some()) && port_up(t, end) && s.peer == t.peer(end)
            });
        }
        self.dot1x_wired.retain(|_, w| t.device(w.switch).is_some_and(|d| control(d, w.port) == Some(Control::Auto)));
    }

    /// Starts the login on every controlled port that has a cable and has not started one, and
    /// on every host behind it that needs a login of its own: the host's supplicant says it is
    /// there (EAPOL-Start), or the switch asks for an identity, or (MAC authentication bypass)
    /// the switch asks the server about the host's address.
    pub(crate) fn dot1x_kick(&mut self, t: &Topology) {
        let now = self.now;
        for d in t.devices.iter().filter(|d| system_on(d)) {
            for port in 0..d.ports.len() {
                if control(d, port) != Some(Control::Auto) {
                    continue;
                }
                let end = End { device: d.id, port };
                let Some(peer) = t.peer(end) else { continue };
                if !port_up(t, end) {
                    continue;
                }
                let hosts = hosts_behind(t, end);
                if self.state.get(&d.id).and_then(|s| s.dot1x.get(&port)).is_none_or(|a| a.peer != Some(peer)) {
                    let owner = hosts.iter().find(|h| h.supplicant && h.eapol).or(hosts.first());
                    let a = PortAuth {
                        since: now,
                        peer: Some(peer),
                        host: owner.map(|h| h.end),
                        host_mac: owner.map(|h| h.mac),
                        supplicant: owner.is_some_and(|h| h.supplicant),
                        eapol: owner.is_none_or(|h| h.eapol),
                        phone: owner.is_some_and(|h| h.phone),
                        ..PortAuth::default()
                    };
                    self.st(d.id).dot1x.insert(port, a);
                    self.dot1x_begin(t, d, port, None);
                }
                self.dot1x_hosts(t, d, port, &hosts);
            }
        }
    }

    /// The other hosts behind a port: their logins in the modes that give each its own, the
    /// violation in `single-host` (and the second of a kind in `multi-domain`).
    fn dot1x_hosts(&mut self, t: &Topology, d: &Device, port: usize, hosts: &[Behind]) {
        let mode = host_mode(d, port);
        if let Some(a) = self.st(d.id).dot1x.get_mut(&port) {
            a.others.retain(|m, _| hosts.iter().any(|h| h.mac == *m));
            a.violators.retain(|m| hosts.iter().any(|h| h.mac == *m));
        }
        for h in hosts {
            let Some(a) = self.state.get(&d.id).and_then(|s| s.dot1x.get(&port)) else { return };
            let Some(owner) = a.host_mac else { return };
            if h.mac == owner || a.violators.contains(&h.mac) || a.others.contains_key(&h.mac) {
                continue;
            }
            match mode {
                HostMode::Multi => {}
                HostMode::MultiAuth | HostMode::MultiDomain => {
                    if mode == HostMode::MultiDomain && (a.phone == h.phone || a.others.values().any(|s| s.phone == h.phone)) {
                        self.dot1x_violation(d, port, h.mac);
                        continue;
                    }
                    let since = self.now;
                    if let Some(a) = self.st(d.id).dot1x.get_mut(&port) {
                        let s = PortAuth {
                            since,
                            peer: a.peer,
                            host: Some(h.end),
                            host_mac: Some(h.mac),
                            supplicant: h.supplicant,
                            eapol: h.eapol,
                            phone: h.phone,
                            ..PortAuth::default()
                        };
                        a.others.insert(h.mac, s);
                    }
                    self.dot1x_begin(t, d, port, Some(h.mac));
                }
                HostMode::Single => {
                    if breach(d, port) == Breach::Replace {
                        let (since, peer) = (self.now, a.peer);
                        let name = port_name(d, port);
                        self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: {} replaces {owner} on the port (violation replace)", h.mac));
                        let fresh = PortAuth {
                            since,
                            peer,
                            host: Some(h.end),
                            host_mac: Some(h.mac),
                            supplicant: h.supplicant,
                            eapol: h.eapol,
                            phone: h.phone,
                            violators: BTreeSet::from([owner]),
                            ..PortAuth::default()
                        };
                        self.st(d.id).dot1x.insert(port, fresh);
                        self.dot1x_begin(t, d, port, None);
                    } else {
                        self.dot1x_violation(d, port, h.mac);
                    }
                }
            }
        }
    }

    /// A host the port will not serve: `authentication violation` says what happens.
    fn dot1x_violation(&mut self, d: &Device, port: usize, mac: MacAddr) {
        let name = port_name(d, port);
        if let Some(a) = self.st(d.id).dot1x.get_mut(&port) {
            a.violators.insert(mac);
        }
        match breach(d, port) {
            Breach::Shutdown => {
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: security violation: {mac} is another host on the port"));
                self.err_disable(d, port, ErrCause::SecurityViolation, &format!("802.1X security violation: {mac} is another host on the port"));
            }
            Breach::Restrict => {
                self.log(d.id, &format!("{name}: 802.1X security violation: {mac} is another host on the port; its frames are dropped"));
            }
            Breach::Protect | Breach::Replace => {
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: security violation: frames of {mac} are dropped silently"));
            }
        }
    }

    /// The first method of a login: the host's supplicant, an identity request, or the host's address.
    fn dot1x_begin(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>) {
        let has_mac = self.sess(d.id, port, key).is_some_and(|a| a.host_mac.is_some());
        if has_mac && methods(d, port).first() == Some(&Method::Mab) {
            self.mab_start(t, d, port, key);
        } else {
            self.dot1x_start(t, d, port, key);
        }
    }

    /// The EAPOL way: the host's supplicant announces itself, or the switch asks for an identity.
    fn dot1x_start(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>) {
        let now = self.now;
        let name = port_name(d, port);
        let Some(a) = self.sess_mut(d.id, port, key) else { return };
        a.method = Method::Dot1x;
        a.dot1x_tried = true;
        a.phase = Phase::Waiting;
        a.since = now;
        let (host, supp, eapol) = (a.host, a.supplicant, a.eapol);
        match host.filter(|_| supp && eapol).and_then(|h| t.device(h.device).map(|hd| (h, hd))) {
            Some((h, hd)) => {
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: link up, waiting for the EAPOL-Start of {}", hd.name));
                self.supplicant_start(t, hd, h.port);
            }
            None => {
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: link up, asking the host for its identity"));
                self.dot1x_identity_request(t, d, port, key);
            }
        }
    }

    fn dot1x_identity_request(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>) {
        self.seq += 1;
        let id = (self.seq % 255) as u8 + 1;
        self.dot1x_to_supplicant(t, d, port, key, Eapol::Eap(Eap { code: EAP_REQUEST, id, kind: Some(EAP_IDENTITY), data: Vec::new() }));
    }

    /// An EAPOL frame from the switch out of a port, to the supplicant once it has been heard
    /// (else to the group address).
    fn dot1x_to_supplicant(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>, e: Eapol) {
        let Some(p) = d.ports.get(port) else { return };
        let now = self.now;
        let dst = self.sess(d.id, port, key).and_then(|a| a.mac.or(a.host_mac.filter(|_| key.is_some()))).unwrap_or(PAE_GROUP);
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.tx = a.tx.saturating_add(1);
            a.wait = Wait::Host;
            a.wait_at = now;
        }
        self.emit_frame(t, d, port, &eapol_frame(p.mac, dst, &e));
    }

    /// The host's side of "I am here": an EAPOL-Start out of the port.
    fn supplicant_start(&mut self, t: &Topology, h: &Device, port: usize) {
        let peer = t.peer(End { device: h.id, port });
        let Some(p) = h.ports.get(port) else { return };
        let s = self.st(h.id).supp.entry(port).or_default();
        *s = Supp { peer, tx: 1, ..Supp::default() };
        self.emit_frame(t, h, port, &eapol_frame(p.mac, PAE_GROUP, &Eapol::Start));
    }

    fn supplicant_send(&mut self, t: &Topology, h: &Device, port: usize, to: MacAddr, e: Eap) {
        let Some(p) = h.ports.get(port) else { return };
        if let Some(s) = self.st(h.id).supp.get_mut(&port) {
            s.tx = s.tx.saturating_add(1);
        }
        self.emit_frame(t, h, port, &eapol_frame(p.mac, to, &Eapol::Eap(e)));
    }

    /// Which login a frame from `src` belongs to: the port's own, or that of another host.
    fn dot1x_key(&self, d: &Device, port: usize, src: MacAddr) -> Result<Option<MacAddr>, String> {
        let Some(a) = self.state.get(&d.id).and_then(|s| s.dot1x.get(&port)) else { return Ok(None) };
        if a.violators.contains(&src) {
            return Err("802.1X: a host the violation rule turned away: its frames are dropped".into());
        }
        if a.host_mac.is_none() || a.host_mac == Some(src) {
            Ok(None)
        } else if a.others.contains_key(&src) {
            Ok(Some(src))
        } else {
            Err(format!("802.1X: {src} has no login on this port ({}): EAPOL ignored", host_mode(d, port).name()))
        }
    }

    /// An EAPOL frame at a switch port: the start of a login, a logoff, or an EAP response to
    /// pass on to the authentication server.
    pub(crate) fn dot1x_switch_in(&mut self, t: &Topology, d: &Device, port: usize, f: &Frame) -> Result<(), String> {
        let Some(ctl) = control(d, port) else {
            return Err("802.1X is not controlling this port: an EAPOL frame is a link-local frame and stops at the first bridge".into());
        };
        let e = Eapol::decode(&f.payload).map_err(|e| e.to_string())?;
        let name = port_name(d, port);
        if ctl != Control::Auto {
            self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: EAPOL ignored, port-control is {}", ctl.name()));
            return Err(format!("802.1X: port-control is {}; the port does not ask for a login", ctl.name()));
        }
        let end = End { device: d.id, port };
        // A frame that arrives before the switch's own kick has started the port.
        if self.state.get(&d.id).is_none_or(|s| !s.dot1x.contains_key(&port)) {
            let since = self.now;
            self.st(d.id).dot1x.insert(port, PortAuth { since, peer: t.peer(end), eapol: true, ..PortAuth::default() });
        }
        let key = self.dot1x_key(d, port, f.src)?;
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.rx = a.rx.saturating_add(1);
        }
        match e {
            Eapol::Start => {
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: EAPOL-Start from {}, asking for its identity", f.src));
                if let Some(a) = self.sess_mut(d.id, port, key) {
                    a.phase = Phase::Waiting;
                    a.method = Method::Dot1x;
                    a.dot1x_tried = true;
                    a.mac = Some(f.src);
                    a.radius_state = None;
                }
                self.dot1x_identity_request(t, d, port, key);
                Ok(())
            }
            Eapol::Logoff => {
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: EAPOL-Logoff from {}: the port closes", f.src));
                let now = self.now;
                if let Some(a) = self.sess_mut(d.id, port, key) {
                    a.phase = Phase::Waiting;
                    a.since = now;
                    a.wait = Wait::Nobody;
                    a.radius_state = None;
                }
                Ok(())
            }
            Eapol::Eap(r) if r.code == EAP_RESPONSE => self.dot1x_relay(t, d, port, key, f.src, &r),
            _ => Err("an EAPOL frame the authenticator has no use for".into()),
        }
    }

    /// A pass-through authenticator: the host's EAP response goes to the RADIUS server inside
    /// an Access-Request, with the State the server gave last time.
    fn dot1x_relay(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>, from: MacAddr, r: &Eap) -> Result<(), String> {
        let name = port_name(d, port);
        let now = self.now;
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.mac = Some(from);
            if r.kind == Some(EAP_IDENTITY) {
                a.identity = String::from_utf8_lossy(&r.data).chars().take(64).collect();
                a.radius_state = None;
            }
            a.phase = Phase::Running;
            a.wait = Wait::Server;
            a.wait_at = now;
        }
        let (user, state) = self.sess(d.id, port, key).map(|a| (a.identity.clone(), a.radius_state.clone())).unwrap_or_default();
        self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: EAP response from {from} (identity `{user}`) goes to the authentication server"));
        let refuse = |me: &mut Sim, why: &str| {
            me.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: {why}: the login of `{user}` is refused"));
            me.dot1x_finish(t, d, port, key, Outcome { id: r.id, ok: false, vlan: None });
        };
        if !method_ready(d) {
            refuse(
                self,
                "no authentication method is configured (aaa new-model, a radius-server host and aaa authentication dot1x default group radius)",
            );
            return Ok(());
        }
        let Some((server, secret)) = d.access.radius_servers.first().cloned() else {
            refuse(self, "no RADIUS server");
            return Ok(());
        };
        let Some((_, src)) = mgmt_addr(d) else {
            refuse(self, "the switch has no address (an interface vlan with an IP address) to ask the server from");
            return Ok(());
        };
        let sport = self.next_port();
        self.seq += 1;
        let id = (self.seq % 256) as u8;
        let authenticator = netlabcraft_wire::md5::md5(format!("{}:{}:{user}:{port}", self.now, self.seq).as_bytes());
        let req = Radius::eap_request(id, authenticator, &user, &r.encode(), state.as_deref(), &secret, src.addr);
        if self.dot1x_wired.len() >= MAX_WAITS {
            self.dot1x_wired.clear();
        }
        self.dot1x_wired.insert(sport, WiredWait { switch: d.id, port, mac: key, mab: false, authenticator, secret });
        self.udp_out(t, d, src.addr, server, sport, RADIUS_PORT, req.encode())
    }

    /// MAC authentication bypass: the host's address, as user name and password, in a PAP
    /// Access-Request to the RADIUS server.
    fn mab_start(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>) {
        let name = port_name(d, port);
        let now = self.now;
        let Some(mac) = self.sess(d.id, port, key).and_then(|a| a.host_mac) else { return };
        let user = mab_name(mac);
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.method = Method::Mab;
            a.mab_tried = true;
            a.mac = Some(mac);
            a.identity = user.clone();
            a.phase = Phase::Running;
            a.radius_state = None;
            a.wait = Wait::Server;
            a.wait_at = now;
        }
        self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: MAC authentication bypass: the server is asked about {mac}"));
        let refuse = |me: &mut Sim, why: &str| {
            me.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: {why}: the address {mac} is refused"));
            me.mab_end(t, d, port, key, false, None);
        };
        if !method_ready(d) {
            refuse(
                self,
                "no authentication method is configured (aaa new-model, a radius-server host and aaa authentication dot1x default group radius)",
            );
            return;
        }
        let Some((server, secret)) = d.access.radius_servers.first().cloned() else {
            refuse(self, "no RADIUS server");
            return;
        };
        let Some((_, src)) = mgmt_addr(d) else {
            refuse(self, "the switch has no address (an interface vlan with an IP address) to ask the server from");
            return;
        };
        let sport = self.next_port();
        self.seq += 1;
        let id = (self.seq % 256) as u8;
        let authenticator = netlabcraft_wire::md5::md5(format!("{}:{}:{user}:{port}:mab", self.now, self.seq).as_bytes());
        let req = Radius::request(id, authenticator, &user, &user, &secret, src.addr);
        if self.dot1x_wired.len() >= MAX_WAITS {
            self.dot1x_wired.clear();
        }
        self.dot1x_wired.insert(sport, WiredWait { switch: d.id, port, mac: key, mab: true, authenticator, secret });
        let _ = self.udp_out(t, d, src.addr, server, sport, RADIUS_PORT, req.encode());
    }

    /// How a MAC authentication bypass ended: the port opens, or the next method is tried, or the
    /// login fails.
    fn mab_end(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>, ok: bool, vlan: Option<u16>) {
        let name = port_name(d, port);
        let now = self.now;
        let mac = self.sess(d.id, port, key).and_then(|a| a.host_mac).map_or_else(String::new, |m| m.to_string());
        let next = !ok && methods(d, port).contains(&Method::Dot1x) && self.sess(d.id, port, key).is_some_and(|a| !a.dot1x_tried);
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.wait = Wait::Nobody;
            a.decided_at = now;
            if next {
                a.phase = Phase::Waiting;
            } else {
                a.phase = if ok { Phase::Success } else { Phase::Failed };
                a.vlan = vlan.filter(|_| ok).and_then(VlanId::new);
            }
        }
        if ok {
            let into = vlan.map_or(String::new(), |v| format!(", VLAN {v} from the server"));
            self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the server accepted the address {mac}{into}: the port is authorized"));
            self.log(d.id, &format!("{name}: MAC authentication bypass of {mac} accepted"));
        } else if next {
            self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the server refused the address {mac}: the host is asked to log in"));
            self.dot1x_start(t, d, port, key);
        } else {
            self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the server refused the address {mac}: the port stays shut"));
            self.log(d.id, &format!("{name}: MAC authentication bypass of {mac} refused"));
        }
    }

    /// The server's answer to a login: the next EAP request for the host, or the verdict.
    pub(crate) fn dot1x_radius_answer(&mut self, t: &Topology, d: &Device, u: &Udp) -> Result<(), String> {
        let w = self.dot1x_wired.remove(&u.dst_port).ok_or("no 802.1X login waiting")?;
        if w.switch != d.id {
            return Err("RADIUS answer for another switch".into());
        }
        let r = Radius::decode(&u.payload).map_err(|e| e.to_string())?;
        if !r.verifies(&w.authenticator, &w.secret) {
            return Err("RADIUS answer signed with another secret".into());
        }
        if w.mab {
            self.mab_end(t, d, w.port, w.mac, r.code == ACCESS_ACCEPT, r.vlan());
            return Ok(());
        }
        if !r.checks_message(&w.authenticator, &w.secret) {
            return Err("RADIUS answer without a valid Message-Authenticator: discarded".into());
        }
        let eap = r.eap_message().and_then(|m| Eap::decode(&m).ok());
        let name = port_name(d, w.port);
        match r.code {
            ACCESS_CHALLENGE => {
                let eap = eap.ok_or("an Access-Challenge without EAP")?;
                if let Some(a) = self.sess_mut(d.id, w.port, w.mac) {
                    a.radius_state = r.state().map(<[u8]>::to_vec);
                }
                self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the server asks for more, the EAP request goes on to the host"));
                self.dot1x_to_supplicant(t, d, w.port, w.mac, Eapol::Eap(eap));
                Ok(())
            }
            ACCESS_ACCEPT => {
                self.dot1x_finish(t, d, w.port, w.mac, Outcome { id: eap.map_or(1, |e| e.id), ok: true, vlan: r.vlan() });
                Ok(())
            }
            _ => {
                self.dot1x_finish(t, d, w.port, w.mac, Outcome { id: eap.map_or(1, |e| e.id), ok: false, vlan: None });
                Ok(())
            }
        }
    }

    /// The verdict on a login: EAP Success or Failure to the host, and the port's new state. A
    /// refused host whose address may be checked next (`authentication order dot1x mab`) is.
    fn dot1x_finish(&mut self, t: &Topology, d: &Device, port: usize, key: Option<MacAddr>, o: Outcome) {
        let name = port_name(d, port);
        let now = self.now;
        let who = self.sess(d.id, port, key).map(|a| a.identity.clone()).unwrap_or_default();
        let mab_next =
            !o.ok && self.sess(d.id, port, key).is_some_and(|a| !a.mab_tried && a.host_mac.is_some()) && methods(d, port).contains(&Method::Mab);
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.phase = if o.ok { Phase::Success } else { Phase::Failed };
            a.radius_state = None;
            a.decided_at = now;
            a.vlan = o.vlan.filter(|_| o.ok).and_then(VlanId::new);
        }
        let verdict = if o.ok { "accepted: the port is authorized" } else { "refused: the port stays shut" };
        self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the server's answer for `{who}` is {verdict}"));
        if let (true, Some(v)) = (o.ok, o.vlan) {
            self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the server puts the host in VLAN {v}"));
        }
        let code = if o.ok { EAP_SUCCESS } else { EAP_FAILURE };
        self.dot1x_to_supplicant(t, d, port, key, Eapol::Eap(Eap { code, id: o.id, kind: None, data: Vec::new() }));
        if let Some(a) = self.sess_mut(d.id, port, key) {
            a.wait = Wait::Nobody;
        }
        if o.ok {
            self.log(d.id, &format!("{name}: 802.1X login of {who} accepted"));
        } else {
            self.log(d.id, &format!("{name}: 802.1X login of {who} refused"));
        }
        if mab_next {
            self.debug_log(d.id, DebugKind::Dot1x, &format!("{name}: the host's address is checked next"));
            self.mab_start(t, d, port, key);
        }
    }

    /// When the next 802.1X timer runs out, in simulated microseconds: a second method, a server
    /// or host that did not answer, a quiet period, a re-authentication.
    pub(crate) fn dot1x_next_expiry(&self, t: &Topology) -> Option<u64> {
        let mut best: Option<u64> = None;
        for (id, st) in &self.state {
            let Some(d) = t.device(*id) else { continue };
            for (port, a) in &st.dot1x {
                for (_, s) in sessions(a) {
                    if let Some((at, _)) = session_due(d, *port, s) {
                        best = Some(best.map_or(at, |b| b.min(at)));
                    }
                }
            }
        }
        best
    }

    /// Runs what is due: a login that waited too long fails, a failed one or an old one starts
    /// over, a host that did not answer is checked by its address. Each action changes the login
    /// so that it is no longer due.
    pub(crate) fn dot1x_fire(&mut self, t: &Topology) {
        let now = self.now;
        let mut due: Vec<(DeviceId, usize, Option<MacAddr>, Due)> = Vec::new();
        for (id, st) in &self.state {
            let Some(d) = t.device(*id) else { continue };
            for (port, a) in &st.dot1x {
                for (key, s) in sessions(a) {
                    if let Some((_, what)) = session_due(d, *port, s).filter(|(at, _)| *at <= now) {
                        due.push((*id, *port, key, what));
                    }
                }
            }
        }
        for (id, port, key, what) in due {
            let Some(d) = t.device(id) else { continue };
            let name = port_name(d, port);
            match what {
                Due::Mab => {
                    self.debug_log(id, DebugKind::Dot1x, &format!("{name}: nobody answered the identity requests: MAC authentication bypass"));
                    self.mab_start(t, d, port, key);
                }
                Due::Server | Due::Host => {
                    let who = if what == Due::Server { "the RADIUS server" } else { "the host" };
                    self.debug_log(id, DebugKind::Dot1x, &format!("{name}: {who} did not answer in time: the login fails"));
                    self.dot1x_wired.retain(|_, w| !(w.switch == id && w.port == port && w.mac == key));
                    if self.sess(id, port, key).is_some_and(|a| a.method == Method::Mab) {
                        self.mab_end(t, d, port, key, false, None);
                    } else {
                        self.dot1x_finish(t, d, port, key, Outcome { id: 1, ok: false, vlan: None });
                    }
                }
                Due::Restart => {
                    self.debug_log(id, DebugKind::Dot1x, &format!("{name}: the login starts over"));
                    self.dot1x_drop(id, port, key);
                }
            }
        }
        // Whatever is still due would make the clock spin: start it over.
        let mut stuck: Vec<(DeviceId, usize, Option<MacAddr>)> = Vec::new();
        for (id, st) in &self.state {
            let Some(d) = t.device(*id) else { continue };
            for (port, a) in &st.dot1x {
                for (key, s) in sessions(a) {
                    if session_due(d, *port, s).is_some_and(|(at, _)| at <= now) {
                        stuck.push((*id, *port, key));
                    }
                }
            }
        }
        for (id, port, key) in stuck {
            self.dot1x_drop(id, port, key);
        }
        self.dot1x_kick(t);
    }

    /// Forgets one login (the kick starts it again).
    fn dot1x_drop(&mut self, id: DeviceId, port: usize, key: Option<MacAddr>) {
        let Some(st) = self.state.get_mut(&id) else { return };
        match key {
            None => {
                st.dot1x.remove(&port);
            }
            Some(m) => {
                if let Some(a) = st.dot1x.get_mut(&port) {
                    a.others.remove(&m);
                }
            }
        }
        self.dot1x_wired.retain(|_, w| !(w.switch == id && w.port == port && (key.is_none() || w.mac == key)));
    }

    /// EAPOL at a host: the supplicant answers the switch, or learns how the login ended.
    pub(crate) fn dot1x_supplicant_in(&mut self, t: &Topology, d: &Device, port: usize, f: &Frame) -> Result<(), String> {
        let Some(login) = d.ports.get(port).and_then(|p| p.supplicant.clone()) else {
            return Err("no 802.1X login is set on this port: EAPOL ignored".into());
        };
        // A network card takes frames for its own address and for the PAE group: behind a hub the
        // switch's request to one host reaches the others too, and they leave it alone.
        if f.dst != PAE_GROUP && d.ports.get(port).is_some_and(|p| p.mac != f.dst) {
            return Err("an EAPOL frame for another host: ignored".into());
        }
        let e = Eapol::decode(&f.payload).map_err(|e| e.to_string())?;
        let peer = t.peer(End { device: d.id, port });
        {
            let s = self.st(d.id).supp.entry(port).or_default();
            s.peer = peer;
            s.rx = s.rx.saturating_add(1);
        }
        match e {
            Eapol::Eap(q) if q.code == EAP_REQUEST && q.kind == Some(EAP_IDENTITY) => {
                if let Some(s) = self.st(d.id).supp.get_mut(&port) {
                    s.tunnel = None;
                    s.result = None;
                }
                self.debug_log(d.id, DebugKind::Dot1x, &format!("the switch asks for an identity: answering `{}`", login.user));
                self.supplicant_send(
                    t,
                    d,
                    port,
                    f.src,
                    Eap { code: EAP_RESPONSE, id: q.id, kind: Some(EAP_IDENTITY), data: login.user.clone().into_bytes() },
                );
                Ok(())
            }
            Eapol::Eap(q) if q.code == EAP_REQUEST && q.kind == Some(EAP_PEAP) => {
                let start = q.data.first().is_some_and(|b| b & PEAP_START != 0);
                let seed = format!("peap-wired{}{}{}{port}", self.now, self.seq, d.id.0);
                let trust = crate::pki::login_trust(&login, self.clock(d.id).0);
                let s = self.st(d.id).supp.entry(port).or_default();
                if start || s.tunnel.is_none() {
                    s.tunnel = Some(crate::peap::ClientTunnel::new(seed.as_bytes(), trust));
                }
                let tunnel = s.tunnel.as_mut().ok_or("no tunnel")?;
                let before = tunnel.report.clone();
                let answered = tunnel.answer(&q.data, &login.user, &login.password);
                let report = tunnel.report.clone();
                if report != before && (report.presented || !report.error.is_empty()) {
                    let seen = if report.presented {
                        format!("the server showed the certificate of {} (issued by {})", report.subject, report.issuer)
                    } else {
                        "the server showed no certificate".to_string()
                    };
                    let checked = if !report.error.is_empty() {
                        format!("the tunnel is refused: {}", report.error)
                    } else if report.verified {
                        "it chains to a CA this host trusts".to_string()
                    } else {
                        "it was not checked".to_string()
                    };
                    self.debug_log(d.id, DebugKind::Dot1x, &format!("{seen}; {checked}"));
                }
                match answered {
                    Ok(data) => {
                        self.supplicant_send(t, d, port, f.src, Eap { code: EAP_RESPONSE, id: q.id, kind: Some(EAP_PEAP), data });
                        Ok(())
                    }
                    Err(why) => {
                        if let Some(s) = self.st(d.id).supp.get_mut(&port) {
                            s.result = Some(false);
                        }
                        Err(format!("the login stops here: {why}"))
                    }
                }
            }
            Eapol::Eap(q) if q.code == EAP_SUCCESS || q.code == EAP_FAILURE => {
                let ok = q.code == EAP_SUCCESS;
                if let Some(s) = self.st(d.id).supp.get_mut(&port) {
                    s.result = Some(ok);
                    s.tunnel = None;
                }
                self.debug_log(d.id, DebugKind::Dot1x, if ok { "the switch accepted the login" } else { "the switch refused the login" });
                Ok(())
            }
            _ => Err("an EAPOL frame this supplicant has no use for".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_the_controls_are_the_words_of_the_command() {
        assert_eq!(Control::Auto.name(), "auto");
        assert_eq!(Control::ForceAuthorized.name(), "force-authorized");
        assert_eq!(Control::ForceUnauthorized.name(), "force-unauthorized");
    }

    #[test]
    fn mab_sends_the_address_as_twelve_lowercase_hex_digits() {
        assert_eq!(mab_name(MacAddr([0x00, 0x1a, 0xFF, 0x0b, 0xc0, 0x05])), "001aff0bc005");
    }

    #[test]
    fn a_login_with_nothing_started_is_not_due() {
        let d = Device::new(netlabcraft_core::DeviceId(1), DeviceKind::Switch, "S1".into(), 0.0, 0.0);
        assert!(session_due(&d, 0, &PortAuth::default()).is_none());
        let failed = PortAuth { phase: Phase::Failed, decided_at: 5 * SECOND, ..PortAuth::default() };
        assert_eq!(session_due(&d, 0, &failed), Some((5 * SECOND + DEFAULT_QUIET_PERIOD * SECOND, Due::Restart)));
        let waiting = PortAuth { phase: Phase::Running, wait: Wait::Server, wait_at: SECOND, ..PortAuth::default() };
        assert_eq!(session_due(&d, 0, &waiting), Some((SECOND + DEFAULT_SERVER_TIMEOUT * SECOND, Due::Server)));
    }

    #[test]
    fn the_pae_group_is_a_link_local_address_no_bridge_forwards() {
        assert!(netlabcraft_wire::control::link_local(PAE_GROUP));
    }
}
