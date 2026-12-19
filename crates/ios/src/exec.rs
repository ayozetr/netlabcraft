//! Running one command line on a device.

use std::net::Ipv4Addr;

use netlabcraft_core::{DeviceId, Ipv4Net, VlanId, VlanSet, parse_ip};
use netlabcraft_model::{
    Device, DeviceKind, DhcpPool, MAX_DESCRIPTION, MAX_DHCP_POOLS, MAX_ROUTES, NextHop, StaticRoute, SwitchportMode, Topology, ifname, secret_hash,
    unobscure,
};
use netlabcraft_model::{NatPool, NatRule, NatSide, NatTarget, Ospf, OspfNetwork, RemoteProto, acl};
use netlabcraft_sim::{DebugKind, PingOptions, Sim, port_up};

use crate::grammar::{self, Id, Modes, ParseError};
use crate::{host, render};
pub use dialogs::{Dialog, DialogKind};

pub(crate) mod aaa;
pub(crate) mod archive;
pub(crate) mod automation;
pub(crate) mod bgp;
mod bgp6;
pub(crate) mod cef;
pub(crate) mod cellular;
pub(crate) mod debug;
mod dialogs;
pub(crate) mod dot1x;
pub(crate) mod eigrp6;
pub(crate) mod families;
pub(crate) mod fhrp;
pub(crate) mod firewall;
pub(crate) mod igmp;
pub(crate) mod ikev2;
pub(crate) mod keychain;
pub(crate) mod knobs;
pub(crate) mod l2sec;
pub(crate) mod mgmt;
pub(crate) mod mpls;
pub(crate) mod mst;
pub(crate) mod netflow;
pub(crate) mod pbr;
pub(crate) mod pim;
pub(crate) mod pki;
pub(crate) mod policy;
mod policy6;
pub(crate) mod pppoe;
pub(crate) mod qos;
pub(crate) mod redist;
pub(crate) mod routing;
pub(crate) mod security;
pub(crate) mod sla;
pub(crate) mod span;
pub(crate) mod srcguard;
pub(crate) mod sweep;
pub(crate) mod swroute;
pub(crate) mod system;
pub(crate) mod track;
pub(crate) mod voice;
mod vpn;
pub(crate) mod vrf;
mod wlan;

/// Lines of history kept per session.
const MAX_HISTORY: usize = 256;
/// Interfaces one `interface range` may select.
const MAX_RANGE: usize = 64;

/// One configured interface: a port, or one of its subinterfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfRef {
    pub port: usize,
    pub sub: Option<u32>,
}

/// The command mode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Mode {
    /// `R1>`
    #[default]
    User,
    /// `R1#`
    Exec,
    /// `R1(config)#`
    Config,
    /// `R1(config-if)#`, `R1(config-subif)#`, `R1(config-if-range)#`
    Iface(Vec<IfRef>),
    /// `S1(config-vlan)#`
    Vlan(Vec<VlanId>),
    /// `R1(config-line)#`: `true` for the vty lines, `false` for the console.
    Line(bool),
    /// `R1(dhcp-config)#`: the pool's name.
    DhcpPool(String),
    /// `S1(config-if)#` on `interface vlan N`.
    Svi(VlanId),
    /// `R1(config-router)#`
    Ospf,
    /// `R1(config-router)#` under `router rip`.
    Rip,
    /// `R1(config-rtr)#` under `ipv6 router ospf`.
    Ospf6,
    /// `R1(config-router)#` under `router eigrp N`.
    Eigrp,
    /// `R1(config-router)#` under `router bgp N`.
    Bgp,
    /// `R1(config-router-af)#` under `address-family ipv6` of `router bgp N` (it shares the BGP
    /// command bit: the commands that differ per family read the mode).
    BgpAf6,
    /// `R1(config-router-af)#` under `address-family vpnv4` of `router bgp N`.
    BgpAfVpn4,
    /// `R1(config-route-map)#`: the route map's name and the clause's sequence number.
    RouteMap(String, u32),
    /// `R1(config-rtr)#` under `ipv6 router eigrp N` (the EIGRP command bits, checked apart).
    Eigrp6,
    /// `R1(config-rtr)#` under `ipv6 router rip NAME` (the RIP command bits, checked apart).
    Rip6,
    /// `R1(config-ipv6-acl)#`: the list's name.
    Acl6(String),
    /// `R1(config-dhcpv6)#`: the pool's name.
    Dhcp6(String),
    /// `R1(config-std-nacl)#` / `R1(config-ext-nacl)#`: the list's name.
    Acl(String),
    /// `R1(config-if)#` on `interface Tunnel N`.
    Tunnel(u32),
    /// `R1(config-if)#` on `interface Loopback N`.
    Loopback(u32),
    /// `R1(config-isakmp)#`: the policy's priority.
    Isakmp(u16),
    /// `R1(cfg-crypto-trans)#`: the transform set's name.
    Transform(String),
    /// `R1(config-crypto-map)#`: the map's name and sequence number.
    CryptoMap(String, u32),
    /// `R1(ipsec-profile)#`: the profile's name.
    IpsecProfile(String),
    /// `R1(conf-isa-prof)#`: the ISAKMP profile's name.
    IsakmpProfile(String),
    /// `R1(config-keyring)#`: the keyring's name.
    Keyring(String),
    /// `R1(config-isakmp-group)#`: the remote-access client group's name.
    ClientGroup(String),
    /// `R1(config-bba-group)#`: the PPPoE group's name.
    BbaGroup(String),
    /// `R1(config-if)#` on `interface Virtual-Template N`.
    VirtualTemplate(u32),
    /// `R1(config-if)#` on `interface Dialer N`.
    Dialer(u32),
    /// `R1(config-cmap)#`: the class map's name.
    ClassMap(String),
    /// `R1(config-pmap)#`: the policy map's name.
    PolicyMap(String),
    /// `R1(config-pmap-c)#`: the policy map's and the class's names.
    PolicyClass(String, String),
    /// `FW1(config-network-object)#`: the firewall's network object.
    Object(String),
    /// `FW1(config-network-object-group)#` / `(config-service-object-group)#`: an object group
    /// (its name, and whether it is a service group).
    ObjectGroup(String, bool),
    /// `R1(config-track)#`: the tracked object's number.
    Track(u32),
    /// `R1(config-ip-sla)#`: the operation's number.
    IpSla(u32),
    /// `R1(config-telephony)#`
    Telephony,
    /// `R1(config-ephone-dn)#`: the directory number's tag.
    EphoneDn(u16),
    /// `R1(config-register-global)#`: SIP call control.
    VoiceRegGlobal,
    /// `R1(config-register-dn)#`.
    VoiceRegDn(u16),
    /// `R1(config-register-pool)#`.
    VoiceRegPool(u16),
    /// `R1(config-ephone)#`: the phone's tag.
    Ephone(u16),
    /// `R1(config-sec-zone)#`: the zone's name.
    Zone(String),
    /// `R1(config-cmap)#` under `class-map type inspect`: the class's name.
    InspectClass(String),
    /// `R1(config-pmap)#` under `policy-map type inspect`: the policy's name.
    InspectPolicy(String),
    /// `R1(config-pmap-c)#` under an inspect policy: the policy's and the class's names.
    InspectPolicyClass(String, String),
    /// `R1(config-sec-zone-pair)#`: the zone pair's name.
    ZonePair(String),
    /// `R1(config-ikev2-proposal)#`
    Ikev2Proposal(String),
    /// `R1(config-ikev2-policy)#`
    Ikev2Policy(String),
    /// `R1(config-ikev2-keyring)#`
    Ikev2Keyring(String),
    /// `R1(config-ikev2-keyring-peer)#`: the keyring's and the peer's names.
    Ikev2Peer(String, String),
    /// `R1(config-ikev2-profile)#`
    Ikev2Profile(String),
    /// `R1(ca-trustpoint)#`: the trustpoint's name.
    PkiTrustpoint(String),
    /// `R1(cs-server)#`: the certificate authority's name.
    PkiServer(String),
    /// `R1(config-keychain)#`: the key chain's name.
    KeyChain(String),
    /// `R1(config-keychain-key)#`: the key chain's name and the key's number.
    KeyChainKey(String, u32),
    /// `R1(config-archive)#`: `archive`.
    Archive,
    /// `S1(config-mst)#`: `spanning-tree mst configuration`.
    MstConfig,
    /// `R1(config-vrf)#`: `ip vrf NAME`.
    Vrf(String),
}

impl Mode {
    fn bits(&self) -> Modes {
        match self {
            Mode::User => Modes::USER,
            Mode::Exec => Modes::EXEC,
            Mode::Config => Modes::CONFIG,
            Mode::Iface(ifs) if ifs.iter().all(|i| i.sub.is_some()) && !ifs.is_empty() => Modes::SUBIF,
            Mode::Iface(_) => Modes::IF,
            Mode::Vlan(_) => Modes::VLAN,
            Mode::Line(_) => Modes::LINE,
            Mode::DhcpPool(_) => Modes::DHCP,
            Mode::Svi(_) => Modes::SVI,
            Mode::Ospf => Modes::OSPF,
            Mode::Rip | Mode::Rip6 => Modes::RIP,
            Mode::Ospf6 => Modes::OSPF6,
            Mode::Eigrp | Mode::Eigrp6 => Modes::EIGRP,
            Mode::Bgp | Mode::BgpAf6 | Mode::BgpAfVpn4 => Modes::BGP,
            Mode::RouteMap(..) => Modes::ROUTE_MAP,
            Mode::Acl6(_) => Modes::ACL6,
            Mode::Dhcp6(_) => Modes::DHCP6,
            Mode::Acl(_) => Modes::ACL,
            Mode::Tunnel(_) => Modes::TUNNEL,
            Mode::Loopback(_) => Modes::LOOPBACK,
            Mode::Isakmp(_) => Modes::ISAKMP,
            Mode::Transform(_) => Modes::TRANSFORM,
            Mode::CryptoMap(..) => Modes::CRYPTO_MAP,
            Mode::IpsecProfile(_) => Modes::IPSEC_PROFILE,
            Mode::IsakmpProfile(_) => Modes::ISAKMP_PROFILE,
            Mode::Keyring(_) => Modes::KEYRING,
            Mode::ClientGroup(_) => Modes::CLIENT_GROUP,
            Mode::BbaGroup(_) => Modes::BBA_GROUP,
            Mode::VirtualTemplate(_) => Modes::VTEMPLATE,
            Mode::Dialer(_) => Modes::DIALER,
            Mode::Track(_) | Mode::IpSla(_) => Modes::TRACK,
            Mode::ClassMap(_) => Modes::CLASS_MAP,
            Mode::PolicyMap(_) => Modes::POLICY_MAP,
            Mode::PolicyClass(..) => Modes::POLICY_CLASS,
            Mode::Object(_) | Mode::ObjectGroup(..) => Modes::OBJECT,
            Mode::Telephony | Mode::VoiceRegGlobal => Modes::TELEPHONY,
            Mode::EphoneDn(_) | Mode::Ephone(_) | Mode::VoiceRegDn(_) | Mode::VoiceRegPool(_) => Modes::EPHONE,
            Mode::Zone(_) => Modes::ZONE,
            Mode::InspectClass(_) => Modes::INSPECT_CLASS,
            Mode::InspectPolicy(_) => Modes::INSPECT_POLICY,
            Mode::InspectPolicyClass(..) => Modes::INSPECT_PCLASS,
            Mode::ZonePair(_) => Modes::ZONE_PAIR,
            Mode::Ikev2Proposal(_) => Modes::IKEV2_PROPOSAL,
            Mode::Ikev2Policy(_) => Modes::IKEV2_POLICY,
            Mode::Ikev2Keyring(_) => Modes::IKEV2_KEYRING,
            Mode::Ikev2Peer(..) => Modes::IKEV2_PEER,
            Mode::Ikev2Profile(_) => Modes::IKEV2_PROFILE,
            Mode::PkiTrustpoint(_) => Modes::PKI_TRUSTPOINT,
            Mode::PkiServer(_) => Modes::PKI_SERVER,
            Mode::KeyChain(_) => Modes::KEYCHAIN,
            Mode::KeyChainKey(..) => Modes::KEYCHAIN_KEY,
            Mode::Archive => Modes::ARCHIVE,
            Mode::MstConfig => Modes::MST,
            Mode::Vrf(_) => Modes::VRF,
        }
    }
}

/// A device's command-line session.
#[derive(Debug, Clone, Default)]
pub struct Cli {
    pub mode: Mode,
    pub history: Vec<String>,
    /// Passed the console line's password (when it asks for one).
    pub logged_in: bool,
    /// Waiting for the enable password: failed attempts so far.
    pub enable_prompt: Option<u8>,
    /// The privilege level the password being asked for opens (0: 15).
    pub enable_level: u8,
    /// The privilege level of the session when it is not the one its mode implies: `enable 7`
    /// is privileged mode at level 7 (0: 1 in user mode, 15 in privileged mode).
    pub level: u8,
    /// Lines typed by a person (not a configuration being replayed): authorized and accounted.
    pub audited: bool,
    /// A remote login (vty) session: `enable` needs a password to exist.
    pub vty: bool,
    /// The user a remote session logged in as (`show users`).
    pub user: Option<String>,
    /// Waiting for the RSA key size after `crypto key generate rsa`.
    pub modulus_prompt: bool,
    /// `copy running-config tftp:` typed without a server: asking for it, then the file name.
    pub copy_prompt: Option<CopyPrompt>,
    /// `ping` or `traceroute` typed with no target: the questions it still asks.
    pub dialog: Option<Dialog>,
    /// Collecting pasted PEM text for a certificate command, until a line that says `quit`.
    pub paste: Option<Paste>,
    /// A Telnet or SSH session this console opened to another device.
    pub remote: Option<Box<Remote>>,
    /// A host's `ftp` session.
    pub ftp: Option<crate::host::FtpClient>,
    /// `terminal history size N` / `history size N`: commands this session remembers.
    pub history_cap: Option<usize>,
    /// `terminal monitor` in a remote session: log and debug messages of the device appear in it.
    pub monitor: bool,
    /// `line 1 8` in configuration: the asynchronous lines of an octal card the line mode edits
    /// (1-based, first and last); `line console 0` and `line vty` clear it.
    pub async_lines: Option<(u8, u8)>,
    /// Simulated time (µs) this session began, for `absolute-timeout`.
    pub opened_us: Option<u64>,
    /// Simulated time (µs) of the last line typed, for `exec-timeout` and `session-timeout`.
    pub active_us: Option<u64>,
    /// `router ospf N vrf NAME` and `address-family ipv4 vrf NAME`: the VRF whose process the
    /// routing mode edits (its commands run on the VRF's copy, see `vrf::dispatch_in_vrf`).
    pub vrf_ctx: Option<String>,
}

/// What a block of pasted PEM text is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteKind {
    /// The CA certificate of a trustpoint (`crypto pki authenticate` with `enrollment terminal`).
    CaCertificate,
    /// The certificate a CA signed for a trustpoint (`crypto pki import NAME certificate`).
    Certificate,
    /// The revocation list of a trustpoint's CA (`crypto pki import NAME crl`).
    Crl,
    /// A request for this router's own CA (`crypto pki server NAME request pkcs10 terminal`).
    Request,
}

/// Text being pasted: for which command, under which name, and what has come so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paste {
    pub kind: PasteKind,
    /// The trustpoint, or for a request the certificate authority.
    pub name: String,
    pub text: String,
}

/// Most pasted text kept for one command, in bytes.
pub const MAX_PASTE: usize = 24 * 1024;

/// The questions a TFTP copy asks when the server isn't on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyPrompt {
    /// The copy command as typed (`copy running-config tftp`).
    pub command: String,
    /// To the server (else from it).
    pub upload: bool,
    /// The server's address, once given.
    pub address: Option<String>,
}

/// A login to another device.
#[derive(Debug, Clone)]
pub struct Remote {
    pub target: DeviceId,
    pub proto: RemoteProto,
    pub stage: LoginStage,
    pub cli: Cli,
    tries: u8,
    /// A reverse Telnet: the router and the line (1-based) of its octal card the session holds.
    pub via: Option<(DeviceId, u8)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginStage {
    Username,
    Password(Option<String>),
    Ready,
}

/// The prompt asking for the RSA key size.
pub const MODULUS_PROMPT: &str = "Key size in bits (512-2048, a multiple of 64) [1024]: ";

/// Opens a Telnet or SSH session from `dev` to the device at `dst`.
pub fn connect(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, proto: RemoteProto, dst: Ipv4Addr, user: Option<String>) -> String {
    if proto == RemoteProto::Ssh && user.is_none() {
        return "% Give a user name: ssh -l <user> <address>".into();
    }
    if let Err(e) = sim.tcp_connect(t, dev, dst, proto.port()) {
        let e = e.to_string();
        return if e.contains("refused") {
            format!("Trying {dst} ...\n% Connection refused by the remote host")
        } else {
            format!("Trying {dst} ...\n% {e}")
        };
    }
    let Some(target) = t.devices.iter().find(|d| netlabcraft_sim::l3_ifaces(d).iter().any(|i| i.net.addr == dst)).map(|d| d.id) else {
        return format!("% {dst} answered but isn't a device in this lab");
    };
    // `login block-for`: the quiet period after too many failed logins.
    if let Some(secs) = sim.login_blocked(target) {
        return format!(
            "Trying {dst} ... Open\n% Logins are blocked for {secs} more seconds (too many failed attempts)\nConnection closed by the remote host"
        );
    }
    let local = t.device(target).is_some_and(|d| d.access.vty.login_local || d.access.aaa);
    let stage = match (local, user) {
        (true, Some(u)) => LoginStage::Password(Some(u)),
        (true, None) => LoginStage::Username,
        (false, _) => LoginStage::Password(None),
    };
    let remote_cli = Cli { vty: true, logged_in: true, ..Cli::default() };
    if proto == RemoteProto::Ssh {
        let from = t.device(dev).map_or_else(String::new, |d| d.name.clone());
        sim.debug_log(target, DebugKind::Ssh, &format!("a session is opened from {from}; the key exchange is done and the login follows"));
    }
    let here = cli_user_of(cli);
    let to = t.device(target).map(|d| d.name.clone()).unwrap_or_default();
    account(t, sim, dev, "aaa accounting connection default", &here, true, 15, &format!("connection to {to}"));
    cli.remote = Some(Box::new(Remote { target, proto, stage, cli: remote_cli, tries: 0, via: None }));
    let banner = t.device(target).map(|d| d.access.banner_motd.clone()).unwrap_or_default();
    let mut out = format!("Trying {dst} ... Open");
    if !banner.is_empty() {
        out.push_str(&format!("\n\n{banner}"));
    }
    if proto == RemoteProto::Telnet {
        out.push_str("\n\nUser access over Telnet (unencrypted)");
    }
    out
}

/// Reverse Telnet: `telnet <router address> <2000 + N>` opens a session on the Console port that
/// the octal cable of line N of that router's octal card reaches. The session is the console
/// session of the far device (its own prompt, banner and console password), held on the line
/// until it is closed or `clear line N` cuts it.
pub fn connect_line(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, dst: Ipv4Addr, port: u16) -> String {
    let Some(router) = t.devices.iter().find(|d| netlabcraft_sim::l3_ifaces(d).iter().any(|i| i.net.addr == dst)).map(|d| d.id) else {
        return format!("Trying {dst}, {port} ...\n% {dst} is not an address of a device in this lab");
    };
    let Some((line, cable)) = t.octal_at_port(router, port).map(|(l, o)| (l, *o)) else {
        return format!(
            "Trying {dst}, {port} ...\n% Port {port} is no line: lines are reached at 2001, 2002 ... on a router with an octal card and a cable on that line"
        );
    };
    if let Some(why) = t.run_problem(netlabcraft_model::cable::Cable::Octal, router, cable.device) {
        return format!("Trying {dst}, {port} ...\n% Line {line}: the octal cable carries nothing ({why})");
    }
    if let Err(e) = sim.tcp_connect(t, dev, dst, port) {
        let e = e.to_string();
        let name = t.device(router).map_or(String::new(), |d| d.name.clone());
        let hint = if t.device(router).is_some_and(|d| d.access.async_transport.get(&line).is_none_or(|l| l.is_empty())) {
            format!("\n(line {line} of {name} takes no connection: `line {line}` then `transport input telnet`)")
        } else if sim.async_owner(router, line).is_some() {
            format!("\n(line {line} of {name} is in use: `clear line {line}` there frees it)")
        } else {
            String::new()
        };
        return if e.contains("refused") {
            format!("Trying {dst}, {port} ...\n% Connection refused by remote host{hint}")
        } else {
            format!("Trying {dst}, {port} ...\n% {e}")
        };
    }
    if !sim.async_claim(router, line, dev) {
        return format!("Trying {dst}, {port} ...\n% Connection refused by remote host (line {line} is in use)");
    }
    let target = cable.device;
    let secured = t.device(target).is_some_and(console_login);
    let stage = if secured { LoginStage::Password(None) } else { LoginStage::Ready };
    let remote_cli = Cli { vty: false, logged_in: true, ..Cli::default() };
    cli.remote = Some(Box::new(Remote { target, proto: RemoteProto::Telnet, stage, cli: remote_cli, tries: 0, via: Some((router, line)) }));
    let hello = greeting(t, target);
    format!("Trying {dst}, {port} ... Open\n\n{hello}(close the session with `^^x`, or `exit` from the first level)")
}

/// The user the console session belongs to, for accounting.
fn cli_user_of(cli: &Cli) -> String {
    cli.user.clone().unwrap_or_else(|| "console".to_string())
}

/// Ends a Telnet or SSH session of this console, freeing the asynchronous line a reverse Telnet held.
fn end_remote(sim: &mut Sim, cli: &mut Cli) {
    if let Some(r) = cli.remote.take()
        && let Some((router, line)) = r.via
    {
        sim.async_release(router, line);
    }
}

/// Runs DHCP on every `ip address dhcp` port that is up and has no address yet; returns a line
/// per port about what happened.
fn dhcp_leases(t: &mut Topology, sim: &mut Sim, dev: DeviceId) -> Vec<String> {
    let Some(d) = t.device(dev) else { return Vec::new() };
    let wanted: Vec<usize> = d
        .ports
        .iter()
        .enumerate()
        .filter(|(i, p)| p.dhcp && p.ip.is_none() && !p.shutdown && port_up(t, netlabcraft_model::End { device: dev, port: *i }))
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::new();
    for port in wanted {
        sim.topology_changed(t);
        let r = sim.dhcp_acquire_port(t, dev, port);
        let Some(p) = t.device_mut(dev).and_then(|d| d.ports.get_mut(port)) else { continue };
        match r {
            Ok(lease) => {
                p.ip = Some(lease.address);
                p.dhcp_router = lease.router;
                out.push(format!(
                    "%DHCP: {} assigned to {}{}",
                    lease.address,
                    p.name,
                    lease.router.map(|g| format!(", default route via {g}")).unwrap_or_default()
                ));
            }
            Err(e) => out.push(format!("{}: no address yet ({e}); it asks again when the interface comes up", p.name)),
        }
    }
    sim.topology_changed(t);
    out
}

/// A login checked through the device's AAA methods, in order: a RADIUS server's answer is
/// final; when none answers, the next method is tried.
fn aaa_login(t: &Topology, sim: &mut Sim, target: &netlabcraft_model::Device, user: &str, password: &str) -> bool {
    for m in target.access.methods() {
        match m {
            netlabcraft_model::LoginMethod::Radius => {
                if let Some(accepted) = sim.radius_login(t, target.id, user, password) {
                    return accepted;
                }
            }
            netlabcraft_model::LoginMethod::Tacacs => {
                if let Some(accepted) = sim.tacacs_login(t, target.id, user, password) {
                    return accepted;
                }
            }
            netlabcraft_model::LoginMethod::Local => return target.access.users.iter().any(|x| x.name == user && x.matches(password)),
        }
    }
    false
}

/// A line typed while a remote session is open.
fn remote_line(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, line: &str) -> Outcome {
    let Some(r) = cli.remote.as_mut() else { return Outcome::default() };
    let via = r.via;
    // A reverse Telnet whose line was cleared (or taken by another session) is over.
    if let Some((router, ln)) = via
        && sim.async_owner(router, ln) != Some(dev)
    {
        cli.remote = None;
        return Outcome { output: "[Connection closed by a `clear line` on the router]".into(), ..Outcome::default() };
    }
    let Some(r) = cli.remote.as_mut() else { return Outcome::default() };
    let Some(target) = t.device(r.target).cloned() else {
        end_remote(sim, cli);
        return Outcome { output: "% The remote device is gone; connection closed".into(), ..Outcome::default() };
    };
    match r.stage.clone() {
        LoginStage::Username => {
            r.stage = LoginStage::Password(Some(line.trim().to_string()));
            Outcome::default()
        }
        LoginStage::Password(user) => {
            let ok = if via.is_some() {
                target.access.console.password.as_deref() == Some(line)
            } else if target.access.aaa {
                aaa_login(t, sim, &target, user.as_deref().unwrap_or(""), line)
            } else {
                match (&user, target.access.vty.login_local) {
                    (Some(u), true) => target.access.users.iter().any(|x| &x.name == u && x.matches(line)),
                    (_, _) => target.access.vty.password.as_deref() == Some(line),
                }
            };
            if r.proto == RemoteProto::Ssh {
                let who = user.as_deref().unwrap_or("(no name)");
                let line = if ok { format!("user {who} is logged in") } else { format!("login of {who} is refused: wrong password or unknown user") };
                sim.debug_log(target.id, DebugKind::Ssh, &line);
            }
            if ok {
                r.stage = LoginStage::Ready;
                r.cli.user.clone_from(&user);
                // A user above level 1 starts in privileged mode at its level; `aaa authorization
                // exec` can say another one.
                let local =
                    user.as_ref().and_then(|u| target.access.users.iter().find(|x| &x.name == u && x.matches(line))).map_or(1, |x| x.privilege);
                let who = user.clone().unwrap_or_default();
                match exec_level(t, sim, &target, &who, local) {
                    Ok(level) => {
                        if level >= 2 {
                            set_level(&mut r.cli, level);
                        }
                        account(t, sim, target.id, "aaa accounting exec default", &who, true, level, "exec");
                    }
                    Err(why) => {
                        end_remote(sim, cli);
                        return Outcome { output: format!("{why}\nConnection closed by the remote host"), ..Outcome::default() };
                    }
                }
                return Outcome::default();
            }
            if let Some(secs) = sim.login_failed(target.id, target.access.login_block) {
                end_remote(sim, cli);
                return Outcome {
                    output: format!("% Login invalid\n% Too many failed logins: logins are blocked for {secs} seconds"),
                    ..Outcome::default()
                };
            }
            r.tries += 1;
            if r.tries >= 3 {
                end_remote(sim, cli);
                return Outcome { output: "% Login failed three times; connection closed".into(), ..Outcome::default() };
            }
            r.stage =
                if via.is_none() && (target.access.vty.login_local || target.access.aaa) { LoginStage::Username } else { LoginStage::Password(None) };
            Outcome { output: "% Login invalid".into(), ..Outcome::default() }
        }
        LoginStage::Ready => {
            let word = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            let escape = via.is_some() && line.trim().eq_ignore_ascii_case("^^x");
            let leaving = escape
                || (matches!(r.cli.mode, Mode::User | Mode::Exec)
                    && r.cli.enable_prompt.is_none()
                    && !word.is_empty()
                    && ["exit", "logout", "quit"].iter().any(|w| w.starts_with(&word) && word.len() >= 2));
            if leaving {
                let name = target.name.clone();
                let who = r.cli.user.clone().unwrap_or_default();
                let level = effective_level(&r.cli);
                account(t, sim, target.id, "aaa accounting exec default", &who, false, level, "exec");
                let here = cli_user_of(cli);
                account(t, sim, dev, "aaa accounting connection default", &here, false, 15, &format!("connection to {name}"));
                end_remote(sim, cli);
                return Outcome { output: format!("Connection to {name} closed."), ..Outcome::default() };
            }
            let target_id = r.target;
            let mut inner = std::mem::take(&mut r.cli);
            let out = execute(t, sim, target_id, &mut inner, line);
            if let Some(r) = cli.remote.as_mut() {
                r.cli = inner;
            }
            out
        }
    }
}

/// The prompt shown while a password is being asked for.
pub const PASSWORD_PROMPT: &str = "Password: ";

/// Whether the console asks for the line password before anything else.
fn console_login(d: &Device) -> bool {
    d.access.console.login && d.access.console.password.is_some()
}

/// The text shown when a console session starts (the banner, if any).
pub fn greeting(t: &Topology, dev: DeviceId) -> String {
    let Some(d) = t.device(dev) else { return String::new() };
    let mut s = String::new();
    if !d.access.banner_motd.is_empty() {
        s.push_str(&d.access.banner_motd);
        s.push_str("\n\n");
    }
    if console_login(d) {
        s.push_str("Console access is password protected.\n\n");
    }
    s
}

fn enable_protected(d: &Device) -> bool {
    d.access.enable_secret.is_some() || d.access.enable_password.is_some()
}

fn enable_matches(d: &Device, typed: &str) -> bool {
    match (&d.access.enable_secret, &d.access.enable_password) {
        (Some(h), _) => *h == secret_hash(typed),
        (None, Some(p)) => p == typed,
        (None, None) => true,
    }
}

/// Whether `typed` opens privilege level `level` (0 and 15: the enable secret or password; a
/// level with no secret opens without one).
fn enable_matches_level(d: &Device, typed: &str, level: u8) -> bool {
    if level == 0 || level >= 15 {
        return enable_matches(d, typed);
    }
    aaa::level_secret(d, level).is_none_or(|h| h == secret_hash(typed))
}

/// The privilege level a session is at.
pub fn effective_level(cli: &Cli) -> u8 {
    match (cli.level, &cli.mode) {
        (0, Mode::User) => 1,
        (0, _) => 15,
        (n, _) => n,
    }
}

/// Puts a session at a privilege level: user mode at level 1, privileged mode above.
fn set_level(cli: &mut Cli, level: u8) {
    cli.enable_prompt = None;
    cli.enable_level = 0;
    if level <= 1 {
        cli.mode = Mode::User;
        cli.level = 0;
    } else {
        cli.mode = Mode::Exec;
        cli.level = if level >= 15 { 0 } else { level };
    }
}

/// The privilege level an authorized login gets: the user's own, or what `aaa authorization exec`
/// says (a TACACS+ server's `priv-lvl`).
fn exec_level(t: &Topology, sim: &mut Sim, target: &Device, user: &str, local: u8) -> Result<u8, String> {
    let Some(methods) = aaa::authz_methods(target, "aaa authorization exec default").filter(|_| target.access.aaa) else { return Ok(local) };
    for m in methods {
        match m {
            aaa::Method::Tacacs => match sim.tacacs_authorize_exec(t, target.id, user) {
                Some(Some(l)) => return Ok(l),
                Some(None) => return Err("% Authorization failed: the server refused the session".into()),
                None => {}
            },
            aaa::Method::Local | aaa::Method::IfAuthenticated | aaa::Method::NoCheck => return Ok(local),
            aaa::Method::Radius => {}
        }
    }
    Err("% Authorization failed: no authorization server answered".into())
}

/// Sends the accounting record of a session or command if `key` has a list.
fn account(t: &Topology, sim: &mut Sim, dev: DeviceId, key: &str, user: &str, start: bool, level: u8, detail: &str) {
    let Some((start_stop, tacacs, radius)) = t.device(dev).and_then(|d| aaa::acct_spec(d, key)) else { return };
    if start && !start_stop {
        return;
    }
    sim.aaa_account(t, dev, tacacs, radius, user, start, level, detail);
}

/// What a command line needs before it runs: the authorization of its privilege level and its
/// accounting record.
fn command_hooks(t: &Topology, sim: &mut Sim, dev: DeviceId, cli: &Cli, spec: &grammar::Spec, args: &[String]) -> Result<(), String> {
    let Some(d) = t.device(dev) else { return Ok(()) };
    // The console is not authorized or accounted (as `aaa authorization console` is off by default).
    if !cli.vty
        || !d.access.aaa
        || !d.knobs.global.keys().any(|k| k.starts_with("aaa authorization commands") || k.starts_with("aaa accounting commands"))
    {
        return Ok(());
    }
    let need = aaa::command_level(d, aaa::scope_of(&cli.mode), spec);
    let user = cli.user.clone().unwrap_or_else(|| "console".to_string());
    let mut words: Vec<String> = aaa::keywords(spec).iter().map(|k| (*k).to_string()).collect();
    for a in args {
        words.extend(a.split_whitespace().map(str::to_string));
    }
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    if let Some(methods) = aaa::authz_methods(d, &format!("aaa authorization commands {need} default")) {
        let mut verdict = None;
        for m in methods {
            match m {
                aaa::Method::Tacacs => {
                    if let Some(ok) = sim.tacacs_authorize_command(t, dev, &user, need, &w) {
                        verdict = Some(ok);
                        break;
                    }
                }
                aaa::Method::Local | aaa::Method::IfAuthenticated | aaa::Method::NoCheck => {
                    verdict = Some(true);
                    break;
                }
                aaa::Method::Radius => {}
            }
        }
        if verdict != Some(true) {
            return Err(format!("% Command authorization failed: `{}` is not allowed for {user}", w.join(" ")));
        }
    }
    let key = format!("aaa accounting commands {need} default");
    let detail = format!("command: {}", w.join(" "));
    account(t, sim, dev, &key, &user, true, need, &detail);
    account(t, sim, dev, &key, &user, false, need, &detail);
    Ok(())
}

/// What a line did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub output: String,
    /// The lab changed (configuration or names): worth an undo step and a save.
    pub changed: bool,
    /// The terminal should be cleared (`cls`).
    pub clear: bool,
}

fn device_bits(d: &Device, mode: &Mode) -> Modes {
    if netlabcraft_model::firewall::is_firewall(d) {
        Modes::FIREWALL
    } else if d.kind == DeviceKind::Switch {
        Modes::SWITCH
    } else if d.has_switch_card() {
        // A router with a switch card: its switch ports, VLANs and VLAN interfaces take the
        // switch's commands; elsewhere it is a router that also keeps a VLAN database.
        match mode {
            Mode::Iface(ifs) if !ifs.is_empty() && ifs.iter().all(|r| r.sub.is_none() && d.switch_card_port(r.port)) => Modes::SWITCH,
            Mode::Svi(_) | Mode::Vlan(_) => Modes::SWITCH,
            _ => Modes::ROUTER.or(Modes::CARD),
        }
    } else {
        Modes::ROUTER
    }
}

/// The prompt for the session's current mode.
pub fn prompt(t: &Topology, dev: DeviceId, cli: &Cli) -> String {
    let Some(d) = t.device(dev) else { return "> ".into() };
    if let Some(f) = &cli.ftp {
        return f.prompt().into();
    }
    if let Some(r) = &cli.remote {
        return match &r.stage {
            LoginStage::Username => "Username: ".into(),
            LoginStage::Password(_) => PASSWORD_PROMPT.into(),
            LoginStage::Ready => prompt(t, r.target, &r.cli),
        };
    }
    if d.kind.is_host() {
        return host::prompt(d);
    }
    if d.kind == DeviceKind::Hub {
        return format!("{}> ", d.name);
    }
    if cli.paste.is_some() {
        return String::new();
    }
    if cli.modulus_prompt {
        return MODULUS_PROMPT.into();
    }
    if let Some(q) = cli.dialog.as_ref().and_then(Dialog::question) {
        return q.into();
    }
    if let Some(p) = &cli.copy_prompt {
        return match (&p.address, p.upload) {
            (None, _) => "Address or name of remote host []? ".into(),
            (Some(_), true) => format!("Destination filename [{}-confg]? ", d.name.to_lowercase()),
            (Some(_), false) => "Source filename []? ".into(),
        };
    }
    if cli.enable_prompt.is_some() || (!cli.logged_in && console_login(d)) {
        return PASSWORD_PROMPT.to_string();
    }
    let n = &d.name;
    match &cli.mode {
        Mode::User => format!("{n}>"),
        Mode::Exec => format!("{n}#"),
        Mode::Config => format!("{n}(config)#"),
        Mode::Iface(ifs) if ifs.len() > 1 => format!("{n}(config-if-range)#"),
        Mode::Iface(ifs) if ifs.first().is_some_and(|i| i.sub.is_some()) => format!("{n}(config-subif)#"),
        Mode::Iface(_) => format!("{n}(config-if)#"),
        Mode::Vlan(_) => format!("{n}(config-vlan)#"),
        Mode::Line(_) => format!("{n}(config-line)#"),
        Mode::DhcpPool(_) => format!("{n}(dhcp-config)#"),
        Mode::Svi(_) => format!("{n}(config-if)#"),
        Mode::Bgp | Mode::Rip | Mode::Eigrp if cli.vrf_ctx.is_some() => format!("{n}(config-router-af)#"),
        Mode::Ospf | Mode::Rip | Mode::Eigrp | Mode::Bgp => format!("{n}(config-router)#"),
        Mode::BgpAf6 | Mode::BgpAfVpn4 => format!("{n}(config-router-af)#"),
        Mode::Vrf(_) => format!("{n}(config-vrf)#"),
        Mode::RouteMap(..) => format!("{n}(config-route-map)#"),
        Mode::Ospf6 | Mode::Eigrp6 | Mode::Rip6 => format!("{n}(config-rtr)#"),
        Mode::Acl6(_) => format!("{n}(config-ipv6-acl)#"),
        Mode::Dhcp6(_) => format!("{n}(config-dhcpv6)#"),
        Mode::Acl(name) => {
            let ext = d.acls.iter().find(|a| &a.name == name).is_some_and(|a| a.extended);
            format!("{n}(config-{}-nacl)#", if ext { "ext" } else { "std" })
        }
        Mode::Tunnel(_) | Mode::Loopback(_) => format!("{n}(config-if)#"),
        Mode::Isakmp(_) => format!("{n}(config-isakmp)#"),
        Mode::Transform(_) => format!("{n}(cfg-crypto-trans)#"),
        Mode::CryptoMap(..) => format!("{n}(config-crypto-map)#"),
        Mode::IpsecProfile(_) => format!("{n}(ipsec-profile)#"),
        Mode::IsakmpProfile(_) => format!("{n}(conf-isa-prof)#"),
        Mode::Keyring(_) => format!("{n}(config-keyring)#"),
        Mode::ClientGroup(_) => format!("{n}(config-isakmp-group)#"),
        Mode::BbaGroup(_) => format!("{n}(config-bba-group)#"),
        Mode::VirtualTemplate(_) | Mode::Dialer(_) => format!("{n}(config-if)#"),
        Mode::Track(_) => format!("{n}(config-track)#"),
        Mode::IpSla(op) => {
            use netlabcraft_model::sla::Probe;
            let kind = match d.sla.ops.get(op).and_then(|o| o.probe.as_ref()) {
                None => "",
                Some(Probe::IcmpEcho { .. }) => "-echo",
                Some(Probe::TcpConnect { .. }) => "-tcp-conn",
                Some(Probe::UdpEcho { .. }) => "-udp-echo",
                Some(Probe::UdpJitter { .. }) => "-jitter",
                Some(Probe::HttpGet { .. }) => "-http",
            };
            format!("{n}(config-ip-sla{kind})#")
        }
        Mode::ClassMap(_) => format!("{n}(config-cmap)#"),
        Mode::PolicyMap(_) => format!("{n}(config-pmap)#"),
        Mode::PolicyClass(..) => format!("{n}(config-pmap-c)#"),
        Mode::Object(_) => format!("{n}(config-network-object)#"),
        Mode::ObjectGroup(_, false) => format!("{n}(config-network-object-group)#"),
        Mode::ObjectGroup(_, true) => format!("{n}(config-service-object-group)#"),
        Mode::Telephony => format!("{n}(config-telephony)#"),
        Mode::EphoneDn(_) => format!("{n}(config-ephone-dn)#"),
        Mode::Ephone(_) => format!("{n}(config-ephone)#"),
        Mode::Zone(_) => format!("{n}(config-sec-zone)#"),
        Mode::InspectClass(_) => format!("{n}(config-cmap)#"),
        Mode::InspectPolicy(_) => format!("{n}(config-pmap)#"),
        Mode::InspectPolicyClass(..) => format!("{n}(config-pmap-c)#"),
        Mode::ZonePair(_) => format!("{n}(config-sec-zone-pair)#"),
        Mode::Ikev2Proposal(_) => format!("{n}(config-ikev2-proposal)#"),
        Mode::Ikev2Policy(_) => format!("{n}(config-ikev2-policy)#"),
        Mode::Ikev2Keyring(_) => format!("{n}(config-ikev2-keyring)#"),
        Mode::Ikev2Peer(..) => format!("{n}(config-ikev2-keyring-peer)#"),
        Mode::Ikev2Profile(_) => format!("{n}(config-ikev2-profile)#"),
        Mode::PkiTrustpoint(_) => format!("{n}(ca-trustpoint)#"),
        Mode::PkiServer(_) => format!("{n}(cs-server)#"),
        Mode::KeyChain(_) => format!("{n}(config-keychain)#"),
        Mode::KeyChainKey(..) => format!("{n}(config-keychain-key)#"),
        Mode::Archive => format!("{n}(config-archive)#"),
        Mode::MstConfig => format!("{n}(config-mst)#"),
        Mode::VoiceRegGlobal => format!("{n}(config-register-global)#"),
        Mode::VoiceRegDn(_) => format!("{n}(config-register-dn)#"),
        Mode::VoiceRegPool(_) => format!("{n}(config-register-pool)#"),
    }
}

/// `[no] class-map T…` / `[no] policy-map T…` where the word after the keyword is a shorter
/// prefix of `type` (a QoS map's name, not `type inspect`): the QoS command and where its name
/// starts.
fn qos_map_named_like_type(words: &[&str]) -> Option<(Id, usize)> {
    let lw: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    let no = lw.first().is_some_and(|w| w == "no");
    let at = usize::from(no);
    let kw = lw.get(at)?;
    let next = lw.get(at + 1)?;
    if next == "type" || !"type".starts_with(next.as_str()) {
        return None;
    }
    let class = kw.len() >= 6 && "class-map".starts_with(kw.as_str());
    let policy = kw.len() >= 7 && "policy-map".starts_with(kw.as_str());
    match (class, policy, no) {
        (true, _, false) => Some((Id::ClassMap, at + 1)),
        (true, _, true) => Some((Id::NoClassMap, at + 1)),
        (_, true, false) => Some((Id::PolicyMap, at + 1)),
        (_, true, true) => Some((Id::NoPolicyMap, at + 1)),
        _ => None,
    }
}

/// One line typed while `ping` or `traceroute` is asking its questions.
fn dialog_line(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, mut dlg: Dialog, line: &str) -> Outcome {
    let word = line.trim();
    if word.eq_ignore_ascii_case("abort") {
        return Outcome { output: "Cancelled: nothing was sent.".into(), ..Outcome::default() };
    }
    if let Err(output) = dlg.accept(word) {
        cli.dialog = Some(dlg);
        return Outcome { output, ..Outcome::default() };
    }
    if dlg.question().is_some() {
        cli.dialog = Some(dlg);
        return Outcome::default();
    }
    let mut c = Ctx { t, sim, dev, cli };
    let output = dlg.finish(&mut c).unwrap_or_else(|e| e);
    Outcome { output, ..Outcome::default() }
}

/// Runs one line typed at a device. A reload that was scheduled (`reload in|at`) and whose time
/// has come happens first, to this device or to any other one; the console says so.
pub fn execute(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, line: &str) -> Outcome {
    if let Some(closed) = expire_session(t, sim, dev, cli) {
        return Outcome { output: closed, ..Outcome::default() };
    }
    let said = fire_due_reloads(t, sim, dev, cli);
    let mut out = execute_line(t, sim, dev, cli, line);
    if !said.is_empty() {
        out.output = if out.output.is_empty() { said } else { format!("{said}\n{}", out.output) };
        out.changed = true;
    }
    out
}

/// Closes a session that sat idle past its line's `exec-timeout`, outlived its `absolute-timeout`,
/// or whose outgoing session passed `session-timeout`; says what was closed. The three are read
/// from the line group the session belongs to (`con` or `vty`) and count in simulated time.
fn expire_session(t: &Topology, sim: &Sim, dev: DeviceId, cli: &mut Cli) -> Option<String> {
    let now = sim.now_us();
    let started = *cli.opened_us.get_or_insert(now);
    let last = cli.active_us.unwrap_or(started);
    cli.active_us = Some(now);
    let d = t.device(dev)?;
    let group = netlabcraft_model::knobs::Scope::Line(if cli.vty { "vty" } else { "con" });
    // `KEY minutes [seconds]` as kept: the span in microseconds, `None` when unset or zero.
    let span = |key: &str| -> Option<u64> {
        let line = d.knobs.get(group, key)?;
        let mut words = line.split_whitespace().skip(1);
        let minutes: u64 = words.next()?.parse().ok()?;
        let seconds: u64 = words.next().and_then(|w| w.parse().ok()).unwrap_or(0);
        Some(minutes.saturating_mul(60).saturating_add(seconds).saturating_mul(1_000_000)).filter(|us| *us > 0)
    };
    let close = |cli: &mut Cli| {
        cli.mode = Mode::User;
        cli.logged_in = false;
        cli.enable_prompt = None;
        cli.remote = None;
        cli.dialog = None;
        cli.copy_prompt = None;
        cli.opened_us = None;
        cli.active_us = None;
    };
    if let Some(limit) = span("exec-timeout").filter(|l| now.saturating_sub(last) >= *l) {
        close(cli);
        return Some(format!("The session was idle for {} minutes and has been closed (exec-timeout).", limit / 60_000_000));
    }
    if let Some(limit) = span("absolute-timeout").filter(|l| now.saturating_sub(started) >= *l) {
        close(cli);
        return Some(format!("The session reached its {} minute limit and has been closed (absolute-timeout).", limit / 60_000_000));
    }
    if cli.remote.is_some()
        && let Some(limit) = span("session-timeout").filter(|l| now.saturating_sub(last) >= *l)
    {
        cli.remote = None;
        return Some(format!("The outgoing session was idle for {} minutes and has been closed (session-timeout).", limit / 60_000_000));
    }
    None
}

/// Restarts the devices whose scheduled reload time has come (the one typed at keeps its session).
fn fire_due_reloads(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli) -> String {
    let mut said: Vec<String> = Vec::new();
    for id in sim.take_due_reloads() {
        let Some(name) = t.device(id).map(|d| d.name.clone()) else { continue };
        let mut other = Cli::default();
        let mut c = Ctx { t: &mut *t, sim: &mut *sim, dev: id, cli: if id == dev { &mut *cli } else { &mut other } };
        let how = c.reload().unwrap_or_else(|e| e);
        if id == dev {
            said.push(format!("The scheduled reload took place: {name} restarted. {how}"));
        }
    }
    said.join("\n")
}

/// The first word of a line, replaced by what an `alias` in this mode says it stands for.
fn expand_alias(d: &Device, mode: &Mode, command: &str) -> Option<String> {
    if d.knobs.global.is_empty() {
        return None;
    }
    let scope = match mode {
        Mode::User | Mode::Exec => "exec",
        Mode::Config => "configure",
        Mode::Iface(_) | Mode::Svi(_) | Mode::Loopback(_) => "interface",
        _ => return None,
    };
    let first = command.split_whitespace().next()?;
    let line = d.knobs.get(netlabcraft_model::knobs::Scope::Global, &format!("alias {scope} {first}"))?;
    let text = line.splitn(4, ' ').nth(3)?;
    let rest = command.trim_start().get(first.len()..).unwrap_or("");
    Some(format!("{text}{rest}"))
}

fn execute_line(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, line: &str) -> Outcome {
    let Some(d) = t.device(dev) else { return Outcome { output: "% That device no longer exists".into(), ..Outcome::default() } };
    let line = line.trim_end_matches(['\r', '\n']);
    if cli.remote.is_some() {
        return remote_line(t, sim, dev, cli, line);
    }
    // Pasted certificate text: every line is kept until `quit`.
    if let Some(mut p) = cli.paste.take() {
        if line.trim().eq_ignore_ascii_case("quit") {
            return pki::paste_done(t, sim, dev, p);
        }
        if p.text.len() < MAX_PASTE {
            p.text.push_str(line.trim());
            p.text.push('\n');
        }
        cli.paste = Some(p);
        return Outcome::default();
    }
    if cli.modulus_prompt {
        cli.modulus_prompt = false;
        let n: usize = if line.trim().is_empty() { 1024 } else { line.trim().parse().unwrap_or(0) };
        return match pki::generate(t, dev, None, n) {
            Ok(output) => {
                sim.topology_changed(t);
                Outcome { output, changed: true, clear: false }
            }
            Err(output) => Outcome { output, ..Outcome::default() },
        };
    }
    // The answers to a TFTP copy's questions: the server, then the file.
    if let Some(mut p) = cli.copy_prompt.take() {
        let answer = line.split_whitespace().next().unwrap_or("").to_string();
        return match p.address {
            None if answer.is_empty() => Outcome { output: "% No server given; nothing copied".into(), ..Outcome::default() },
            None => {
                p.address = Some(answer);
                cli.copy_prompt = Some(p);
                Outcome::default()
            }
            Some(a) if answer.is_empty() && !p.upload => {
                Outcome { output: format!("% No file name given; nothing copied from {a}"), ..Outcome::default() }
            }
            Some(a) => execute(t, sim, dev, cli, format!("{} {a} {answer}", p.command).trim_end()),
        };
    }
    if let Some(dlg) = cli.dialog.take() {
        return dialog_line(t, sim, dev, cli, dlg, line);
    }
    if d.kind == DeviceKind::Hub {
        return Outcome { output: "A hub has no console: it repeats every frame and has nothing to configure.".into(), ..Outcome::default() };
    }
    if d.kind.is_host() {
        // Inside `ftp` nothing is remembered: the password is typed there.
        if cli.ftp.is_some() {
            return host::ftp_line(t, sim, dev, cli, line);
        }
        remember(cli, line);
        return host::execute(t, sim, dev, cli, line);
    }
    // Password prompts come first; what is typed there is never echoed or remembered.
    if let Some(tries) = cli.enable_prompt {
        if enable_matches_level(d, line, cli.enable_level) {
            let want = if cli.enable_level == 0 { 15 } else { cli.enable_level };
            set_level(cli, want);
            return Outcome::default();
        }
        let tries = tries + 1;
        if tries >= 3 {
            cli.enable_prompt = None;
            cli.enable_level = 0;
            return Outcome { output: "% Wrong password three times; the privilege level stays as it was".into(), ..Outcome::default() };
        }
        cli.enable_prompt = Some(tries);
        return Outcome { output: "% Wrong password".into(), ..Outcome::default() };
    }
    if !cli.logged_in && console_login(d) {
        if d.access.console.password.as_deref() == Some(line) {
            cli.logged_in = true;
            cli.mode = Mode::User;
            return Outcome::default();
        }
        return Outcome { output: "% Wrong password".into(), ..Outcome::default() };
    }
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('!') {
        return Outcome::default();
    }
    if let Some(q) = trimmed.strip_suffix('?') {
        return Outcome { output: help_line(t, dev, cli, q), ..Outcome::default() };
    }
    // Changing the console password mid-session applies to the next login, not this one.
    cli.logged_in = true;
    if cli.history_cap.is_none()
        && let Some(n) = d.mgmt.history_size
    {
        cli.history_cap = Some(usize::from(n));
    }
    remember(cli, trimmed);
    // The `^` marker sits under the typed line, after the prompt.
    let indent = prompt(t, dev, cli).chars().count() + line.chars().take_while(|ch| ch.is_whitespace()).count();
    let before = t.device(dev).cloned();
    // `show … | include …`: the command runs, then its output is filtered.
    let (command, filter) = match crate::pipe::split(trimmed) {
        Some((c, f)) => (c, Some(f)),
        None => (trimmed, None),
    };
    let expanded = t.device(dev).and_then(|d| expand_alias(d, &cli.mode, command));
    let command = expanded.as_deref().unwrap_or(command);
    cli.audited = true;
    let output = match (dispatch(t, sim, dev, cli, command), filter) {
        (Ok(s), Some(f)) => crate::pipe::apply(&s, f).unwrap_or_else(|e| e),
        (Ok(s), None) => s,
        (Err(e), _) => match e.split_once('\n') {
            Some((first, rest)) if first.trim_start().starts_with('^') && first.trim() == "^" => format!("{}{first}\n{rest}", " ".repeat(indent)),
            _ => e,
        },
    };
    // `ip address dhcp` ports ask for their address when they are brought up.
    let mut output = output;
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("no sh") && t.device(dev).is_some_and(|d| d.ports.iter().any(|p| p.dhcp && p.ip.is_none())) {
        for line in dhcp_leases(t, sim, dev) {
            output = if output.is_empty() { line } else { format!("{output}\n{line}") };
        }
    }
    // PPPoE: a router dials when its port comes up, and ends the sessions it no longer answers.
    if t.device(dev).is_some_and(|d| d.kind == DeviceKind::Router && d.pppoe_router.active()) {
        if lower.starts_with("no sh") {
            for line in pppoe::dial_ready(t, sim, dev) {
                output = if output.is_empty() { line } else { format!("{output}\n{line}") };
            }
        }
        if before.as_ref().is_some_and(|b| b.pppoe_router != t.device(dev).map(|d| d.pppoe_router.clone()).unwrap_or_default()) {
            pppoe::settle(t, sim, dev);
        }
    }
    let changed = t.device(dev).cloned() != before;
    if changed {
        // VLAN or VTP changes reach the rest of the domain at once.
        netlabcraft_sim::vtp::sync(t);
        sim.topology_changed(t);
    }
    Outcome { output, changed, clear: false }
}

/// `reload in`: minutes (`45`) or `hh:mm`, as seconds.
fn reload_delay(text: &str) -> Result<u64, String> {
    let bad = || "% Give the delay in minutes (`45`) or as hh:mm (`1:30`), from 1 minute to 24 days".to_string();
    let minutes = match text.split_once(':') {
        Some((h, m)) => {
            let (h, m): (u64, u64) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
            if m > 59 {
                return Err(bad());
            }
            h.saturating_mul(60).saturating_add(m)
        }
        None => text.parse().map_err(|_| bad())?,
    };
    if !(1..=34_560).contains(&minutes) {
        return Err(bad());
    }
    Ok(minutes * 60)
}

/// `reload at hh:mm`: seconds until the device clock next shows that time of day (a whole day
/// when it shows it now).
fn reload_until(text: &str, now: i64) -> Result<u64, String> {
    let bad = || "% Give the time as hh:mm (24 hours), like `reload at 23:30`".to_string();
    let (h, m) = text.split_once(':').ok_or_else(bad)?;
    let (h, m): (i64, i64) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if !(0..24).contains(&h) || !(0..60).contains(&m) {
        return Err(bad());
    }
    let wait = (h * 3_600 + m * 60 - now.rem_euclid(86_400)).rem_euclid(86_400);
    Ok(if wait == 0 { 86_400 } else { wait as u64 })
}

/// `1 day 2 hours 3 minutes 4 seconds`, leaving out what is zero.
fn reload_span(secs: u64) -> String {
    let parts = [(secs / 86_400, "day"), (secs / 3_600 % 24, "hour"), (secs / 60 % 60, "minute"), (secs % 60, "second")];
    let text: Vec<String> = parts.iter().filter(|(n, _)| *n > 0).map(|(n, w)| format!("{n} {w}{}", if *n == 1 { "" } else { "s" })).collect();
    if text.is_empty() { "0 seconds".to_string() } else { text.join(" ") }
}

fn remember(cli: &mut Cli, line: &str) {
    let l = line.trim();
    if l.is_empty() || cli.history.last().is_some_and(|h| h == l) {
        return;
    }
    let cap = cli.history_cap.unwrap_or(MAX_HISTORY).min(MAX_HISTORY);
    while cli.history.len() >= cap.max(1) && !cli.history.is_empty() {
        cli.history.remove(0);
    }
    if cap == 0 {
        return;
    }
    cli.history.push(l.chars().take(1_024).collect());
}

/// `?` help for a line typed so far.
pub fn help_line(t: &Topology, dev: DeviceId, cli: &Cli, line: &str) -> String {
    let Some(d) = t.device(dev) else { return String::new() };
    if d.kind.is_host() {
        return host::HELP.to_string();
    }
    let ends_in_space = line.is_empty() || line.ends_with(char::is_whitespace);
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let partial = if ends_in_space { "" } else { words.pop().unwrap_or("") };
    let items = grammar::help(&words, partial, cli.mode.bits(), device_bits(d, &cli.mode));
    if items.is_empty() {
        return "% No command matches".into();
    }
    let width = items.iter().map(|(w, _)| w.len()).max().unwrap_or(0);
    items.iter().map(|(w, h)| format!("  {w:<width$}  {h}").trim_end().to_string()).collect::<Vec<_>>().join("\n")
}

/// Tab completion: the line with its last word completed, if that word starts exactly one
/// keyword.
pub fn complete_line(t: &Topology, dev: DeviceId, cli: &Cli, line: &str) -> Option<String> {
    let d = t.device(dev)?;
    if d.kind.is_host() || line.ends_with(char::is_whitespace) {
        return None;
    }
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let partial = words.pop()?;
    let kw = grammar::complete(&words, partial, cli.mode.bits(), device_bits(d, &cli.mode))?;
    let head = line.get(..line.len() - partial.len()).unwrap_or("");
    Some(format!("{head}{kw} "))
}

/// Replays saved configuration lines (startup-config) in configuration mode. Returns the lines
/// that failed.
pub fn apply_config(t: &mut Topology, sim: &mut Sim, dev: DeviceId, config: &str) -> Vec<String> {
    let mut cli = Cli { mode: Mode::Config, logged_in: true, ..Cli::default() };
    let mut failed = Vec::new();
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.eq_ignore_ascii_case("end") {
            continue;
        }
        if let Err(e) = dispatch(t, sim, dev, &mut cli, line) {
            failed.push(format!("{line}: {e}"));
        }
        if matches!(cli.mode, Mode::User | Mode::Exec) {
            cli.mode = Mode::Config;
        }
    }
    netlabcraft_sim::vtp::sync(t);
    sim.topology_changed(t);
    failed
}

fn caret(line: &str, word: usize) -> String {
    let mut col = 0;
    let mut seen = 0;
    let mut in_word = false;
    for (i, c) in line.char_indices() {
        if !c.is_whitespace() && !in_word {
            if seen == word {
                col = line.get(..i).map_or(0, |s| s.chars().count());
                break;
            }
            seen += 1;
        }
        in_word = !c.is_whitespace();
    }
    format!("{}^", " ".repeat(col))
}

type R = Result<String, String>;

fn dispatch(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, line: &str) -> R {
    vrf::dispatch_in_vrf(t, sim, dev, cli, line)
}

fn dispatch_line(t: &mut Topology, sim: &mut Sim, dev: DeviceId, cli: &mut Cli, line: &str) -> R {
    let dbits = t.device(dev).map(|d| device_bits(d, &cli.mode)).ok_or("% That device no longer exists")?;
    let config_bits = t.device(dev).map_or(dbits, |d| device_bits(d, &Mode::Config));
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut resolved = grammar::resolve(&words, cli.mode.bits(), dbits);
    // An access-list line starts with a number or `permit`/`deny`; anything else is a global
    // command (`access-list 10 …` typed inside a named list).
    if let Ok((s, a)) = &resolved
        && match s.id {
            Id::AclSeqLine => !a.first().is_some_and(|w| is_number(w)),
            Id::NoAclEntryLine => !a
                .first()
                .and_then(|w| w.split_whitespace().next())
                .is_some_and(|w| is_number(w) || w.eq_ignore_ascii_case("permit") || w.eq_ignore_ascii_case("deny")),
            _ => false,
        }
    {
        resolved = Err(ParseError::Unknown(0));
    }
    // `class-map T` / `policy-map T`: a QoS map whose name happens to start like `type`, not
    // the zone firewall's `class-map type inspect`.
    if let Some((qos, at)) = qos_map_named_like_type(&words)
        && let Some(q) = grammar::SPECS.iter().find(|x| x.id == qos && x.devices.has(dbits) && x.modes.has(Modes::CONFIG))
        && !matches!(cli.mode, Mode::User | Mode::Exec)
    {
        resolved = Ok((q, vec![words.get(at..).unwrap_or(&[]).join(" ")]));
    }
    // A command moved down to level 1 (`privilege exec level 1 …`) can be typed in user mode.
    if resolved.is_err() && cli.mode == Mode::User {
        let level = effective_level(cli);
        let moved = t.device(dev).and_then(|d| {
            let (s, a) = grammar::resolve(&words, Modes::EXEC, device_bits(d, &Mode::Exec)).ok()?;
            (aaa::command_level(d, "exec", s) <= level).then_some((s, a))
        });
        if let Some(r) = moved {
            resolved = Ok(r);
        }
    }
    // A sub-mode falls back to global configuration commands, which leave the sub-mode.
    if resolved.is_err()
        && matches!(
            cli.mode,
            Mode::Iface(_)
                | Mode::Vlan(_)
                | Mode::Line(_)
                | Mode::DhcpPool(_)
                | Mode::Svi(_)
                | Mode::Ospf
                | Mode::Ospf6
                | Mode::Rip
                | Mode::Eigrp
                | Mode::Bgp
                | Mode::BgpAf6
                | Mode::BgpAfVpn4
                | Mode::RouteMap(..)
                | Mode::Eigrp6
                | Mode::Rip6
                | Mode::Acl(_)
                | Mode::Acl6(_)
                | Mode::Dhcp6(_)
                | Mode::Tunnel(_)
                | Mode::Loopback(_)
                | Mode::Isakmp(_)
                | Mode::Transform(_)
                | Mode::CryptoMap(..)
                | Mode::IpsecProfile(_)
                | Mode::IsakmpProfile(_)
                | Mode::Keyring(_)
                | Mode::ClientGroup(_)
                | Mode::BbaGroup(_)
                | Mode::VirtualTemplate(_)
                | Mode::Dialer(_)
                | Mode::Track(_)
                | Mode::IpSla(_)
                | Mode::ClassMap(_)
                | Mode::PolicyMap(_)
                | Mode::PolicyClass(..)
                | Mode::Object(_)
                | Mode::ObjectGroup(..)
                | Mode::Telephony
                | Mode::EphoneDn(_)
                | Mode::Ephone(_)
                | Mode::Zone(_)
                | Mode::InspectClass(_)
                | Mode::InspectPolicy(_)
                | Mode::InspectPolicyClass(..)
                | Mode::ZonePair(_)
                | Mode::Ikev2Proposal(_)
                | Mode::Ikev2Policy(_)
                | Mode::Ikev2Keyring(_)
                | Mode::Ikev2Peer(..)
                | Mode::Ikev2Profile(_)
                | Mode::PkiTrustpoint(_)
                | Mode::PkiServer(_)
                | Mode::KeyChain(_)
                | Mode::KeyChainKey(..)
                | Mode::Archive
                | Mode::MstConfig
                | Mode::Vrf(_)
                | Mode::VoiceRegGlobal
                | Mode::VoiceRegDn(_)
                | Mode::VoiceRegPool(_)
        )
        && let Ok(r) = grammar::resolve(&words, Modes::CONFIG, config_bits)
    {
        cli.mode = Mode::Config;
        resolved = Ok(r);
    }
    let (spec, args) = match resolved {
        Ok(r) => r,
        Err(ParseError::Unknown(i)) => return Err(format!("{}\n% Not understood at the marker", caret(line, i))),
        Err(ParseError::Ambiguous(i, opts)) => {
            return Err(format!("% Ambiguous: `{}` could be {}", words.get(i).unwrap_or(&""), opts.join(", ")));
        }
        Err(ParseError::Incomplete) => return Err("% Incomplete command (type ? for what can follow)".into()),
    };
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    // Privilege levels: what the session's level may not run is refused.
    let level = effective_level(cli);
    if level < 15 && !matches!(spec.id, Id::Exit | Id::End | Id::Enable | Id::EnableLevel | Id::Disable | Id::Logout) {
        let need = t.device(dev).map_or(15, |d| aaa::command_level(d, aaa::scope_of(&cli.mode), spec));
        if need > level {
            return Err(format!("% This command needs privilege level {need}; the session is at level {level}"));
        }
    }
    if cli.audited {
        command_hooks(t, sim, dev, cli, spec, &args)?;
    }
    let mut c = Ctx { t, sim, dev, cli };
    match spec.id {
        Id::Enable | Id::EnableLevel => {
            let want: u8 = if spec.id == Id::EnableLevel {
                arg(0).parse().ok().filter(|n| (1..=15).contains(n)).ok_or("% The level is a number from 1 to 15")?
            } else {
                15
            };
            let have = effective_level(c.cli);
            let protected = if want == 15 { enable_protected(c.d()?) } else { aaa::level_secret(c.d()?, want).is_some() };
            if c.cli.vty && want == 15 && have < 15 && !protected {
                return Err("% No password set (remote sessions need an enable password or secret)".into());
            }
            if want > have && protected {
                c.cli.enable_prompt = Some(0);
                c.cli.enable_level = want;
                return Ok(String::new());
            }
            // Asking for a level below the one the session is at lowers it.
            set_level(c.cli, want);
            Ok(String::new())
        }
        Id::Disable => {
            c.cli.level = 0;
            c.set_mode(Mode::User)
        }
        Id::Logout => c.logout(),
        Id::Exit => {
            let next = match c.cli.mode {
                Mode::User => return c.logout(),
                Mode::Exec => Mode::User,
                Mode::Config => Mode::Exec,
                Mode::Iface(_)
                | Mode::Vlan(_)
                | Mode::Line(_)
                | Mode::DhcpPool(_)
                | Mode::Svi(_)
                | Mode::Ospf
                | Mode::Ospf6
                | Mode::Rip
                | Mode::Eigrp
                | Mode::Bgp
                | Mode::RouteMap(..)
                | Mode::Eigrp6
                | Mode::Rip6
                | Mode::Acl(_)
                | Mode::Acl6(_)
                | Mode::Dhcp6(_)
                | Mode::Tunnel(_)
                | Mode::Loopback(_)
                | Mode::Isakmp(_)
                | Mode::Transform(_)
                | Mode::CryptoMap(..)
                | Mode::IpsecProfile(_)
                | Mode::IsakmpProfile(_)
                | Mode::Keyring(_)
                | Mode::ClientGroup(_)
                | Mode::BbaGroup(_)
                | Mode::VirtualTemplate(_)
                | Mode::Dialer(_)
                | Mode::Track(_)
                | Mode::IpSla(_)
                | Mode::ClassMap(_)
                | Mode::PolicyMap(_)
                | Mode::Object(_)
                | Mode::ObjectGroup(..)
                | Mode::Telephony
                | Mode::EphoneDn(_)
                | Mode::Ephone(_)
                | Mode::Zone(_)
                | Mode::InspectClass(_)
                | Mode::InspectPolicy(_)
                | Mode::ZonePair(_)
                | Mode::Ikev2Proposal(_)
                | Mode::Ikev2Policy(_)
                | Mode::Ikev2Keyring(_)
                | Mode::Ikev2Profile(_)
                | Mode::PkiTrustpoint(_)
                | Mode::PkiServer(_)
                | Mode::KeyChain(_)
                | Mode::Archive
                | Mode::MstConfig
                | Mode::Vrf(_)
                | Mode::VoiceRegGlobal
                | Mode::VoiceRegDn(_)
                | Mode::VoiceRegPool(_) => Mode::Config,
                Mode::BgpAf6 | Mode::BgpAfVpn4 => Mode::Bgp,
                Mode::Ikev2Peer(ref k, _) => Mode::Ikev2Keyring(k.clone()),
                Mode::KeyChainKey(ref k, _) => Mode::KeyChain(k.clone()),
                // A class inside a policy map goes back to the policy map.
                Mode::PolicyClass(ref p, _) => Mode::PolicyMap(p.clone()),
                Mode::InspectPolicyClass(ref p, _) => Mode::InspectPolicy(p.clone()),
            };
            c.set_mode(next)
        }
        Id::End => {
            if !matches!(c.cli.mode, Mode::Exec | Mode::User) {
                let by = if c.cli.vty { "a remote session" } else { "the console" };
                c.sim.log(c.dev, &format!("Configuration changed from {by}"));
            }
            c.set_mode(Mode::Exec)
        }
        Id::ConfigureTerminal => {
            c.cli.mode = Mode::Config;
            Ok("Configuring from the terminal, one command per line; `end` returns to privileged mode.".into())
        }
        Id::Ping => c.ping(arg(0), 5, None),
        Id::PingDialog | Id::TracerouteDialog => {
            let kind = if spec.id == Id::PingDialog { DialogKind::Ping } else { DialogKind::Traceroute };
            c.cli.dialog = Some(Dialog::new(kind));
            Ok("Answer the questions one by one: an empty answer takes the default, `abort` gives up.".into())
        }
        Id::TrackInterface
        | Id::TrackIpRoute
        | Id::TrackSla
        | Id::TrackList
        | Id::TrackEnter
        | Id::NoTrack
        | Id::TrackDelay
        | Id::NoTrackDelay
        | Id::TrackObject
        | Id::TrackObjectNot
        | Id::NoTrackObject
        | Id::ShowTrack => track::command(&mut c, spec.id, &args),
        Id::IpSla
        | Id::NoIpSla
        | Id::IpSlaSchedule
        | Id::NoIpSlaSchedule
        | Id::IpSlaResponder
        | Id::NoIpSlaResponder
        | Id::IpSlaReaction
        | Id::NoIpSlaReaction
        | Id::SlaIcmpEcho
        | Id::SlaIcmpEchoSource
        | Id::SlaTcpConnect
        | Id::SlaUdpEcho
        | Id::SlaUdpJitter
        | Id::SlaHttpGet
        | Id::SlaFrequency
        | Id::NoSlaFrequency
        | Id::SlaTimeout
        | Id::NoSlaTimeout
        | Id::SlaThreshold
        | Id::NoSlaThreshold
        | Id::SlaTag
        | Id::NoSlaTag
        | Id::ShowIpSlaStatistics
        | Id::ShowIpSlaConfiguration
        | Id::ShowIpSlaSummary => sla::command(&mut c, spec.id, &args),
        Id::PingRepeat => c.ping_extended(arg(0), arg(1)),
        Id::ShowIpTraffic => Ok(render::ip_traffic(c.sim, c.dev)),
        Id::ShowTcpBrief => Ok(render::tcp_brief(c.sim, c.dev)),
        Id::HistorySize | Id::NoHistorySize => {
            let n = if spec.id == Id::HistorySize {
                Some(arg(0).parse::<u16>().ok().filter(|n| *n <= 256).ok_or("% The history size is 0-256")?)
            } else {
                None
            };
            c.dm()?.mgmt.history_size = n;
            c.cli.history_cap = n.map(usize::from);
            Ok(String::new())
        }
        Id::Traceroute => c.traceroute(arg(0)),
        Id::ShowRun => Ok(render::running_config(c.d()?)),
        Id::ShowStartup => c.d()?.startup.clone().ok_or_else(|| "% No saved configuration (use `copy running-config startup-config`)".into()),
        Id::ShowIpIntBrief => Ok(render::ip_int_brief(c.t, c.d()?)),
        Id::ShowIpRouteTag => {
            let tag = arg(0).trim().parse::<u32>().map_err(|_| "% The tag is 0-4294967295".to_string())?;
            let d = c.d()?.clone();
            let table = c.sim.routing_table(c.t, &d);
            Ok(render::ip_route_tagged(&table, tag))
        }
        Id::ShowIpCef
        | Id::ShowIpCefDetail
        | Id::ShowIpCefSummary
        | Id::ShowIpCefAddress
        | Id::ShowIpCefAddressDetail
        | Id::IpDefaultNetwork
        | Id::NoIpDefaultNetwork => cef::command(&mut c, spec.id, &args),
        Id::ShowIpRoute => {
            let d = c.d()?.clone();
            let table = c.sim.routing_table(c.t, &d);
            let full = render::ip_route_table(&d, &table);
            let which = arg(0).to_ascii_lowercase();
            if which.is_empty() {
                return Ok(full);
            }
            if args.len() == 1 && !which.is_empty() && "summary".starts_with(&which) && which.len() >= 2 {
                return Ok(render::ip_route_summary(&table));
            }
            // `show ip route A.B.C.D M.M.M.M`: the entry for exactly that network.
            if args.len() == 2 {
                let net = parse_ip(&which).map_err(|e| format!("% {e}"))?;
                let mask = parse_ip(arg(1).trim()).map_err(|e| format!("% {e}"))?;
                let prefix = netlabcraft_core::mask_to_prefix(mask).ok_or("% The mask must be contiguous, like 255.255.255.0")?;
                let want = format!("{}/{prefix}", Ipv4Net::new(net, prefix).network().addr);
                let line = full.lines().filter(|l| l.len() > 5).find(|l| l.get(5..).and_then(|r| r.split_whitespace().next()) == Some(want.as_str()));
                let tag = table.iter().find(|r| r.net == Ipv4Net::new(net, prefix).network()).map_or(0, |r| r.tag);
                let tag = if tag == 0 { String::new() } else { format!("\n  Tag {tag}") };
                return Ok(match line {
                    Some(l) => format!("Routing entry for {want}\n  {l}{tag}"),
                    None => format!("% Network {want} is not in the routing table"),
                });
            }
            // `show ip route A.B.C.D`: the route that address follows.
            if let Ok(a) = parse_ip(&which) {
                let d = c.d()?.clone();
                return Ok(match c.sim.route(c.t, &d, a) {
                    Some((out, nh)) => {
                        let line = full
                            .lines()
                            .filter(|l| l.len() > 5)
                            .filter_map(|l| {
                                let net = l.get(5..)?.split_whitespace().next()?.parse::<Ipv4Net>().ok()?;
                                net.contains(a).then_some((net.prefix, l))
                            })
                            .max_by_key(|x| x.0)
                            .map_or(String::new(), |x| x.1.to_string());
                        let via = if nh == a { "directly connected".to_string() } else { format!("via {nh}") };
                        let tag = table.iter().filter(|r| r.net.contains(a)).max_by_key(|r| r.net.prefix).map_or(0, |r| r.tag);
                        let tag = if tag == 0 { String::new() } else { format!("\n  Tag {tag}") };
                        format!("Routing entry for {a}\n  {line}\n  Out {}, {via}{tag}", out.name)
                    }
                    None => format!("% {a} is not in the routing table"),
                });
            }
            // The codes each source shows; the header stays.
            let codes: &[&str] = match () {
                _ if "connected".starts_with(&which) => &["C ", "L "],
                _ if "static".starts_with(&which) => &["S "],
                _ if "eigrp".starts_with(&which) => &["D "],
                _ if "ospf".starts_with(&which) => &["O "],
                _ if "rip".starts_with(&which) => &["R "],
                _ if "bgp".starts_with(&which) => &["B "],
                _ => return Err("% connected, static, eigrp, ospf, rip or bgp".into()),
            };
            let (head, body) = full.split_once("\n\n").unwrap_or(("", full.as_str()));
            // A starred default (S*, O*E2…) belongs to its source too.
            let lines: Vec<&str> =
                body.lines().filter(|l| codes.iter().any(|c| l.starts_with(c) || l.starts_with(&format!("{}*", c.trim_end())))).collect();
            Ok(format!("{head}\n\n{}", if lines.is_empty() { "(no such routes)".to_string() } else { lines.join("\n") }))
        }
        Id::ShowInterfaces => Ok(render::interfaces(c.t, c.sim, c.d()?, None)),
        Id::ShowInterface => {
            // `show interfaces vlan 1`
            let lower = arg(0).trim().to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("vlan").map(str::trim) {
                let v: u16 = v.parse().map_err(|_| "% show interfaces vlan <1-4094>")?;
                return render::svi_interface(c.t, c.d()?, v);
            }
            // `show interfaces switchport`: every switch port, one after the other.
            if lower == "switchport" {
                let d = c.d()?;
                if !d.switches_frames() {
                    return Err("% Only switch ports have switchport settings".into());
                }
                let blocks: Vec<String> =
                    (0..d.ports.len()).filter(|i| d.is_switchport(*i)).filter_map(|i| render::switchport(c.t, d, i).ok()).collect();
                return Ok(blocks.join("\n\n"));
            }
            // `show interfaces gi0/1 trunk`: the trunk table, one port.
            if let Some(name) = lower.strip_suffix("trunk").filter(|n| !n.trim().is_empty()) {
                let d = c.d()?;
                if !d.switches_frames() {
                    return Err("% Only switch ports can trunk".into());
                }
                let r = c.iface_ref(name.trim())?;
                return Ok(render::trunks(c.t, d, Some(r.port)));
            }
            // `show interfaces gi0/1 counters` and `… counters errors`: the counter tables, one port.
            for (suffix, errors) in [("counters errors", true), ("counters", false)] {
                if let Some(name) = lower.strip_suffix(suffix).filter(|n| !n.trim().is_empty() && n.ends_with(char::is_whitespace)) {
                    let r = c.iface_ref(name.trim())?;
                    return Ok(l2sec::show_counters(c.sim, c.d()?, Some(r.port), errors));
                }
            }
            // `show interfaces gi0/1 status` and `… description`: the summary tables, one port.
            if let Some(name) = lower.strip_suffix("status").filter(|n| !n.trim().is_empty() && n.ends_with(char::is_whitespace)) {
                let d = c.d()?;
                if !d.switches_frames() {
                    return Err("% Only switch ports have a status table".into());
                }
                let r = c.iface_ref(name.trim())?;
                return Ok(render::interface_status(c.t, d, Some(r.port)));
            }
            if let Some(name) = lower.strip_suffix("description").filter(|n| !n.trim().is_empty() && n.ends_with(char::is_whitespace)) {
                let r = c.iface_ref(name.trim())?;
                return Ok(render::int_descriptions(c.t, c.d()?, Some(r)));
            }
            // `show interfaces fa0/1 switchport`
            if let Some(name) = arg(0).trim().strip_suffix("switchport").filter(|n| !n.trim().is_empty()) {
                let r = c.iface_ref(name.trim())?;
                return render::switchport(c.t, c.d()?, r.port);
            }
            if let Some(n) = netlabcraft_model::vpn::tunnel_number(arg(0)) {
                return render::tunnel_interface(c.t, c.d()?, n);
            }
            if let Some(n) = routing::loopback(arg(0)) {
                return routing::loopback_interface(c.d()?, n);
            }
            let d = c.d()?;
            let r = c.iface_ref(arg(0))?;
            Ok(render::interfaces(c.t, c.sim, d, Some(r)))
        }
        Id::ShowIntTransceiver => Ok(render::interface_transceivers(c.t, c.d()?)),
        Id::ShowIntStatus => Ok(render::interface_status(c.t, c.d()?, None)),
        Id::ShowIntSwitchport | Id::ShowInventory | Id::ShowEnv | Id::ShowProcesses | Id::ShowMemory | Id::ShowVersion | Id::ShowTechSupport => {
            system::command(&mut c, spec, &args)
        }
        Id::ShowIpInterface => {
            let only = match args.first().map(|a| a.trim()).filter(|a| !a.is_empty()) {
                Some(a) => Some(c.iface_ref(a)?),
                None => None,
            };
            Ok(render::ip_interface(c.t, c.d()?, only))
        }
        Id::ShowRunInterface => {
            if let Some(n) = netlabcraft_model::vpn::tunnel_number(arg(0)) {
                return Ok(render::running_config_interface(c.d()?, &format!("Tunnel{n}")));
            }
            if let Some(n) = routing::loopback(arg(0)) {
                return Ok(render::running_config_interface(c.d()?, &format!("Loopback{n}")));
            }
            let r = c.iface_ref(arg(0))?;
            let d = c.d()?;
            let p = d.ports.get(r.port).ok_or("% No such port")?;
            let name = r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name));
            Ok(render::running_config_interface(d, &name))
        }
        Id::ShowLogging => {
            let lines: Vec<String> = c.sim.state(c.dev).map(|s| s.log.iter().map(|(_, l)| l.clone()).collect()).unwrap_or_default();
            let d = c.d()?;
            let m = &d.mgmt;
            let lv = |l: Option<u8>, def: u8| netlabcraft_model::mgmt::severity_name(l.unwrap_or(def));
            let hosts =
                if d.log_hosts.is_empty() { "none".to_string() } else { d.log_hosts.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") };
            Ok(format!(
                "Logging buffer: {} message{} (at most {})\nLevels: console {}, buffer {}, monitor {}, syslog servers {}\nSyslog servers: {hosts}\n{}",
                lines.len(),
                if lines.len() == 1 { "" } else { "s" },
                netlabcraft_sim::MAX_LOG,
                lv(m.logging_console, 7),
                lv(m.logging_buffered, 7),
                lv(m.logging_monitor, 7),
                lv(m.logging_trap, 6),
                lines.join("\n")
            )
            .trim_end()
            .to_string())
        }
        Id::ClearLogging => {
            c.sim.clear_log(c.dev);
            Ok(String::new())
        }
        Id::LoggingBuffered
        | Id::ServiceTimestamps
        | Id::NoServiceTimestamps
        | Id::LoggingTrap
        | Id::NoLoggingTrap
        | Id::LoggingConsole
        | Id::NoLoggingConsole
        | Id::LoggingMonitor
        | Id::NoLoggingMonitor
        | Id::NoLoggingBuffered
        | Id::NtpMaster
        | Id::NoNtpMaster
        | Id::NtpAuthenticate
        | Id::NoNtpAuthenticate
        | Id::NtpAuthKey
        | Id::NoNtpAuthKey
        | Id::NtpTrustedKey
        | Id::NoNtpTrustedKey
        | Id::NtpServerKey
        | Id::NtpUpdateCalendar
        | Id::NoNtpUpdateCalendar
        | Id::ShowIpNatStatistics
        | Id::ShowFileSystems
        | Id::BootSystem
        | Id::NoBootSystem
        | Id::ConfigRegister
        | Id::CopyStartRun
        | Id::CopyFlashTftp
        | Id::CopyTftpFlash
        | Id::CopyRunFlash
        | Id::CopyStartFlash
        | Id::CopyFlashRun
        | Id::CopyFlashStart
        | Id::CopyFlashFtp
        | Id::CopyFtpFlash
        | Id::CopyHttpRun
        | Id::CopyHttpStart
        | Id::CopyHttpFlash
        | Id::ShowUsb
        | Id::DirUsb
        | Id::CopyFlashUsb
        | Id::CopyUsbFlash => mgmt::command(&mut c, spec.id, &args),
        Id::DebugTopic | Id::NoDebugTopic | Id::UndebugAll | Id::ShowDebugging => debug::command(&mut c, spec, &args),
        Id::DebugIpOspf | Id::NoDebugIpOspf => {
            let what = arg(0).trim().to_ascii_lowercase();
            let pick = ["adj", "events", "hello", "lsa-generation", "flood", "packet", "retransmission"]
                .into_iter()
                .find(|w| !what.is_empty() && w.starts_with(what.as_str()));
            if !what.is_empty() && pick.is_none() {
                return Err("% debug ip ospf adj, events, hello, lsa-generation, flood, packet or retransmission".into());
            }
            let on = spec.id == Id::DebugIpOspf;
            let (kinds, note): (&[DebugKind], &str) = match pick {
                Some("adj") => (&[DebugKind::OspfAdj], "each neighbour's adjacency states are reported"),
                Some("events") => (&[DebugKind::OspfEvents], "interface, DR election and SPF events are reported"),
                Some("lsa-generation") => (&[DebugKind::OspfLsa], "the LSAs this router originates and flushes are reported"),
                Some("flood") => (&[DebugKind::OspfFlood], "the LSAs sent and received in updates are reported"),
                Some("packet") => (&[DebugKind::OspfPacket], "every OSPF packet this router hears is reported"),
                Some("retransmission") => (&[DebugKind::OspfRxmt], "updates and descriptions sent again are reported"),
                Some(_) => (&[DebugKind::OspfHello], "the hellos this router hears are reported"),
                None => (
                    &[
                        DebugKind::OspfHello,
                        DebugKind::OspfAdj,
                        DebugKind::OspfEvents,
                        DebugKind::OspfLsa,
                        DebugKind::OspfFlood,
                        DebugKind::OspfPacket,
                        DebugKind::OspfRxmt,
                    ],
                    "all of it",
                ),
            };
            for k in kinds {
                c.sim.set_debug(c.dev, *k, on);
            }
            Ok(if on {
                format!("OSPF debugging is on: {note}.")
            } else {
                format!("OSPF debugging is off ({}).", pick.unwrap_or("hello, adj, events, lsa-generation, flood, packet and retransmission"))
            })
        }
        Id::ShowClock => {
            if spec.path.iter().any(|t| matches!(t, grammar::Tok::K("detail"))) {
                return system::command(&mut c, spec, &args);
            }
            let (now, set) = c.sim.clock(c.dev);
            Ok(crate::clock::show(now, set))
        }
        Id::ClockSet => {
            let t = crate::clock::parse_set(arg(0))?;
            c.sim.set_clock(c.dev, t);
            // The OSPF state is worked out from the configuration alone, so key chains read this.
            c.dm()?.clock_unix = Some(t);
            Ok(String::new())
        }
        Id::ShowFlash => Ok(render::flash(c.d()?)),
        Id::ShowUsers => {
            let mut s = render::users(c.cli);
            for (line, owner) in c.sim.async_in_use(c.dev) {
                let who = c.t.device(owner).map_or("?".to_string(), |d| d.name.clone());
                let to =
                    c.t.octal_at_line(c.dev, line.saturating_sub(1)).and_then(|o| c.t.device(o.device)).map_or("?".to_string(), |d| d.name.clone());
                s.push_str(&format!("\n   {:<18} {:<10} reverse Telnet from {who} to the console of {to}", format!("tty {line}"), "-"));
            }
            Ok(s)
        }
        Id::TerminalLength => {
            let w: Vec<&str> = arg(0).split_whitespace().collect();
            match w.as_slice() {
                ["length" | "width", n] if n.parse::<u16>().is_ok() => Ok(String::new()),
                ["history"] => Ok(String::new()),
                ["history", "size", n] => {
                    let n = n.parse::<usize>().ok().filter(|n| *n <= 256).ok_or("% The history size is 0-256")?;
                    c.cli.history_cap = Some(n);
                    Ok(String::new())
                }
                ["monitor"] => {
                    c.cli.monitor = true;
                    Ok(String::new())
                }
                ["no", "monitor"] => {
                    c.cli.monitor = false;
                    Ok(String::new())
                }
                _ => Err("% terminal length N, terminal width N or terminal monitor".into()),
            }
        }
        Id::NoTerminalMonitor => {
            c.cli.monitor = false;
            Ok(String::new())
        }
        Id::CdpRun | Id::NoCdpRun => {
            c.dm()?.cdp_off = spec.id == Id::NoCdpRun;
            Ok(String::new())
        }
        Id::CdpEnable | Id::NoCdpEnable => {
            let off = spec.id == Id::NoCdpEnable;
            c.each_if(|p, sub| {
                if sub.is_some() {
                    return Err("% Neighbour discovery is set on the physical port".into());
                }
                p.cdp_off = off;
                Ok(())
            })
        }
        Id::LldpRun | Id::NoLldpRun => {
            c.dm()?.lldp_on = spec.id == Id::LldpRun;
            Ok(String::new())
        }
        Id::LldpTransmit | Id::NoLldpTransmit | Id::LldpReceive | Id::NoLldpReceive => {
            let off = matches!(spec.id, Id::NoLldpTransmit | Id::NoLldpReceive);
            let tx = matches!(spec.id, Id::LldpTransmit | Id::NoLldpTransmit);
            c.each_if(|p, sub| {
                if sub.is_some() {
                    return Err("% LLDP is set on the physical port".into());
                }
                if tx {
                    p.lldp_tx_off = off
                } else {
                    p.lldp_rx_off = off
                }
                Ok(())
            })
        }
        Id::ShowLldp => Ok(render::lldp(c.d()?)),
        Id::ShowLldpNeighbors | Id::ShowLldpNeighborsDetail => Ok(render::lldp_neighbors(c.t, c.sim, c.d()?, spec.id == Id::ShowLldpNeighborsDetail)),
        Id::ShowCdp => Ok(render::cdp(c.d()?)),
        Id::ShowCdpNeighbors | Id::ShowCdpNeighborsDetail => Ok(render::cdp_neighbors(c.t, c.sim, c.d()?, spec.id == Id::ShowCdpNeighborsDetail)),
        Id::ShowIntTrunk => Ok(render::trunks(c.t, c.d()?, None)),
        Id::ShowVlan | Id::ShowVlanBrief => Ok(render::vlans(c.t, c.d()?)),
        Id::ShowMac => Ok(render::mac_table(c.t, c.sim, c.d()?)),
        Id::ShowArp => Ok(render::arp(c.t, c.sim, c.d()?)),
        Id::ShowHistory => Ok(c.cli.history.iter().map(|h| format!("  {h}")).collect::<Vec<_>>().join("\n")),
        Id::CopyRunStart | Id::WriteMemory => {
            let cfg = render::running_config(c.d()?);
            c.dm()?.startup = Some(cfg.clone());
            // `archive` / `write-memory`: saving also makes a copy.
            let at = c.sim.clock(c.dev).0;
            let d = c.dm()?;
            let copy = if d.archive.write_memory { d.archive.push(&cfg, at) } else { None };
            Ok(match copy {
                Some(n) => format!("Configuration saved to startup-config and archived as copy {n}."),
                None => "Configuration saved to startup-config.".into(),
            })
        }
        Id::EraseStartup => {
            c.dm()?.startup = None;
            Ok("Startup configuration erased; the next reload starts from factory settings.".into())
        }
        Id::Reload => c.reload(),
        Id::Archive
        | Id::NoArchive
        | Id::ArchivePath
        | Id::NoArchivePath
        | Id::ArchiveMaximum
        | Id::NoArchiveMaximum
        | Id::ArchiveTimePeriod
        | Id::NoArchiveTimePeriod
        | Id::ArchiveWriteMemory
        | Id::NoArchiveWriteMemory
        | Id::ArchiveConfig
        | Id::ShowArchive
        | Id::ConfigureReplace
        | Id::ConfigureRevert => archive::command(&mut c, spec.id, &args),
        Id::ReloadIn | Id::ReloadAt => {
            let (now, _) = c.sim.clock(c.dev);
            let secs = if spec.id == Id::ReloadIn { reload_delay(arg(0))? } else { reload_until(arg(0), now)? };
            let reason: String = arg(1).chars().filter(|ch| !ch.is_control()).take(80).collect();
            c.sim.schedule_reload(c.dev, secs.saturating_mul(1_000_000), reason);
            Ok(format!("The device will reload in {} (at {}).", reload_span(secs), crate::clock::stamp(now.saturating_add(secs as i64))))
        }
        Id::ReloadCancel => {
            Ok(if c.sim.cancel_reload(c.dev) { "The scheduled reload is cancelled.".to_string() } else { "No reload is scheduled.".to_string() })
        }
        Id::ShowReload => {
            let (now, _) = c.sim.clock(c.dev);
            Ok(match c.sim.reload_pending(c.dev) {
                None => "No reload is scheduled.".to_string(),
                Some((left, why)) => {
                    let secs = left / 1_000_000;
                    let reason = if why.is_empty() { String::new() } else { format!("\nReason: {why}") };
                    format!("The device reloads in {} (at {}).{reason}", reload_span(secs), crate::clock::stamp(now.saturating_add(secs as i64)))
                }
            })
        }
        Id::ShowAliases => Ok(knobs::aliases(c.d()?)),
        Id::ClearMac => {
            c.sim.clear_macs(c.dev);
            Ok(String::new())
        }
        Id::ClearArp => {
            c.sim.clear_arp(c.dev);
            Ok(String::new())
        }
        Id::Hostname => {
            c.t.rename(c.dev, arg(0)).map_err(|e| format!("% {e}"))?;
            Ok(String::new())
        }
        Id::Interface => {
            if let Some(n) = port_channel(arg(0)) {
                let n = n?;
                let members: Vec<IfRef> = c
                    .d()?
                    .ports
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| p.channel.is_some_and(|g| g.number == n))
                    .map(|(port, _)| IfRef { port, sub: None })
                    .collect();
                if members.is_empty() {
                    return Err(format!("% Port-channel{n} has no ports yet: put them in with `channel-group {n} mode ...`"));
                }
                // Settings typed here go to every member, which keeps the bundle consistent.
                c.cli.mode = Mode::Iface(members);
                return Ok(String::new());
            }
            if let Some(n) = netlabcraft_model::vpn::tunnel_number(arg(0)) {
                return vpn::enter_tunnel(&mut c, n);
            }
            if let Some(n) = routing::loopback(arg(0)) {
                return routing::enter_loopback(&mut c, n);
            }
            if let Some(n) = netlabcraft_model::pppoe::dialer_number(arg(0)) {
                return pppoe::enter_dialer(&mut c, n);
            }
            if let Some(n) = netlabcraft_model::pppoe::template_number(arg(0)) {
                return pppoe::enter_template(&mut c, n);
            }
            if let Some(v) = vlan_iface(arg(0)) {
                let v = v?;
                if !c.d()?.switches_frames() {
                    return Err(
                        "% VLAN interfaces are for switches (and routers with a switch card); routers use subinterfaces (`interface g0/0.10`)".into(),
                    );
                }
                c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?;
                c.cli.mode = Mode::Svi(v);
                return Ok(String::new());
            }
            let r = c.iface_ref(arg(0))?;
            if let Some(n) = r.sub {
                c.dm()?.ports.get_mut(r.port).and_then(|p| p.subif_mut(n)).ok_or("% Too many subinterfaces on this port")?;
            }
            c.cli.mode = Mode::Iface(vec![r]);
            Ok(String::new())
        }
        Id::InterfaceRange => {
            let refs = c.iface_range(arg(0))?;
            c.cli.mode = Mode::Iface(refs);
            Ok(String::new())
        }
        Id::NoInterface => {
            if let Some(n) = netlabcraft_model::vpn::tunnel_number(arg(0)) {
                return vpn::delete_tunnel(&mut c, n);
            }
            if let Some(n) = routing::loopback(arg(0)) {
                return routing::delete_loopback(&mut c, n);
            }
            if let Some(n) = netlabcraft_model::pppoe::dialer_number(arg(0)) {
                return pppoe::delete_dialer(&mut c, n);
            }
            if let Some(n) = netlabcraft_model::pppoe::template_number(arg(0)) {
                return pppoe::delete_template(&mut c, n);
            }
            let r = c.iface_ref(arg(0))?;
            let n = r.sub.ok_or("% Only subinterfaces can be deleted")?;
            let p = c.dm()?.ports.get_mut(r.port).ok_or("% No such port")?;
            let before = p.subifs.len();
            p.subifs.retain(|s| s.number != n);
            if p.subifs.len() == before {
                return Err("% No such subinterface".into());
            }
            firewall::forget_subif(c.dm()?, r.port, n);
            Ok(String::new())
        }
        Id::IpRoute => c.ip_route(arg(0), arg(1), Some(arg(2)), true),
        Id::NoIpRoute => c.ip_route(arg(0), arg(1), args.get(2).map(String::as_str), false),
        Id::Vlan => {
            let set = VlanSet::parse_list(arg(0)).map_err(|e| format!("% {e}"))?;
            let ids: Vec<VlanId> = set.iter().collect();
            let d = c.dm()?;
            let missing = ids.iter().any(|v| !d.vlans.contains_key(v));
            if missing {
                vtp_may_edit(d, &ids)?;
            }
            let before = d.vlans.clone();
            for v in &ids {
                d.vlans.entry(*v).or_insert_with(|| Device::default_vlan_name(*v));
            }
            vtp_bump(d, &before);
            c.cli.mode = Mode::Vlan(ids);
            Ok(String::new())
        }
        Id::NoVlan => {
            let set = VlanSet::parse_list(arg(0)).map_err(|e| format!("% {e}"))?;
            if set.contains(VlanId::DEFAULT) {
                return Err("% VLAN 1 is the default VLAN and can't be deleted".into());
            }
            let d = c.dm()?;
            let ids: Vec<VlanId> = set.iter().collect();
            vtp_may_edit(d, &ids)?;
            let before = d.vlans.clone();
            for v in set.iter() {
                d.vlans.remove(&v);
            }
            vtp_bump(d, &before);
            Ok(String::new())
        }
        Id::Ipv6UnicastRouting | Id::NoIpv6UnicastRouting => {
            let d = c.dm()?;
            if d.kind == DeviceKind::Switch && !d.catalogue_model().multilayer() {
                return Err(format!("% A {} can't route; use a multilayer switch (Switch-ML-24)", d.catalogue_model().label));
            }
            d.ipv6_routing = spec.id == Id::Ipv6UnicastRouting;
            Ok(String::new())
        }
        Id::Ipv6Route | Id::NoIpv6Route => {
            let net: netlabcraft_core::Ipv6Net = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let net = net.network();
            let (words, tag) = routing::split_tag(args.get(1).map_or("", String::as_str))?;
            let (rest, distance) = routing::split_distance(&words)?;
            let via = if rest.is_empty() { None } else { Some(c.route6_via(&rest)?) };
            let d = c.dm()?;
            if spec.id == Id::NoIpv6Route {
                let before = d.routes6.len();
                d.routes6.retain(|r| r.net != net || via.as_ref().is_some_and(|(i, n)| (&r.iface, &r.next_hop) != (i, n)));
                return if d.routes6.len() == before { Err("% No such IPv6 route".into()) } else { Ok(String::new()) };
            }
            let (iface, next_hop) = via.ok_or("% Give a next hop, an interface, or both")?;
            let r = netlabcraft_model::StaticRoute6 { net, iface, next_hop, distance, tag };
            // One route per network and next hop: typing it again changes its distance or its tag.
            d.routes6.retain(|x| !(x.net == r.net && x.iface == r.iface && x.next_hop == r.next_hop));
            if !d.routes6.contains(&r) {
                if d.routes6.len() >= netlabcraft_model::MAX_ROUTES {
                    return Err("% Too many routes".into());
                }
                d.routes6.push(r);
                d.routes6.sort();
            }
            Ok(String::new())
        }
        Id::Ipv6Address | Id::Ipv6AddressEui => {
            let net: netlabcraft_core::Ipv6Net = arg(0).parse().map_err(|e| format!("% {e}"))?;
            if net.addr.is_multicast() || net.addr.is_unspecified() || net.addr.is_loopback() {
                return Err(format!("% {} can't be an interface address", net.addr));
            }
            if netlabcraft_core::Ipv6Net::is_link_local(net.addr) {
                return Err("% For a link-local address use `ipv6 address FE80::X link-local`".into());
            }
            if spec.id == Id::Ipv6AddressEui && net.prefix != 64 {
                return Err("% EUI-64 needs a /64 prefix".into());
            }
            let eui = spec.id == Id::Ipv6AddressEui;
            let mine = c.v6_names();
            let clash = netlabcraft_sim::v6::l3_ifaces6(c.d()?)
                .into_iter()
                .find(|i| !mine.contains(&i.name) && i.addresses.iter().any(|a| a.network() == net.network()));
            if let Some(i) = clash {
                return Err(format!("% {} overlaps with {}", net.network(), i.name));
            }
            c.each_v6(|v6, mac, name| {
                let a = if eui { netlabcraft_core::Ipv6Net::new(netlabcraft_core::eui64(net.addr, mac), 64) } else { net };
                if !v6.addresses.contains(&a) {
                    if v6.addresses.len() >= netlabcraft_model::MAX_IPV6_ADDRESSES {
                        return Err(format!("% {name} has {} IPv6 addresses already", netlabcraft_model::MAX_IPV6_ADDRESSES));
                    }
                    v6.addresses.push(a);
                }
                Ok(())
            })
        }
        Id::Ipv6AddressLinkLocal => {
            let a: std::net::Ipv6Addr = arg(0).parse().map_err(|_| format!("% `{}` is not an IPv6 address", arg(0)))?;
            if !netlabcraft_core::Ipv6Net::is_link_local(a) {
                return Err("% A link-local address is in FE80::/10".into());
            }
            c.each_v6(|v6, _, _| {
                v6.link_local = Some(a);
                Ok(())
            })
        }
        Id::NoIpv6Address => {
            let one = match args.first() {
                Some(a) => {
                    let first = a.split_whitespace().next().unwrap_or("");
                    Some(
                        first
                            .split('/')
                            .next()
                            .unwrap_or("")
                            .parse::<std::net::Ipv6Addr>()
                            .map_err(|_| format!("% `{first}` is not an IPv6 address"))?,
                    )
                }
                None => None,
            };
            c.each_v6(|v6, _, _| {
                match one {
                    Some(a) => {
                        v6.addresses.retain(|n| n.addr != a);
                        if v6.link_local == Some(a) {
                            v6.link_local = None;
                        }
                    }
                    None => {
                        v6.addresses.clear();
                        v6.link_local = None;
                    }
                }
                Ok(())
            })
        }
        Id::Ipv6Enable | Id::NoIpv6Enable => {
            let on = spec.id == Id::Ipv6Enable;
            c.each_v6(|v6, _, _| {
                v6.enabled = on;
                Ok(())
            })
        }
        Id::ShowIpv6IntBrief => Ok(render::ipv6_brief(c.t, c.d()?)),
        Id::ShowIpv6Route => {
            let d = c.d()?.clone();
            let full = render::ipv6_route(c.t, c.sim, &d);
            let which = arg(0).to_ascii_lowercase();
            if which.is_empty() {
                return Ok(full);
            }
            let codes: &[&str] = match () {
                _ if "connected".starts_with(&which) => &["C ", "L "],
                _ if "static".starts_with(&which) => &["S "],
                _ if "ospf".starts_with(&which) => &["O ", "OI ", "OE2"],
                _ if "eigrp".starts_with(&which) => &["D "],
                _ if "bgp".starts_with(&which) => &["B "],
                _ => return Err("% connected, static, ospf, eigrp or bgp".into()),
            };
            let mut lines = full.lines();
            let head: Vec<&str> = lines.by_ref().take_while(|l| l.starts_with("Codes") || l.starts_with("IPv6 forwarding")).collect();
            let body: Vec<&str> = full.lines().filter(|l| codes.iter().any(|c| l.starts_with(c))).collect();
            Ok(format!("{}\n{}", head.join("\n"), if body.is_empty() { "(no such routes)".to_string() } else { body.join("\n") }))
        }
        Id::ShowIpv6Neighbors => Ok(render::ipv6_neighbors(c.sim, c.d()?)),
        Id::IpRouting | Id::NoIpRouting => {
            let d = c.dm()?;
            if !d.catalogue_model().multilayer() {
                return Err(format!("% A {} can't route; use a multilayer switch (Switch-ML-24)", d.catalogue_model().label));
            }
            d.ip_routing = spec.id == Id::IpRouting;
            Ok(String::new())
        }
        Id::NoSwitchport | Id::SwitchportOn => {
            let routed = spec.id == Id::NoSwitchport;
            let ml = c.d()?.catalogue_model().multilayer();
            c.each_if(|p, _| {
                if routed && !ml {
                    return Err("% Only a multilayer switch has routed ports".into());
                }
                if routed && p.channel.is_some() {
                    return Err(format!("% {} is in an EtherChannel", p.name));
                }
                p.routed = routed;
                if !routed {
                    p.ip = None;
                }
                Ok(())
            })
        }
        Id::VtpModeCmd => {
            let mode = match arg(0).to_ascii_lowercase().as_str() {
                "server" => netlabcraft_model::VtpMode::Server,
                "client" => netlabcraft_model::VtpMode::Client,
                "transparent" => netlabcraft_model::VtpMode::Transparent,
                _ => return Err("% server, client or transparent".into()),
            };
            let d = c.dm()?;
            if mode != netlabcraft_model::VtpMode::Transparent && d.vlans.keys().any(|v| v.get() > netlabcraft_model::VTP_MAX_VLAN) {
                return Err("% Delete the VLANs above 1005 first: only a transparent switch can keep them".into());
            }
            // Leaving or entering transparent mode starts the database revision again.
            if (mode == netlabcraft_model::VtpMode::Transparent) != (d.vtp.mode == netlabcraft_model::VtpMode::Transparent) {
                d.vtp.revision = 0;
            }
            d.vtp.mode = mode;
            Ok(format!("This switch is now a VTP {}.", mode.name()))
        }
        Id::VtpDomain => {
            let name: String = arg(0).chars().take(32).collect();
            let d = c.dm()?;
            if d.vtp.domain != name {
                d.vtp.domain = name.clone();
                d.vtp.revision = 0;
            }
            Ok(format!("VTP domain set to {name}."))
        }
        Id::VtpPassword | Id::NoVtpPassword => {
            let pw = (spec.id == Id::VtpPassword).then(|| arg(0).chars().take(64).collect::<String>());
            c.dm()?.vtp.password = pw;
            Ok(String::new())
        }
        Id::VtpVersion => {
            let v: u8 = arg(0).parse().ok().filter(|v| (1..=2).contains(v)).ok_or("% Version 1 or 2")?;
            c.dm()?.vtp.version = v;
            Ok(String::new())
        }
        Id::ShowVtpStatus => Ok(render::vtp(c.d()?)),
        Id::ShowVtpPassword => Ok(match &c.d()?.vtp.password {
            Some(p) => format!("VTP password: {p}"),
            None => "No VTP password is set.".into(),
        }),
        Id::StandbyVersion | Id::NoStandbyVersion => {
            let v2 = match (spec.id, arg(0)) {
                (Id::NoStandbyVersion, _) | (_, "1") => false,
                (_, "2") => true,
                _ => return Err("% HSRP version 1 or 2".into()),
            };
            let names = c.mode_iface_names()?;
            let m = &mut c.dm()?.mgmt;
            m.hsrp_v2.retain(|n| !names.contains(n));
            if v2 {
                m.hsrp_v2.extend(names.into_iter().take(64));
            }
            Ok(String::new())
        }
        Id::StandbyTrack | Id::NoStandbyTrack => {
            let group: u8 = arg(0).parse().map_err(|_| "% The group is 0-255")?;
            let d = c.d()?;
            let idx = d.port_index(arg(1));
            let name = match idx.and_then(|i| d.ports.get(i)) {
                // A number is a tracked object (`track N …`), not an interface.
                _ if track::object_word(arg(1)).is_some() => arg(1).trim().to_string(),
                Some(p) => p.name.clone(),
                None if arg(1).to_ascii_lowercase().starts_with("vlan") && arg(1).get(4..).is_some_and(|n| n.parse::<u16>().is_ok()) => {
                    format!("Vlan{}", arg(1).get(4..).unwrap_or(""))
                }
                None => return Err(format!("% No interface {}", arg(1))),
            };
            let dec: u8 = if args.len() > 2 { arg(2).parse().ok().filter(|n| *n > 0).ok_or("% The decrement is 1-255")? } else { 10 };
            let add = spec.id == Id::StandbyTrack;
            let apply = |list: &mut Vec<netlabcraft_model::Standby>| -> Result<(), String> {
                if add && !list.iter().any(|s| s.group == group) {
                    if list.len() >= netlabcraft_model::MAX_STANDBY {
                        return Err("% Too many HSRP groups on this interface".into());
                    }
                    list.push(netlabcraft_model::Standby::new(group));
                }
                let Some(s) = list.iter_mut().find(|s| s.group == group) else { return Err(format!("% No HSRP group {group} here")) };
                s.track.retain(|(n, _)| *n != name);
                if add {
                    if s.track.len() >= netlabcraft_model::MAX_TRACK {
                        return Err(format!("% At most {} tracked interfaces", netlabcraft_model::MAX_TRACK));
                    }
                    s.track.push((name.clone(), dec));
                }
                Ok(())
            };
            if let Mode::Svi(v) = c.cli.mode {
                apply(&mut c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?.standby)?;
                return Ok(String::new());
            }
            c.each_if(|p, sub| match sub {
                Some(s) => apply(&mut s.standby),
                None => apply(&mut p.standby),
            })
        }
        Id::StandbyIp | Id::StandbyIpGroup0 | Id::StandbyPriority | Id::StandbyPreempt | Id::NoStandby => {
            let group: u8 = if spec.id == Id::StandbyIpGroup0 { 0 } else { arg(0).parse().map_err(|_| "% The group is 0-255")? };
            let ip = match spec.id {
                Id::StandbyIp => Some(parse_ip(arg(1)).map_err(|e| format!("% {e}"))?),
                Id::StandbyIpGroup0 => Some(parse_ip(arg(0)).map_err(|e| format!("% {e}"))?),
                _ => None,
            };
            let priority: Option<u8> =
                if spec.id == Id::StandbyPriority { Some(arg(1).parse().map_err(|_| "% The priority is 0-255")?) } else { None };
            let id = spec.id;
            let apply = |list: &mut Vec<netlabcraft_model::Standby>, net: Option<Ipv4Net>| -> Result<(), String> {
                if id == Id::NoStandby {
                    list.retain(|s| s.group != group);
                    return Ok(());
                }
                if let (Some(v), Some(n)) = (ip, net)
                    && !n.contains(v)
                {
                    return Err(format!("% {v} is not on {}", n.network()));
                }
                if !list.iter().any(|s| s.group == group) {
                    if list.len() >= netlabcraft_model::MAX_STANDBY {
                        return Err("% Too many HSRP groups on this interface".into());
                    }
                    list.push(netlabcraft_model::Standby::new(group));
                }
                if let Some(s) = list.iter_mut().find(|s| s.group == group) {
                    if ip.is_some() {
                        s.ip = ip;
                    }
                    if let Some(p) = priority {
                        s.priority = p;
                    }
                    if id == Id::StandbyPreempt {
                        s.preempt = true;
                    }
                }
                Ok(())
            };
            if let Mode::Svi(v) = c.cli.mode {
                let svi = c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?;
                let net = svi.ip;
                apply(&mut svi.standby, net)?;
                return Ok(String::new());
            }
            c.each_if(|p, sub| match sub {
                Some(s) => {
                    let net = s.ip;
                    apply(&mut s.standby, net)
                }
                None => {
                    let net = p.ip;
                    apply(&mut p.standby, net)
                }
            })
        }
        Id::PppAuthentication | Id::NoPppAuthentication | Id::PppPapSent => {
            let methods = if spec.id == Id::PppAuthentication {
                let mut list = Vec::new();
                for w in arg(0).split_whitespace() {
                    let m = match w.to_ascii_lowercase().as_str() {
                        "chap" => netlabcraft_model::PppAuth::Chap,
                        "pap" => netlabcraft_model::PppAuth::Pap,
                        _ => return Err(format!("% `{w}`: chap or pap")),
                    };
                    if !list.contains(&m) {
                        list.push(m);
                    }
                }
                if list.is_empty() {
                    return Err("% chap, pap, or both in the order to try".into());
                }
                list
            } else {
                Vec::new()
            };
            let pap = (spec.id == Id::PppPapSent).then(|| (arg(0).chars().take(64).collect::<String>(), arg(1).chars().take(64).collect::<String>()));
            let id = spec.id;
            c.each_if(|p, _| {
                if !netlabcraft_model::ifname::is_serial(&p.name) {
                    return Err(format!("% {} is not a serial interface", p.name));
                }
                if p.serial.encapsulation != netlabcraft_model::Encapsulation::Ppp {
                    return Err("% Set `encapsulation ppp` first".into());
                }
                match id {
                    Id::PppPapSent => p.serial.pap_sent = pap.clone(),
                    _ => p.serial.ppp_auth = methods.clone(),
                }
                Ok(())
            })
        }
        Id::IpOspfCost | Id::NoIpOspfCost | Id::IpOspfPriority | Id::NoIpOspfPriority => {
            let value: Option<u32> = match spec.id {
                Id::IpOspfCost => Some(arg(0).parse::<u32>().ok().filter(|c| (1..=65_535).contains(c)).ok_or("% The cost is 1-65535")?),
                Id::IpOspfPriority => Some(u32::from(arg(0).parse::<u8>().map_err(|_| "% The priority is 0-255")?)),
                _ => None,
            };
            let names: Vec<String> = match &c.cli.mode {
                Mode::Svi(v) => vec![format!("Vlan{v}")],
                Mode::Tunnel(n) => vec![format!("Tunnel{n}")],
                Mode::Loopback(n) => vec![format!("Loopback{n}")],
                Mode::Iface(ifs) => {
                    let d = c.d()?;
                    ifs.iter().filter_map(|r| d.ports.get(r.port).map(|p| r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name)))).collect()
                }
                _ => return Err("% Not in interface mode".into()),
            };
            let id = spec.id;
            let d = c.dm()?;
            for n in names {
                let e = d.ospf_if.entry(n.clone()).or_default();
                match id {
                    Id::IpOspfCost | Id::NoIpOspfCost => e.cost = value,
                    _ => e.priority = value.and_then(|v| u8::try_from(v).ok()),
                }
                if *e == netlabcraft_model::OspfIf::default() {
                    d.ospf_if.remove(&n);
                }
            }
            Ok(String::new())
        }
        Id::AutoCost => {
            let mbps: u32 = arg(0).parse().ok().filter(|v| (1..=4_294_967).contains(v)).ok_or("% 1-4294967 Mbit/s")?;
            c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?.reference_bw = Some(mbps);
            Ok("Make the reference bandwidth the same on every router.".into())
        }
        Id::AreaStub | Id::NoAreaStub => {
            let area: u32 = arg(0).parse().map_err(|_| "% Area number 1-4294967295")?;
            if area == 0 {
                return Err("% The backbone (area 0) can't be a stub area".into());
            }
            let no_summary = words.last().is_some_and(|w| w.starts_with("no-") && "no-summary".starts_with(*w));
            let o = c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?;
            if spec.id == Id::AreaStub && o.areas.get(&area).is_some_and(|a| a.nssa) {
                return Err(format!("% Area {area} is an NSSA: take that off first with `no area {area} nssa`"));
            }
            let a = o.areas.entry(area).or_default();
            match (spec.id == Id::AreaStub, no_summary) {
                (true, ns) => {
                    a.stub = true;
                    a.no_summary = ns;
                }
                // `no area N stub no-summary` keeps the stub area, with summaries.
                (false, true) => a.no_summary = false,
                (false, false) => {
                    a.stub = false;
                    a.no_summary = false;
                    a.default_cost = None;
                }
            }
            if a.is_default() {
                o.areas.remove(&area);
            }
            Ok(String::new())
        }
        Id::AreaRange | Id::NoAreaRange => {
            let area: u32 = arg(0).parse().map_err(|_| "% Area number 0-4294967295")?;
            let ip = |s: &str| parse_ip(s).map_err(|e| format!("% {e}"));
            let (addr, mask) = (ip(arg(1))?, ip(arg(2))?);
            let net = Ipv4Net::with_mask(addr, mask).map_err(|e| format!("% {e}"))?.network();
            let o = c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?;
            let a = o.areas.entry(area).or_default();
            a.ranges.retain(|r| *r != net);
            if spec.id == Id::AreaRange {
                if a.ranges.len() >= netlabcraft_model::MAX_AREA_RANGES {
                    return Err("% Too many ranges in this area".into());
                }
                a.ranges.push(net);
            }
            if a.is_default() {
                o.areas.remove(&area);
            }
            Ok(String::new())
        }
        Id::ShowIpOspfMaxage => routing::ospf_maxage(&mut c),
        Id::ShowIpOspf => {
            let st = c.sim.ospf_state(c.t);
            let now = c.sim.now_us();
            Ok(render::ospf_summary(c.d()?, &st, c.sim.state(c.dev), now))
        }
        Id::ShowIpOspfVirtualLinks => {
            let st = c.sim.ospf_state(c.t);
            Ok(render::ospf_virtual_links(c.t, c.d()?, &st))
        }
        Id::ShowIpOspfInterface => {
            let st = c.sim.ospf_state(c.t);
            Ok(render::ospf_interfaces(c.d()?, &st))
        }
        Id::ShowIpOspfInterfaceOne => {
            let st = c.sim.ospf_state(c.t);
            render::ospf_interface(c.d()?, &st, arg(0))
        }
        Id::NtpServer | Id::NoNtpServer => {
            let a = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let add = spec.id == Id::NtpServer;
            let d = c.dm()?;
            d.ntp_servers.retain(|x| *x != a);
            if add {
                if d.ntp_servers.len() >= 4 {
                    return Err("% At most 4 NTP servers".into());
                }
                d.ntp_servers.push(a);
            }
            if !add {
                return Ok(String::new());
            }
            // Ask at once, as a router does when the server is configured.
            Ok(match c.sim.ntp_sync(c.t, c.dev) {
                Some(s) => format!("Clock synchronised with {s}."),
                None => format!("{a} didn't answer yet; the clock will follow when it does."),
            })
        }
        Id::ShowNtp => {
            let d = c.d()?;
            let master = d.mgmt.ntp_master.map(|n| format!("This device serves NTP from its own clock (stratum {n})\n")).unwrap_or_default();
            if d.ntp_servers.is_empty() {
                if !master.is_empty() {
                    let (now, _) = c.sim.clock(c.dev);
                    return Ok(format!("{master}{}", crate::clock::show(now, true)));
                }
                return Ok("No NTP server is configured; the clock runs on its own.".into());
            }
            let synced = c.sim.state(c.dev).and_then(|s| s.ntp_synced);
            let (now, _) = c.sim.clock(c.dev);
            let mut s = master;
            s.push_str(&match synced {
                Some(x) => format!("Clock synchronised with {x}\n"),
                None => "Clock not synchronised\n".to_string(),
            });
            if d.mgmt.ntp_authenticate {
                s.push_str("Authentication on: only signed time with a trusted key counts\n");
            }
            for a in &d.ntp_servers {
                let key = d.mgmt.ntp_server_keys.iter().find(|(x, _)| x == a).map(|(_, k)| format!(", key {k}")).unwrap_or_default();
                s.push_str(&format!("  server {a}{key}{}\n", if synced == Some(*a) { "  (in use)" } else { "" }));
            }
            s.push_str(&crate::clock::show(now, true));
            Ok(s)
        }
        Id::LoggingHost | Id::NoLoggingHost => {
            let a = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let d = c.dm()?;
            d.log_hosts.retain(|x| *x != a);
            if spec.id == Id::LoggingHost {
                if d.log_hosts.len() >= 4 {
                    return Err("% At most 4 syslog servers".into());
                }
                d.log_hosts.push(a);
            }
            Ok(String::new())
        }
        // Without the server on the line, the copy asks for it (and for the file name).
        Id::CopyToTftp | Id::CopyFromTftp if arg(0).trim().is_empty() => {
            c.cli.copy_prompt = Some(CopyPrompt { command: line.trim().to_string(), upload: spec.id == Id::CopyToTftp, address: None });
            Ok(String::new())
        }
        Id::CopyToTftp | Id::CopyFromTftp => c.tftp_copy(spec.id == Id::CopyToTftp, line, arg(0)),
        Id::CopyToFtp | Id::CopyFromFtp => c.ftp_copy(spec.id == Id::CopyToFtp, line, arg(0)),
        Id::IpFtpUsername | Id::IpFtpPassword => {
            let v: String = arg(0).chars().take(64).collect();
            let d = c.dm()?;
            let (mut u, mut p) = d.ftp_login.clone().unwrap_or_default();
            if spec.id == Id::IpFtpUsername {
                u = v;
            } else {
                p = v;
            }
            d.ftp_login = Some((u, p));
            Ok(String::new())
        }
        Id::NoIpFtpLogin => {
            c.dm()?.ftp_login = None;
            Ok(String::new())
        }
        Id::StpMode => {
            let (rapid, mst) = match arg(0).to_ascii_lowercase().as_str() {
                "pvst" => (false, false),
                "rapid-pvst" => (true, false),
                // Multiple spanning tree is rapid too: ports use the rapid handshake.
                "mst" => (true, true),
                _ => return Err("% pvst, rapid-pvst or mst".into()),
            };
            let d = c.dm()?;
            d.rapid_stp = rapid;
            d.mst.on = mst;
            Ok(String::new())
        }
        Id::ShowStandby => {
            let roles = c.sim.hsrp_roles(c.t);
            Ok(render::standby(c.d()?, roles.get(&c.dev).map_or(&[][..], Vec::as_slice)))
        }
        Id::Do => {
            let saved = std::mem::replace(&mut c.cli.mode, Mode::Exec);
            let r = dispatch(c.t, c.sim, c.dev, c.cli, arg(0));
            c.cli.mode = saved;
            r
        }
        Id::IpAddress | Id::NoIpAddress | Id::Shutdown | Id::NoShutdown | Id::Description | Id::NoDescription
            if matches!(c.cli.mode, Mode::Loopback(_)) =>
        {
            routing::loopback_iface(&mut c, spec.id, arg(0), arg(1))
        }
        // ---- OSPF as the courses teach it (see exec/routing.rs) ----
        Id::IpOspfArea
        | Id::NoIpOspfArea
        | Id::IpOspfHello
        | Id::NoIpOspfHello
        | Id::IpOspfDead
        | Id::NoIpOspfDead
        | Id::IpOspfRetransmit
        | Id::NoIpOspfRetransmit
        | Id::IpOspfTransmitDelay
        | Id::NoIpOspfTransmitDelay
        | Id::IpOspfNetwork
        | Id::NoIpOspfNetwork
        | Id::IpOspfAuth
        | Id::NoIpOspfAuth
        | Id::IpOspfAuthKey
        | Id::NoIpOspfAuthKey
        | Id::IpOspfMd5Key
        | Id::IpOspfKeyChain
        | Id::NoIpOspfKeyChain
        | Id::NoIpOspfMd5Key => routing::ospf_if_command(&mut c, spec.id, &args),
        Id::AreaAuth | Id::NoAreaAuth => routing::ospf_area_auth(&mut c, spec.id == Id::AreaAuth, &args),
        Id::AreaNssa | Id::NoAreaNssa | Id::AreaDefaultCost | Id::NoAreaDefaultCost | Id::AreaVirtualLink | Id::NoAreaVirtualLink => {
            routing::ospf_area_type(&mut c, spec.id, &args)
        }
        Id::OspfRedistribute
        | Id::NoOspfRedistribute
        | Id::RipRedistribute
        | Id::NoRipRedistribute
        | Id::EigrpRedistribute
        | Id::NoEigrpRedistribute
        | Id::RipDefaultMetric
        | Id::NoRipDefaultMetric
        | Id::OspfDefaultMetric
        | Id::NoOspfDefaultMetric
        | Id::EigrpDefaultMetric
        | Id::NoEigrpDefaultMetric
        | Id::DistList
        | Id::NoDistList => redist::command(&mut c, spec.id, spec.path, &args),
        Id::ClearIpOspf => routing::clear_ospf(&mut c, arg(0)),
        Id::Ipv6AddressAutoconfig | Id::NoIpv6AddressAutoconfig | Id::Ipv6AddressDhcp | Id::NoIpv6AddressDhcp => {
            routing::ipv6_client(&mut c, spec.id, spec.path.len() == 4)
        }
        Id::ShowIpOspfDatabase => routing::ospf_database(&mut c, arg(0)),
        Id::ShowOspfNeighborDetail => routing::ospf_neighbor_detail(&mut c),
        // ---- site-to-site VPN: GRE tunnels and IPsec (see exec/vpn.rs) ----
        Id::IpAddress | Id::NoIpAddress | Id::Shutdown | Id::NoShutdown | Id::Description | Id::NoDescription
            if matches!(c.cli.mode, Mode::Tunnel(_)) =>
        {
            vpn::tunnel_iface(&mut c, spec.id, arg(0), arg(1))
        }
        Id::TunnelSource
        | Id::NoTunnelSource
        | Id::TunnelDestination
        | Id::NoTunnelDestination
        | Id::TunnelMode
        | Id::IsakmpPolicy
        | Id::NoIsakmpPolicy
        | Id::IsakmpEncryption
        | Id::IsakmpHash
        | Id::IsakmpAuthentication
        | Id::IsakmpGroup
        | Id::IsakmpLifetime
        | Id::IsakmpKey
        | Id::NoIsakmpKey
        | Id::TransformSet
        | Id::NoTransformSet
        | Id::TransformMode
        | Id::CryptoMap
        | Id::NoCryptoMap
        | Id::CryptoSetPeer
        | Id::NoCryptoSetPeer
        | Id::CryptoSetTransformSet
        | Id::NoCryptoSetTransformSet
        | Id::IpsecSaLifetime
        | Id::NoIpsecSaLifetime
        | Id::CryptoSetSaLifetime
        | Id::NoCryptoSetSaLifetime
        | Id::CryptoSetPfs
        | Id::NoCryptoSetPfs
        | Id::CryptoMatchAddress
        | Id::NoCryptoMatchAddress
        | Id::CryptoMapIf
        | Id::NoCryptoMapIf
        | Id::ShowCryptoIsakmpSa
        | Id::ShowCryptoIpsecSa
        | Id::IpsecProfile
        | Id::NoIpsecProfile
        | Id::TunnelProtection
        | Id::TunnelProtectionShared
        | Id::NoTunnelProtection
        | Id::ShowCryptoIpsecProfile
        | Id::CryptoKeyring
        | Id::NoCryptoKeyring
        | Id::KeyringKey
        | Id::NoKeyringKey
        | Id::IsakmpProfileEnter
        | Id::NoIsakmpProfile
        | Id::IsakmpProfileKeyring
        | Id::NoIsakmpProfileKeyring
        | Id::IsakmpProfileMatch
        | Id::NoIsakmpProfileMatch
        | Id::CryptoSetIsakmpProfile
        | Id::NoCryptoSetIsakmpProfile
        | Id::ShowCryptoIsakmpProfile
        | Id::ShowCryptoIsakmpPolicy
        | Id::ShowCryptoMap
        | Id::ShowCryptoSession
        | Id::IpLocalPool
        | Id::NoIpLocalPool
        | Id::ShowIpLocalPool
        | Id::ClientGroup
        | Id::NoClientGroup
        | Id::ClientGroupKey
        | Id::ClientGroupPool
        | Id::ClientGroupAcl
        | Id::ClientGroupDns
        | Id::ClientGroupDomain
        | Id::NoClientGroupAcl
        | Id::NoClientGroupDns
        | Id::NoClientGroupDomain
        | Id::CryptoDynamicMap
        | Id::NoCryptoDynamicMap
        | Id::CryptoReverseRoute
        | Id::NoCryptoReverseRoute
        | Id::CryptoMapDynamic
        | Id::CryptoMapClientAuth
        | Id::CryptoMapIsakmpAuthz
        | Id::CryptoMapClientAddress
        | Id::AaaLoginList
        | Id::AaaAuthzNetwork
        | Id::ClearCryptoSa => vpn::command(&mut c, spec.id, &args),
        Id::ZoneSecurity
        | Id::NoZoneSecurity
        | Id::ZoneDescription
        | Id::NoZoneDescription
        | Id::InspectClassMap
        | Id::NoInspectClassMap
        | Id::InspectMatchProtocol
        | Id::InspectMatchAcl
        | Id::InspectMatchClass
        | Id::NoInspectMatch
        | Id::InspectPolicyMap
        | Id::NoInspectPolicyMap
        | Id::InspectPolicyClass
        | Id::NoInspectPolicyClass
        | Id::InspectActionInspect
        | Id::InspectActionPass
        | Id::InspectActionPassLog
        | Id::InspectActionDrop
        | Id::InspectActionDropLog
        | Id::NoInspectAction
        | Id::ZonePairSecurity
        | Id::NoZonePairSecurity
        | Id::ZonePairServicePolicy
        | Id::NoZonePairServicePolicy
        | Id::ZoneMember
        | Id::NoZoneMember
        | Id::ShowZoneSecurity
        | Id::ShowZonePairSecurity
        | Id::ShowInspectSessions
        | Id::ShowInspectZonePair
        | Id::ShowInspectClassMaps
        | Id::ShowInspectPolicyMaps
        | Id::ClearInspectSessions
        | Id::IpInspectName
        | Id::NoIpInspectName
        | Id::IpInspectIf
        | Id::NoIpInspectIf
        | Id::ShowIpInspectSessions
        | Id::ShowIpInspectAll
        | Id::IpMtu
        | Id::NoIpMtu
        | Id::TcpAdjustMss
        | Id::NoTcpAdjustMss => security::command(&mut c, spec.id, &args),
        Id::Ikev2Proposal
        | Id::NoIkev2Proposal
        | Id::Ikev2Policy
        | Id::NoIkev2Policy
        | Id::Ikev2Keyring
        | Id::NoIkev2Keyring
        | Id::Ikev2Profile
        | Id::NoIkev2Profile
        | Id::Ikev2Encryption
        | Id::Ikev2Integrity
        | Id::Ikev2Group
        | Id::Ikev2PolicyProposal
        | Id::Ikev2PolicyMatchLocal
        | Id::Ikev2Peer
        | Id::NoIkev2Peer
        | Id::Ikev2PeerAddress
        | Id::Ikev2PeerKey
        | Id::Ikev2MatchRemote
        | Id::Ikev2IdentityLocal
        | Id::Ikev2AuthLocal
        | Id::Ikev2AuthRemote
        | Id::Ikev2ProfilePki
        | Id::Ikev2ProfileKeyring
        | Id::Ikev2ProfileLifetime
        | Id::NoIkev2ProfileLifetime
        | Id::CryptoSetIkev2Profile
        | Id::NoCryptoSetIkev2Profile
        | Id::ShowCryptoIkev2Sa
        | Id::ShowCryptoIkev2Proposal
        | Id::ShowCryptoIkev2Profile => ikev2::command(&mut c, spec.id, &args),
        Id::AaaAuthzExec
        | Id::NoAaaAuthzExec
        | Id::AaaAuthzCommands
        | Id::NoAaaAuthzCommands
        | Id::AaaAcctExec
        | Id::NoAaaAcctExec
        | Id::AaaAcctCommands
        | Id::NoAaaAcctCommands
        | Id::AaaAcctConnection
        | Id::NoAaaAcctConnection
        | Id::Privilege
        | Id::NoPrivilege
        | Id::EnableSecretLevel
        | Id::NoEnableSecretLevel
        | Id::ShowAaa
        | Id::ShowAaaAuthorization
        | Id::ShowAaaAccounting => aaa::command(&mut c, spec.id, &args),
        Id::ShowDot1x | Id::ShowDot1xAll | Id::ShowDot1xInterface | Id::Dot1xReauth | Id::ShowAuthSessions | Id::ShowAuthSessionsInterface => {
            dot1x::command(&mut c, spec.id, &args)
        }
        Id::IgmpSnooping
        | Id::NoIgmpSnooping
        | Id::IgmpSnoopingVlan
        | Id::NoIgmpSnoopingVlan
        | Id::IgmpQuerier
        | Id::NoIgmpQuerier
        | Id::IgmpQuerierAddress
        | Id::NoIgmpQuerierAddress
        | Id::ShowIgmpSnooping
        | Id::ShowIgmpGroups
        | Id::ShowIgmpMrouter
        | Id::ShowIgmpQuerier
        | Id::ClearIgmpSnooping => igmp::command(&mut c, spec.id, &args),
        Id::McRouting
        | Id::NoMcRouting
        | Id::McRpAddress
        | Id::NoMcRpAddress
        | Id::McPimSparse
        | Id::McPimDense
        | Id::McPimSparseDense
        | Id::NoMcPim
        | Id::McDrPriority
        | Id::NoMcDrPriority
        | Id::McJoinGroup
        | Id::NoMcJoinGroup
        | Id::ClearMroute
        | Id::ShowMroute
        | Id::ShowMrouteCount
        | Id::ShowMrouteSummary
        | Id::ShowMrouteGroup
        | Id::ShowPimNeighbor
        | Id::ShowPimInterface
        | Id::ShowPimRp
        | Id::ShowRouterIgmpGroups
        | Id::ShowRouterIgmpInterface
        | Id::McTtlThreshold
        | Id::NoMcTtlThreshold
        | Id::McRpAddressOverride
        | Id::McBsrCandidate
        | Id::NoMcBsrCandidate
        | Id::McRpCandidate
        | Id::NoMcRpCandidate
        | Id::McSsmDefault
        | Id::McSsmRange
        | Id::NoMcSsm
        | Id::McSptThreshold
        | Id::NoMcSptThreshold
        | Id::ShowPimBsr
        | Id::ShowRpf => pim::command(&mut c, spec.id, &args),
        Id::IpSgOn | Id::IpSgPortSecurity | Id::IpSgOff | Id::IpSgBinding | Id::IpSgNoBinding | Id::IpSgShowVerify | Id::IpSgShowBinding => {
            srcguard::command(&mut c, spec.id, &args)
        }
        Id::KeyChain
        | Id::NoKeyChain
        | Id::KeyChainKey
        | Id::NoKeyChainKey
        | Id::KeyString
        | Id::NoKeyString
        | Id::AcceptLifetime
        | Id::SendLifetime
        | Id::NoAcceptLifetime
        | Id::NoSendLifetime
        | Id::ShowKeyChain => keychain::command(&mut c, spec.id, &args),
        Id::MstConfiguration
        | Id::NoMstConfiguration
        | Id::MstName
        | Id::MstRevision
        | Id::MstInstanceVlan
        | Id::NoMstInstance
        | Id::MstPriority
        | Id::NoMstPriority
        | Id::MstRoot
        | Id::MstCost
        | Id::NoMstCost
        | Id::MstPortPriority
        | Id::NoMstPortPriority
        | Id::ShowMst
        | Id::ShowMstConfig
        | Id::ShowMstInstance => mst::command(&mut c, spec.id, &args),
        Id::IpVrf
        | Id::NoIpVrf
        | Id::VrfRd
        | Id::NoVrfRd
        | Id::VrfRouteTarget
        | Id::NoVrfRouteTarget
        | Id::VrfDescription
        | Id::IpVrfForwarding
        | Id::NoIpVrfForwarding
        | Id::IpRouteVrf
        | Id::NoIpRouteVrf
        | Id::ShowIpRouteVrf
        | Id::ShowIpVrf
        | Id::ShowIpVrfDetail
        | Id::ShowIpVrfInterfaces
        | Id::ShowIpArpVrf
        | Id::PingVrf
        | Id::PingVrfRepeat
        | Id::RouterOspfVrf
        | Id::NoRouterOspfVrf
        | Id::ShowIpBgpVrf
        | Id::ShowIpBgpVrfSummary
        | Id::ShowOspfNeighborVrf
        | Id::BgpAddressFamilyVrf
        | Id::RipAddressFamilyVrf
        | Id::EigrpAddressFamilyVrf
        | Id::EigrpAddressFamilyVrfAs
        | Id::DhcpVrf
        | Id::NoDhcpVrf => vrf::command(&mut c, spec.id, &args),
        Id::BbaGroup
        | Id::NoBbaGroup
        | Id::BbaTemplate
        | Id::NoBbaTemplate
        | Id::VtIpAddress
        | Id::VtNoIpAddress
        | Id::VtIpUnnumbered
        | Id::VtNoIpUnnumbered
        | Id::VtPeerPool
        | Id::VtNoPeerPool
        | Id::VtPppAuth
        | Id::VtNoPppAuth
        | Id::VtMtu
        | Id::VtNoMtu
        | Id::VtDescription
        | Id::VtNoDescription
        | Id::DlEncapsulation
        | Id::DlNoEncapsulation
        | Id::DlIpNegotiated
        | Id::DlNoIpAddress
        | Id::DlChapHostname
        | Id::DlNoChapHostname
        | Id::DlChapPassword
        | Id::DlNoChapPassword
        | Id::DlPapSent
        | Id::DlNoPapSent
        | Id::DlPool
        | Id::DlNoPool
        | Id::DlMtu
        | Id::DlNoMtu
        | Id::DlDescription
        | Id::DlNoDescription
        | Id::DlShutdown
        | Id::DlNoShutdown
        | Id::PppoeEnable
        | Id::NoPppoeEnable
        | Id::ModemInout
        | Id::NoModemInout
        | Id::PppoeClientDial
        | Id::NoPppoeClientDial
        | Id::ShowPppoeSession
        | Id::ShowPppoeSummary
        | Id::ClearPppoeAll => pppoe::command(&mut c, spec.id, &args),
        Id::CryptoKey
        | Id::CryptoKeyZeroize
        | Id::ShowCryptoKeyMypubkey
        | Id::CryptoPkiTrustpoint
        | Id::NoCryptoPkiTrustpoint
        | Id::CryptoPkiEnroll
        | Id::CryptoPkiAuthenticate
        | Id::CryptoPkiServer
        | Id::NoCryptoPkiServer
        | Id::CryptoPkiImportCertificate
        | Id::CryptoPkiImportCrl
        | Id::CryptoPkiCrlRequest
        | Id::CryptoPkiServerRequest
        | Id::CryptoPkiServerGrantRequest
        | Id::CryptoPkiServerReject
        | Id::CryptoPkiServerRevoke
        | Id::PkiEnrollment
        | Id::PkiSubjectName
        | Id::PkiRsakeypair
        | Id::PkiRevocationCheck
        | Id::PkiFqdn
        | Id::PkiIpAddress
        | Id::PkiServerIssuer
        | Id::PkiServerGrant
        | Id::PkiServerNoGrant
        | Id::PkiServerLifetime
        | Id::PkiServerLifetimeCrl
        | Id::PkiServerShutdown
        | Id::NoPkiServerShutdown
        | Id::ShowCryptoPkiTrustpoints
        | Id::ShowCryptoPkiCertificates
        | Id::ShowCryptoPkiServer
        | Id::ShowCryptoPkiCrls => pki::command(&mut c, spec.id, &args),
        Id::ClassMap
        | Id::NoClassMap
        | Id::PolicyMap
        | Id::NoPolicyMap
        | Id::QosMatchDscp
        | Id::QosMatchPrecedence
        | Id::QosMatchAccessGroup
        | Id::QosMatchAccessGroupName
        | Id::QosMatchProtocol
        | Id::QosMatchAny
        | Id::NoQosMatch
        | Id::PolicyClass
        | Id::NoPolicyClass
        | Id::QosSetDscp
        | Id::QosSetPrecedence
        | Id::NoQosSet
        | Id::QosPriority
        | Id::QosPriorityPercent
        | Id::NoQosPriority
        | Id::QosBandwidth
        | Id::QosBandwidthPercent
        | Id::NoQosBandwidth
        | Id::QosPolice
        | Id::NoQosPolice
        | Id::QosShape
        | Id::NoQosShape
        | Id::ServicePolicy
        | Id::NoServicePolicy
        | Id::ShowClassMap
        | Id::ShowPolicyMap
        | Id::ShowPolicyMapInterface => qos::command(&mut c, spec.id, &args),
        Id::L2Snooping
        | Id::L2NoSnooping
        | Id::L2SnoopingVlan
        | Id::L2NoSnoopingVlan
        | Id::L2SnoopingOpt82
        | Id::L2NoSnoopingOpt82
        | Id::L2SnoopingTrust
        | Id::L2NoSnoopingTrust
        | Id::L2SnoopingRate
        | Id::L2NoSnoopingRate
        | Id::L2ShowSnooping
        | Id::L2ShowSnoopingBinding
        | Id::L2ClearSnoopingBinding
        | Id::L2DaiVlan
        | Id::L2NoDaiVlan
        | Id::L2DaiValidate
        | Id::L2NoDaiValidate
        | Id::L2DaiTrust
        | Id::L2NoDaiTrust
        | Id::L2DaiRate
        | Id::L2NoDaiRate
        | Id::L2ShowDai
        | Id::L2PortfastDefault
        | Id::L2NoPortfastDefault
        | Id::L2BpduguardDefault
        | Id::L2NoBpduguardDefault
        | Id::L2Bpduguard
        | Id::L2NoBpduguard
        | Id::L2Guard
        | Id::L2NoGuard
        | Id::L2LinkType
        | Id::L2NoLinkType
        | Id::L2RecoveryCause
        | Id::L2NoRecoveryCause
        | Id::L2RecoveryInterval
        | Id::L2NoRecoveryInterval
        | Id::L2ShowErrDisabled
        | Id::L2ShowRecovery
        | Id::L2DetectCause
        | Id::L2NoDetectCause
        | Id::L2ShowErrDetect
        | Id::L2PsecAgingTime
        | Id::L2NoPsecAgingTime
        | Id::L2PsecAgingType
        | Id::L2NoPsecAgingType
        | Id::L2StpCost
        | Id::L2NoStpCost
        | Id::L2StpVlanCost
        | Id::L2NoStpVlanCost
        | Id::L2StpPortPriority
        | Id::L2NoStpPortPriority
        | Id::L2StpVlanPortPriority
        | Id::L2NoStpVlanPortPriority
        | Id::L2ShowStpSummary
        | Id::L2ShowStpDetail
        | Id::L2ShowStpBrief
        | Id::L2ShowStpDetailAll
        | Id::L2ShowStpInterface
        | Id::L2ShowStpSummaryTotals
        | Id::L2ShowStpVlanBrief
        | Id::L2LoadBalance
        | Id::L2NoLoadBalance
        | Id::L2ShowLoadBalance
        | Id::L2ShowPortChannel
        | Id::L2LacpPriority
        | Id::L2NoLacpPriority
        | Id::L2ShowLacpNeighbor
        | Id::L2ShowVlanId
        | Id::L2ShowVlanSummary
        | Id::L2ShowDtp
        | Id::L2ShowCounters
        | Id::L2ShowCountersErrors
        | Id::L2ClearStpCounters
        | Id::L2TrunkEncap
        | Id::L2NoTrunkEncap
        | Id::L2SdmPrefer
        | Id::L2NoSdmPrefer
        | Id::L2ShowSdm
        | Id::L2MlsQos
        | Id::L2NoMlsQos
        | Id::L2MlsTrust
        | Id::L2NoMlsTrust
        | Id::L2ShowMlsQos
        | Id::L2ShowMlsQosIf
        | Id::L2LoopguardDefault
        | Id::L2NoLoopguardDefault
        | Id::L2Bpdufilter
        | Id::L2NoBpdufilter
        | Id::L2ShowStpInconsistent
        | Id::L2RelayTrustAll
        | Id::L2NoRelayTrustAll
        | Id::L2RelayTrusted
        | Id::StormLevel
        | Id::NoStormLevel
        | Id::StormAction
        | Id::NoStormAction
        | Id::ShowStormControl
        | Id::UdldGlobal
        | Id::NoUdldGlobal
        | Id::UdldMessageTime
        | Id::UdldReset
        | Id::UdldPort
        | Id::UdldPortAggressive
        | Id::NoUdldPort
        | Id::ShowUdld
        | Id::L2NoRelayTrusted => l2sec::command(&mut c, spec.id, &args),
        Id::MonitorSource
        | Id::MonitorSourceVlan
        | Id::MonitorDestination
        | Id::NoMonitorSession
        | Id::NoMonitorSource
        | Id::NoMonitorSourceVlan
        | Id::NoMonitorDestination
        | Id::ShowMonitor
        | Id::ShowMonitorSession => span::command(&mut c, spec.id, &args),
        Id::FwNameif
        | Id::FwNoNameif
        | Id::FwSecurityLevel
        | Id::FwNoSecurityLevel
        | Id::FwRoute
        | Id::FwNoRoute
        | Id::FwAccessList
        | Id::FwNoAccessList
        | Id::FwNoAccessListEntry
        | Id::FwAccessGroup
        | Id::FwNoAccessGroup
        | Id::FwObjectNetwork
        | Id::FwNoObjectNetwork
        | Id::FwObjHost
        | Id::FwObjSubnet
        | Id::FwObjNat
        | Id::FwObjNoNat
        | Id::FwSameSecurity
        | Id::FwNoSameSecurity
        | Id::FwDhcpdAddress
        | Id::FwNoDhcpdAddress
        | Id::FwDhcpdEnable
        | Id::FwNoDhcpdEnable
        | Id::FwDhcpdDns
        | Id::FwNoDhcpdDns
        | Id::FwTimeout
        | Id::FwShowNat
        | Id::FwShowXlate
        | Id::FwShowConn
        | Id::FwShowAccessList
        | Id::FwShowIntIpBrief
        | Id::FwShowRoute
        | Id::FwShowNameif
        | Id::FwShowDhcpdBinding
        | Id::FwShowObjects
        | Id::FwClearConn
        | Id::FwClearXlate
        | Id::FwClearAclCounters
        | Id::FwObjectGroup
        | Id::FwNoObjectGroup
        | Id::FwGrpMember
        | Id::FwGrpNoMember
        | Id::FwAclRemark
        | Id::FwNoAclRemark
        | Id::FwIcmp
        | Id::FwNoIcmp
        | Id::FwTwiceNat
        | Id::FwNoTwiceNat
        | Id::FwShowNatDetail
        | Id::FwShowObjectGroup
        | Id::FwClassMap
        | Id::FwNoClassMap
        | Id::FwClassMatch
        | Id::FwNoClassMatch
        | Id::FwPolicyMap
        | Id::FwNoPolicyMap
        | Id::FwPolicyClass
        | Id::FwNoPolicyClass
        | Id::FwPolicyAction
        | Id::FwNoPolicyAction
        | Id::FwServicePolicy
        | Id::FwNoServicePolicy
        | Id::FwShowServicePolicy => firewall::command(&mut c, spec.id, &args, line),
        Id::VoiceMaxEphones
        | Id::VoiceMaxDn
        | Id::VoiceSourceAddress
        | Id::VoiceNoSourceAddress
        | Id::VoiceAutoAssign
        | Id::VoiceNoAutoAssign
        | Id::VoiceNumber
        | Id::VoiceNoNumber
        | Id::VoiceMacAddress
        | Id::VoiceButton
        | Id::VoiceNoButton
            if families::voice_register_mode(&c.cli.mode) =>
        {
            families::command(&mut c, spec.id, &args)
        }
        Id::VoiceRegGlobal
        | Id::VoiceNoRegGlobal
        | Id::VoiceRegDn
        | Id::VoiceNoRegDn
        | Id::VoiceRegPool
        | Id::VoiceNoRegPool
        | Id::VoiceRegMode
        | Id::VoiceRegSource
        | Id::VoiceRegMaxPool
        | Id::VoiceRegIdMac
        | Id::VoiceRegNumberDn
        | Id::ShowVoiceRegister => families::command(&mut c, spec.id, &args),
        Id::SrCosDscpMap
        | Id::SrNoCosDscpMap
        | Id::SrMlsQosCos
        | Id::SrNoMlsQosCos
        | Id::SrPriorityExtend
        | Id::SrNoPriorityExtend
        | Id::SrShowMlsQosMaps
        | Id::SrIpSummaryEigrp
        | Id::SrNoIpSummaryEigrp
        | Id::SrIpv6SummaryEigrp
        | Id::SrNoIpv6SummaryEigrp
        | Id::SrRipTimers
        | Id::SrNoRipTimers
        | Id::SrIpv6RouterRip
        | Id::SrNoIpv6RouterRip
        | Id::SrIpv6RipEnable
        | Id::SrNoIpv6RipEnable
        | Id::SrShowIpv6Rip
        | Id::SrShowIpv6RipDatabase
        | Id::SrVtpPruning
        | Id::SrNoVtpPruning
        | Id::SrTrunkPruning
        | Id::SrNoTrunkPruning => swroute::command(&mut c, spec.id, &args),
        Id::VoiceTelephonyService
        | Id::VoiceNoTelephonyService
        | Id::VoiceMaxEphones
        | Id::VoiceMaxDn
        | Id::VoiceSourceAddress
        | Id::VoiceNoSourceAddress
        | Id::VoiceAutoAssign
        | Id::VoiceNoAutoAssign
        | Id::VoiceEphoneDn
        | Id::VoiceNoEphoneDn
        | Id::VoiceNumber
        | Id::VoiceNoNumber
        | Id::VoiceEphone
        | Id::VoiceNoEphone
        | Id::VoiceMacAddress
        | Id::VoiceButton
        | Id::VoiceNoButton
        | Id::VoiceDhcpOption150
        | Id::VoiceNoDhcpOption150
        | Id::SwVoiceVlan
        | Id::NoSwVoiceVlan
        | Id::ShowEphone
        | Id::ShowEphoneDn
        | Id::ShowTelephony => voice::command(&mut c, spec.id, &args),
        Id::IpHttpServer
        | Id::NoIpHttpServer
        | Id::IpHttpSecureServer
        | Id::NoIpHttpSecureServer
        | Id::IpHttpSecureTrustpoint
        | Id::NoIpHttpSecureTrustpoint
        | Id::IpHttpAuthLocal
        | Id::NoIpHttpAuthLocal
        | Id::Restconf
        | Id::NoRestconf
        | Id::NetconfYang
        | Id::NoNetconfYang
        | Id::ShowIpHttpServerStatus
        | Id::ShowNetconfYang => automation::command(&mut c, spec.id, &args),
        Id::PowerInline | Id::ShowPowerInline => families::command(&mut c, spec.id, &args),
        Id::CellularPool | Id::NoCellularPool | Id::CellularApn | Id::NoCellularApn | Id::CellularPlan | Id::ShowCellular => {
            cellular::command(&mut c, spec.id, &args)
        }
        Id::WlanAdd | Id::NoWlan | Id::CapwapController | Id::NoCapwapController | Id::ShowWlan | Id::ShowCapwap => {
            wlan::command(&mut c, spec.id, &args)
        }
        Id::IpAddress | Id::NoIpAddress | Id::Shutdown | Id::NoShutdown | Id::Description | Id::NoDescription
            if matches!(c.cli.mode, Mode::Svi(_)) =>
        {
            let Mode::Svi(v) = c.cli.mode else { return Err("% Not in a VLAN interface".into()) };
            let ip = if spec.id == Id::IpAddress {
                let net = Ipv4Net::with_mask(parse_ip(arg(0)).map_err(|e| format!("% {e}"))?, parse_ip(arg(1)).map_err(|e| format!("% {e}"))?)
                    .map_err(|e| format!("% {e}"))?;
                if net.is_network_or_broadcast() {
                    return Err(format!("% {} is the network or broadcast address of {}", net.addr, net.network()));
                }
                Some(net)
            } else {
                None
            };
            let text: String = arg(0).chars().take(MAX_DESCRIPTION).collect();
            let svi = c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?;
            match spec.id {
                Id::IpAddress => svi.ip = ip,
                Id::NoIpAddress => svi.ip = None,
                Id::Shutdown => svi.shutdown = true,
                Id::NoShutdown => svi.shutdown = false,
                Id::Description => svi.description = text,
                _ => svi.description.clear(),
            }
            Ok(match spec.id {
                Id::NoShutdown => format!("Vlan{v} is now enabled"),
                Id::Shutdown => format!("Vlan{v} is now administratively down"),
                _ => String::new(),
            })
        }
        Id::AccessList => {
            let name = arg(0).to_string();
            let extended = acl::numbered_kind(&name).ok_or("% Numbered lists are 1-99 (standard) or 100-199 (extended)")?;
            let words: Vec<&str> = arg(1).split_whitespace().collect();
            if words.first().is_some_and(|w| w.eq_ignore_ascii_case("remark")) {
                let text = words.get(1..).map(|w| w.join(" ")).unwrap_or_default();
                return c.acl_remark(&name, extended, &text, true);
            }
            let entry = parse_acl_entry(&words, extended)?;
            c.acl_add(&name, extended, entry)
        }
        Id::AclRemark | Id::NoAclRemark => {
            let Mode::Acl(name) = c.cli.mode.clone() else { return Err("% Not in access-list mode".into()) };
            let extended = c.d()?.acls.iter().find(|a| a.name == name).is_some_and(|a| a.extended);
            c.acl_remark(&name, extended, arg(0), spec.id == Id::AclRemark)
        }
        Id::NoAccessListRemark => {
            let extended = acl::numbered_kind(arg(0)).ok_or("% Numbered lists are 1-99 (standard) or 100-199 (extended)")?;
            c.acl_remark(arg(0), extended, arg(1), false)
        }
        Id::AclSeqLine => {
            let Mode::Acl(name) = c.cli.mode.clone() else { return Err("% Not in access-list mode".into()) };
            let seq = parse_seq(arg(0))?;
            let extended = c.d()?.acls.iter().find(|a| a.name == name).is_some_and(|a| a.extended);
            let words: Vec<&str> = arg(1).split_whitespace().collect();
            let entry = acl::AclEntry { seq, ..parse_acl_entry(&words, extended)? };
            c.acl_add(&name, extended, entry)
        }
        Id::AclResequence => {
            let (start, step) = (parse_seq(arg(1))?, parse_seq(arg(2))?);
            let list = c.dm()?.acls.iter_mut().find(|a| a.name == arg(0)).ok_or_else(|| format!("% No access list {}", arg(0)))?;
            let before: Vec<u32> = (0..list.entries.len()).map(|i| list.seq_of(i)).collect();
            list.resequence(start, step);
            // Counters move with their lines to the new numbers.
            let moves: Vec<(u32, u32)> = before.into_iter().zip(list.entries.iter().map(|e| e.seq)).collect();
            c.sim.remap_acl_hits(c.dev, arg(0), &moves);
            Ok(String::new())
        }
        Id::NoAccessList => {
            let d = c.dm()?;
            let before = d.acls.len();
            d.acls.retain(|a| a.name != arg(0));
            if d.acls.len() == before {
                return Err(format!("% No access list {}", arg(0)));
            }
            // A list written again under the same name starts counting from zero.
            c.sim.clear_acl_hits(c.dev, Some(arg(0)));
            Ok(String::new())
        }
        Id::IpAccessListStandard | Id::IpAccessListExtended => {
            let name: String = arg(0).chars().take(32).collect();
            let extended = spec.id == Id::IpAccessListExtended;
            let d = c.dm()?;
            match d.acls.iter().find(|a| a.name == name) {
                Some(a) if a.extended != extended => {
                    return Err(format!("% {name} is a{} list", if a.extended { "n extended" } else { " standard" }));
                }
                Some(_) => {}
                None => {
                    if d.acls.len() >= acl::MAX_ACLS {
                        return Err(format!("% At most {} access lists", acl::MAX_ACLS));
                    }
                    d.acls.push(acl::Acl::new(name.clone(), extended));
                }
            }
            c.cli.mode = Mode::Acl(name);
            Ok(String::new())
        }
        Id::NoIpAccessList => {
            let d = c.dm()?;
            let before = d.acls.len();
            d.acls.retain(|a| a.name != arg(1));
            if d.acls.len() == before {
                return Err(format!("% No access list {}", arg(1)));
            }
            c.sim.clear_acl_hits(c.dev, Some(arg(1)));
            Ok(String::new())
        }
        Id::AclEntryLine | Id::NoAclEntryLine => {
            let Mode::Acl(name) = c.cli.mode.clone() else { return Err("% Not in access-list mode".into()) };
            let extended = c.d()?.acls.iter().find(|a| a.name == name).is_some_and(|a| a.extended);
            let words: Vec<&str> = line.split_whitespace().skip(usize::from(spec.id == Id::NoAclEntryLine)).collect();
            if let [w] = words.as_slice()
                && spec.id == Id::NoAclEntryLine
                && is_number(w)
            {
                let seq = parse_seq(w)?;
                let list = c.dm()?.acls.iter_mut().find(|a| a.name == name).ok_or("% The list was deleted")?;
                if !list.remove_seq(seq) {
                    return Err(format!("% {name} has no line {seq}"));
                }
                c.sim.forget_acl_hit(c.dev, &name, seq);
                return Ok(String::new());
            }
            let entry = parse_acl_entry(&words, extended)?;
            if spec.id == Id::AclEntryLine {
                c.acl_add(&name, extended, entry)
            } else {
                let list = c.dm()?.acls.iter_mut().find(|a| a.name == name).ok_or("% The list was deleted")?;
                let before = list.entries.len();
                list.number_lines();
                let gone: Vec<u32> = list.entries.iter().filter(|e| e.same_rule(&entry)).map(|e| e.seq).collect();
                list.entries.retain(|e| !e.same_rule(&entry));
                if list.entries.len() == before {
                    return Err("% No such line".into());
                }
                for seq in gone {
                    c.sim.forget_acl_hit(c.dev, &name, seq);
                }
                Ok(String::new())
            }
        }
        Id::AccessGroup | Id::NoAccessGroup => {
            let inbound = match arg(1).to_ascii_lowercase().as_str() {
                "in" => true,
                "out" => false,
                _ => return Err("% `in` or `out`".into()),
            };
            let name = arg(0).to_string();
            let add = spec.id == Id::AccessGroup;
            let set = |g: &mut netlabcraft_model::AccessGroups| {
                let slot = if inbound { &mut g.inbound } else { &mut g.outbound };
                if add {
                    *slot = Some(name.clone());
                } else if slot.as_deref() == Some(name.as_str()) {
                    *slot = None;
                }
            };
            if let Mode::Svi(v) = c.cli.mode {
                set(&mut c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?.access);
                let exists = c.d()?.acls.iter().any(|a| a.name == name);
                return Ok(if add && !exists {
                    format!("Access list {name} doesn't exist yet: until it does, everything passes.")
                } else {
                    String::new()
                });
            }
            c.each_if(|p, sub| {
                let g = match sub {
                    Some(s) => &mut s.access,
                    None => &mut p.access,
                };
                let slot = if inbound { &mut g.inbound } else { &mut g.outbound };
                if add {
                    *slot = Some(name.clone());
                } else if slot.as_deref() == Some(name.as_str()) {
                    *slot = None;
                }
                Ok(())
            })?;
            let exists = c.d()?.acls.iter().any(|a| a.name == name);
            Ok(if add && !exists { format!("Access list {name} doesn't exist yet: until it does, everything passes.") } else { String::new() })
        }
        Id::ShowAccessLists => {
            let d = c.d()?;
            match args.first() {
                Some(name) if !d.acls.iter().any(|a| a.name.eq_ignore_ascii_case(name)) => Err(format!("% No access list {name}")),
                only => Ok(render::access_lists(c.sim, d, only.map(String::as_str))),
            }
        }
        Id::ClearAclCounters => {
            let name = arg(0).trim();
            if name.is_empty() {
                c.sim.clear_acl_hits(c.dev, None);
            } else if c.d()?.acls.iter().any(|a| a.name == name) {
                c.sim.clear_acl_hits(c.dev, Some(name));
            } else {
                return Err(format!("% No access list {name}"));
            }
            Ok(String::new())
        }
        Id::Username => {
            let name: String = arg(0).chars().take(32).collect();
            let words: Vec<&str> = arg(1).split_whitespace().collect();
            // `username NAME privilege 15 secret …`: the level comes first.
            let (privilege, words) = match words.as_slice() {
                [p, n, rest @ ..] if p.eq_ignore_ascii_case("privilege") => {
                    let n: u8 = n.parse().ok().filter(|n| *n <= 15).ok_or("% Privilege level 0-15")?;
                    (n, rest.to_vec())
                }
                _ => (1, words),
            };
            let (kind, rest) = match words.split_first() {
                Some((k, rest)) => (k.to_ascii_lowercase(), rest.join(" ")),
                None => return Err("% username <name> [privilege N] secret <password>".into()),
            };
            let user = match kind.as_str() {
                "secret" => {
                    let hash = match password_words(&rest) {
                        (Some("5"), Some(h)) if h.starts_with("$pc$") => h.to_string(),
                        (_, Some(p)) => secret_hash(p),
                        _ => return Err("% Give a password".into()),
                    };
                    if let (None | Some("0"), Some(p)) = password_words(&rest) {
                        c.check_length(p)?;
                    }
                    netlabcraft_model::User { name: name.clone(), credential: hash, hashed: true, privilege }
                }
                "password" => {
                    let p = line_password(&rest)?;
                    c.check_length(&p)?;
                    netlabcraft_model::User { name: name.clone(), credential: p, hashed: false, privilege }
                }
                _ => return Err("% username <name> secret|password <password>".into()),
            };
            let d = c.dm()?;
            d.access.users.retain(|u| u.name != name);
            if d.access.users.len() >= 64 {
                return Err("% At most 64 users".into());
            }
            d.access.users.push(user);
            Ok(String::new())
        }
        Id::NoUsername => {
            let d = c.dm()?;
            let before = d.access.users.len();
            d.access.users.retain(|u| u.name != arg(0));
            if d.access.users.len() == before { Err(format!("% No user {}", arg(0))) } else { Ok(String::new()) }
        }
        Id::IpHost => {
            let name: String = arg(0).chars().filter(|ch| !ch.is_control()).take(64).collect();
            if name.is_empty() || name.parse::<std::net::Ipv4Addr>().is_ok() {
                return Err("% A host name is a word that is not an address".into());
            }
            let a = parse_ip(arg(1)).map_err(|e| format!("% {e}"))?;
            let d = c.dm()?;
            d.access.hosts.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
            if d.access.hosts.len() >= 64 {
                return Err("% At most 64 host names".into());
            }
            d.access.hosts.push((name, a));
            Ok(String::new())
        }
        Id::NoIpHost => {
            let d = c.dm()?;
            let before = d.access.hosts.len();
            d.access.hosts.retain(|(n, _)| !n.eq_ignore_ascii_case(arg(0)));
            if d.access.hosts.len() == before { Err(format!("% No host named {}", arg(0))) } else { Ok(String::new()) }
        }
        Id::IpNameServer | Id::NoIpNameServer => {
            let mut given = Vec::new();
            for w in arg(0).split_whitespace().take(6) {
                given.push(parse_ip(w).map_err(|e| format!("% {e}"))?);
            }
            let d = c.dm()?;
            if spec.id == Id::IpNameServer {
                for a in given {
                    if !d.access.name_servers.contains(&a) {
                        d.access.name_servers.push(a);
                    }
                }
                d.access.name_servers.truncate(6);
            } else if given.is_empty() {
                d.access.name_servers.clear();
            } else {
                d.access.name_servers.retain(|a| !given.contains(a));
            }
            d.dns = d.access.name_servers.first().copied();
            Ok(String::new())
        }
        Id::DomainName | Id::NoDomainName => {
            let v = (spec.id == Id::DomainName).then(|| arg(0).chars().take(64).collect::<String>());
            c.dm()?.access.domain_name = v;
            Ok(String::new())
        }
        Id::SshVersion => {
            let v: u8 = arg(0).parse().ok().filter(|v| *v == 1 || *v == 2).ok_or("% The version is 1 or 2")?;
            c.dm()?.access.ssh_version = Some(v);
            Ok(String::new())
        }
        Id::LoginLocal => {
            let Mode::Line(vty) = c.cli.mode else { return Err("% Not in line mode".into()) };
            let d = c.dm()?;
            let line = if vty { &mut d.access.vty } else { &mut d.access.console };
            line.login_local = true;
            line.login = false;
            Ok(if d.access.users.is_empty() { "No local users yet: add one with `username <name> secret <password>`.".into() } else { String::new() })
        }
        Id::AaaNewModel | Id::NoAaaNewModel => {
            c.dm()?.access.aaa = spec.id == Id::AaaNewModel;
            Ok(String::new())
        }
        Id::AaaLogin => {
            let mut methods = Vec::new();
            let words: Vec<String> = arg(0).split_whitespace().map(str::to_ascii_lowercase).collect();
            let mut i = 0;
            while let Some(w) = words.get(i) {
                match w.as_str() {
                    "group" => match words.get(i + 1).map(String::as_str) {
                        Some("radius") => {
                            methods.push(netlabcraft_model::LoginMethod::Radius);
                            i += 2;
                        }
                        Some("tacacs+") => {
                            methods.push(netlabcraft_model::LoginMethod::Tacacs);
                            i += 2;
                        }
                        _ => return Err("% group radius or group tacacs+".into()),
                    },
                    "local" => {
                        methods.push(netlabcraft_model::LoginMethod::Local);
                        i += 1;
                    }
                    other => return Err(format!("% `{other}`: group radius, group tacacs+ or local")),
                }
            }
            if methods.is_empty() {
                return Err("% Give the methods: group radius, local".into());
            }
            methods.dedup();
            let d = c.dm()?;
            if !d.access.aaa {
                return Err("% Turn AAA on first: aaa new-model".into());
            }
            d.access.login_methods = methods;
            Ok(String::new())
        }
        Id::NoAaaLogin => {
            c.dm()?.access.login_methods.clear();
            Ok(String::new())
        }
        Id::SnmpCommunity | Id::NoSnmpCommunity => {
            let name: String = arg(0).chars().take(32).collect();
            let rw = match arg(1).to_ascii_lowercase().as_str() {
                "rw" => true,
                "ro" | "" => false,
                _ => return Err("% ro or rw".into()),
            };
            let d = c.dm()?;
            d.snmp.communities.retain(|(n, _)| *n != name);
            if spec.id == Id::SnmpCommunity {
                if d.snmp.communities.len() >= 16 {
                    return Err("% Too many communities".into());
                }
                d.snmp.communities.push((name, rw));
            }
            Ok(String::new())
        }
        Id::SnmpLocation | Id::SnmpContact => {
            let text: String = arg(0).trim().chars().take(255).collect();
            let d = c.dm()?;
            if spec.id == Id::SnmpLocation {
                d.snmp.location = text;
            } else {
                d.snmp.contact = text;
            }
            Ok(String::new())
        }
        Id::ShowSnmp => {
            let s = &c.d()?.snmp;
            let mut out = if s.agent_on() {
                let list: Vec<String> =
                    s.communities.iter().map(|(n, rw)| format!("{n} ({})", if *rw { "read-write" } else { "read-only" })).collect();
                format!(
                    "SNMP agent on, UDP port 161\nCommunities: {}\nLocation: {}\nContact: {}",
                    if list.is_empty() { "none".into() } else { list.join(", ") },
                    s.location,
                    s.contact
                )
            } else {
                "The SNMP agent is off (no `snmp-server community` or `snmp-server user`).".into()
            };
            if !s.users.is_empty() {
                out.push_str("\nSNMPv3 users:");
                for u in &s.users {
                    let level = s.groups.iter().find(|g| g.name == u.group).map_or("no such group", |g| match (g.auth, g.write) {
                        (true, true) => "authNoPriv, read-write",
                        (true, false) => "authNoPriv, read-only",
                        (false, true) => "noAuthNoPriv, read-write",
                        (false, false) => "noAuthNoPriv, read-only",
                    });
                    let auth = u.auth.as_ref().map_or("no authentication".to_string(), |(h, _)| format!("auth {}", h.to_ascii_uppercase()));
                    out.push_str(&format!("\n  {} (group {}: {level}; {auth})", u.name, u.group));
                }
            }
            if s.trap_hosts.is_empty() {
                out.push_str("\nTraps: no trap hosts (`snmp-server host`)");
            } else {
                let on = if s.traps.is_empty() { "none enabled (`snmp-server enable traps`)".to_string() } else { s.traps.join(", ") };
                out.push_str(&format!("\nTraps to UDP port 162 (SNMPv2c): {on}"));
                for (h, comm) in &s.trap_hosts {
                    out.push_str(&format!("\n  {h}, community {comm}"));
                }
                let sent = c.sim.traps_sent(c.dev);
                out.push_str(&format!("\n{sent} trap(s) sent"));
            }
            Ok(out)
        }
        Id::SnmpHost | Id::NoSnmpHost => {
            let a = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let d = c.dm()?;
            d.snmp.trap_hosts.retain(|(h, _)| *h != a);
            if spec.id == Id::SnmpHost {
                let words: Vec<String> = arg(1).split_whitespace().map(str::to_string).collect();
                let community = match words.as_slice() {
                    [v, ver, comm] if v.eq_ignore_ascii_case("version") => {
                        if ver != "2c" {
                            return Err("% Only SNMPv2c traps are sent (version 2c)".into());
                        }
                        comm.clone()
                    }
                    [comm] if !comm.eq_ignore_ascii_case("version") => comm.clone(),
                    _ => return Err("% snmp-server host A.B.C.D [version 2c] COMMUNITY".into()),
                };
                if d.snmp.trap_hosts.len() >= netlabcraft_model::MAX_SNMP_ITEMS {
                    return Err("% Too many trap hosts".into());
                }
                d.snmp.trap_hosts.push((a, community.chars().take(32).collect()));
            }
            Ok(String::new())
        }
        Id::SnmpTraps | Id::NoSnmpTraps => {
            let mut which: Vec<&str> = Vec::new();
            for w in arg(0).split_whitespace() {
                let w = w.to_ascii_lowercase();
                if w == "snmp" {
                    continue;
                }
                match netlabcraft_model::SNMP_TRAPS.iter().find(|t| t.starts_with(w.as_str())) {
                    Some(t) => which.push(t),
                    None => return Err(format!("% Unknown trap `{w}` (linkdown, linkup, coldstart)")),
                }
            }
            if which.is_empty() {
                which = netlabcraft_model::SNMP_TRAPS.to_vec();
            }
            let d = c.dm()?;
            d.snmp.traps.retain(|t| !which.contains(&t.as_str()));
            if spec.id == Id::SnmpTraps {
                d.snmp.traps.extend(which.iter().map(|t| t.to_string()));
            }
            d.snmp.traps.sort_by_key(|t| netlabcraft_model::SNMP_TRAPS.iter().position(|x| x == t));
            d.snmp.traps.dedup();
            Ok(String::new())
        }
        Id::SnmpGroup | Id::NoSnmpGroup => {
            let name: String = arg(0).chars().take(32).collect();
            let d = c.dm()?;
            d.snmp.groups.retain(|g| g.name != name);
            if spec.id == Id::SnmpGroup {
                let words: Vec<String> = arg(1).split_whitespace().map(str::to_ascii_lowercase).collect();
                let auth = match words.first().map(String::as_str) {
                    Some("auth") => true,
                    Some("noauth") => false,
                    Some("priv") => return Err("% Privacy (encryption) isn't simulated: use noauth or auth".into()),
                    _ => return Err("% noauth or auth".into()),
                };
                let write = words.iter().any(|w| w == "write");
                if d.snmp.groups.len() >= netlabcraft_model::MAX_SNMP_ITEMS {
                    return Err("% Too many SNMP groups".into());
                }
                d.snmp.groups.push(netlabcraft_model::SnmpGroup { name, auth, write });
            }
            Ok(String::new())
        }
        Id::SnmpUser | Id::NoSnmpUser => {
            let name: String = arg(0).chars().take(32).collect();
            let d = c.dm()?;
            if spec.id == Id::NoSnmpUser {
                d.snmp.users.retain(|u| u.name != name);
                return Ok(String::new());
            }
            let group: String = arg(1).chars().take(32).collect();
            let words: Vec<&str> = arg(2).split_whitespace().collect();
            let auth = match words.as_slice() {
                [] => None,
                [a, h, p] if a.eq_ignore_ascii_case("auth") => {
                    let h = h.to_ascii_lowercase();
                    if h != "md5" && h != "sha" {
                        return Err("% auth md5 or auth sha".into());
                    }
                    if p.chars().count() < 8 {
                        return Err("% The password needs at least 8 characters".into());
                    }
                    Some((h, p.chars().take(64).collect()))
                }
                [a, _, _, ..] if a.eq_ignore_ascii_case("auth") => {
                    return Err("% Privacy (priv) isn't simulated: give only auth {md5|sha} PASSWORD".into());
                }
                _ => return Err("% snmp-server user NAME GROUP v3 [auth {md5|sha} PASSWORD]".into()),
            };
            d.snmp.users.retain(|u| u.name != name);
            if d.snmp.users.len() >= netlabcraft_model::MAX_SNMP_ITEMS {
                return Err("% Too many SNMP users".into());
            }
            d.snmp.users.push(netlabcraft_model::SnmpUser { name, group, auth });
            Ok(String::new())
        }
        Id::TacacsHost | Id::NoTacacsHost => {
            let a = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let key: String = arg(1).chars().take(63).collect();
            let d = c.dm()?;
            d.access.tacacs_servers.retain(|(x, _)| *x != a);
            if spec.id == Id::TacacsHost {
                if d.access.tacacs_servers.len() >= netlabcraft_model::MAX_RADIUS_SERVERS {
                    return Err("% Too many TACACS+ servers".into());
                }
                d.access.tacacs_servers.push((a, key));
            }
            Ok(String::new())
        }
        Id::RadiusHost | Id::NoRadiusHost => {
            let a = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let key: String = arg(1).chars().take(63).collect();
            let d = c.dm()?;
            d.access.radius_servers.retain(|(x, _)| *x != a);
            if spec.id == Id::RadiusHost {
                if d.access.radius_servers.len() >= netlabcraft_model::MAX_RADIUS_SERVERS {
                    return Err("% Too many RADIUS servers".into());
                }
                d.access.radius_servers.push((a, key));
            }
            Ok(String::new())
        }
        Id::LoginAuthentication => {
            if !c.d()?.access.aaa {
                return Err("% Turn AAA on first: aaa new-model".into());
            }
            Ok(String::new())
        }
        Id::Ipv6DhcpPool => {
            let name: String = arg(0).chars().take(32).collect();
            let d = c.dm()?;
            if !d.dhcp6_pools.iter().any(|p| p.name == name) {
                if d.dhcp6_pools.len() >= MAX_DHCP_POOLS {
                    return Err("% Too many DHCPv6 pools".into());
                }
                d.dhcp6_pools.push(netlabcraft_model::Dhcp6Pool { name: name.clone(), ..Default::default() });
            }
            c.cli.mode = Mode::Dhcp6(name);
            Ok(String::new())
        }
        Id::NoIpv6DhcpPool => {
            let d = c.dm()?;
            let before = d.dhcp6_pools.len();
            d.dhcp6_pools.retain(|p| p.name != arg(0));
            if d.dhcp6_pools.len() == before { Err(format!("% No DHCPv6 pool {}", arg(0))) } else { Ok(String::new()) }
        }
        Id::Dhcp6AddressPrefix | Id::Dhcp6DnsServer | Id::Dhcp6DomainName => {
            let Mode::Dhcp6(name) = c.cli.mode.clone() else { return Err("% Not in DHCPv6 pool mode".into()) };
            let id = spec.id;
            let value = arg(0).to_string();
            let pool = c.dm()?.dhcp6_pools.iter_mut().find(|p| p.name == name).ok_or("% The pool was deleted")?;
            match id {
                Id::Dhcp6AddressPrefix => {
                    let n: netlabcraft_core::Ipv6Net = value.parse().map_err(|e| format!("% {e}"))?;
                    if n.prefix != 64 {
                        return Err("% Pools hand out from a /64".into());
                    }
                    pool.prefix = Some(n.network());
                }
                Id::Dhcp6DnsServer => {
                    let a: std::net::Ipv6Addr = value.parse().map_err(|_| format!("% `{value}` is not an IPv6 address"))?;
                    if !pool.dns.contains(&a) && pool.dns.len() < 4 {
                        pool.dns.push(a);
                    }
                }
                _ => pool.domain = Some(value.chars().take(64).collect()),
            }
            Ok(String::new())
        }
        Id::Ipv6DhcpServer
        | Id::NoIpv6DhcpServer
        | Id::NdManaged
        | Id::NoNdManaged
        | Id::NdOther
        | Id::NoNdOther
        | Id::NdSuppress
        | Id::NoNdSuppress
        | Id::NdRaLifetime
        | Id::NoNdRaLifetime => {
            let id = spec.id;
            let pool = arg(0).to_string();
            let lifetime = if id == Id::NdRaLifetime {
                Some(arg(0).parse::<u16>().ok().filter(|n| *n <= 9_000).ok_or("% The router lifetime is 0-9000 seconds")?)
            } else {
                None
            };
            c.each_v6(|v6, _, _| {
                match id {
                    Id::Ipv6DhcpServer => v6.dhcp_server = Some(pool.clone()),
                    Id::NoIpv6DhcpServer => v6.dhcp_server = None,
                    Id::NdManaged | Id::NoNdManaged => v6.nd_managed = id == Id::NdManaged,
                    Id::NdSuppress | Id::NoNdSuppress => v6.nd_suppress = id == Id::NdSuppress,
                    Id::NdRaLifetime | Id::NoNdRaLifetime => v6.nd_ra_lifetime = lifetime,
                    _ => v6.nd_other = id == Id::NdOther,
                }
                Ok(())
            })
        }
        Id::ShowIpv6DhcpPool => Ok(render::dhcp6_pools(c.sim, c.d()?)),
        Id::ShowIpv6DhcpBinding => Ok(render::dhcp6_bindings(c.sim, c.d()?)),
        Id::Ipv6AccessList => {
            let name: String = arg(0).chars().take(32).collect();
            let d = c.dm()?;
            if !d.acls6.iter().any(|a| a.name == name) {
                if d.acls6.len() >= acl::MAX_ACLS {
                    return Err(format!("% At most {} IPv6 access lists", acl::MAX_ACLS));
                }
                d.acls6.push(acl::Acl6 { name: name.clone(), entries: Vec::new() });
            }
            c.cli.mode = Mode::Acl6(name);
            Ok(String::new())
        }
        Id::NoIpv6AccessList => {
            let d = c.dm()?;
            let before = d.acls6.len();
            d.acls6.retain(|a| a.name != arg(0));
            if d.acls6.len() == before { Err(format!("% No IPv6 access list {}", arg(0))) } else { Ok(String::new()) }
        }
        Id::Acl6EntryLine | Id::NoAcl6EntryLine => {
            let Mode::Acl6(name) = c.cli.mode.clone() else { return Err("% Not in IPv6 access-list mode".into()) };
            let words: Vec<&str> = line.split_whitespace().skip(usize::from(spec.id == Id::NoAcl6EntryLine)).collect();
            let entry = acl::Acl6Entry::parse(&words).map_err(|e| format!("% {e}"))?;
            let list = c.dm()?.acls6.iter_mut().find(|a| a.name == name).ok_or("% The list was deleted")?;
            if spec.id == Id::Acl6EntryLine {
                if list.entries.len() >= acl::MAX_ENTRIES {
                    return Err("% The list is full".into());
                }
                if !list.entries.contains(&entry) {
                    list.entries.push(entry);
                }
                Ok(String::new())
            } else {
                let before = list.entries.len();
                list.entries.retain(|e| *e != entry);
                if list.entries.len() == before { Err("% No such line".into()) } else { Ok(String::new()) }
            }
        }
        Id::TrafficFilter | Id::NoTrafficFilter => {
            let inbound = match arg(1).to_ascii_lowercase().as_str() {
                "in" => true,
                "out" => false,
                _ => return Err("% `in` or `out`".into()),
            };
            let name = arg(0).to_string();
            let add = spec.id == Id::TrafficFilter;
            c.each_v6(|v6, _, _| {
                let slot = if inbound { &mut v6.filter_in } else { &mut v6.filter_out };
                if add {
                    *slot = Some(name.clone());
                } else if slot.as_deref() == Some(name.as_str()) {
                    *slot = None;
                }
                Ok(())
            })?;
            let exists = c.d()?.acls6.iter().any(|a| a.name == name);
            Ok(if add && !exists { format!("IPv6 access list {name} doesn't exist yet: until it does, everything passes.") } else { String::new() })
        }
        Id::Ipv6DhcpRelay | Id::NoIpv6DhcpRelay => {
            let a: std::net::Ipv6Addr = arg(0).parse().map_err(|_| format!("% `{}` is not an IPv6 address", arg(0)))?;
            if a.is_multicast() || a.is_unspecified() || netlabcraft_core::Ipv6Net::is_link_local(a) {
                return Err("% The server's global address".into());
            }
            let add = spec.id == Id::Ipv6DhcpRelay;
            c.each_v6(|v6, _, name| {
                v6.dhcp_relay.retain(|x| *x != a);
                if add {
                    if v6.dhcp_relay.len() >= 8 {
                        return Err(format!("% {name} relays to 8 servers already"));
                    }
                    v6.dhcp_relay.push(a);
                }
                Ok(())
            })
        }
        Id::ShowIpv6AccessList => Ok(render::ipv6_access_lists(c.sim, c.d()?)),
        Id::AccessClass | Id::NoAccessClass => {
            let Mode::Line(vty) = c.cli.mode else { return Err("% Not in line mode".into()) };
            if !vty {
                return Err("% access-class filters remote logins: use it under `line vty 0 4`".into());
            }
            let name = (spec.id == Id::AccessClass).then(|| arg(0).to_string());
            c.dm()?.access.vty.access_class = name;
            Ok(String::new())
        }
        Id::TransportInput => {
            let Mode::Line(vty) = c.cli.mode else { return Err("% Not in line mode".into()) };
            let mut list = Vec::new();
            for w in arg(0).split_whitespace().map(str::to_ascii_lowercase) {
                match w.as_str() {
                    "ssh" => list.push(RemoteProto::Ssh),
                    "telnet" => list.push(RemoteProto::Telnet),
                    "all" => list = vec![RemoteProto::Telnet, RemoteProto::Ssh],
                    "none" => list.clear(),
                    other => return Err(format!("% `{other}`: ssh, telnet, all or none")),
                }
            }
            list.dedup();
            if let Some((first, last)) = c.cli.async_lines.filter(|_| !vty) {
                // `line 1 8`: what a reverse Telnet to port 2000 plus the line may use.
                let d = c.dm()?;
                for n in first..=last {
                    d.access.async_transport.insert(n, list.clone());
                }
                return Ok(String::new());
            }
            let d = c.dm()?;
            let line = if vty { &mut d.access.vty } else { &mut d.access.console };
            line.transport = Some(list);
            Ok(String::new())
        }
        Id::ChannelGroup | Id::NoChannelGroup => {
            let group = if spec.id == Id::ChannelGroup {
                let n = arg(0).parse::<u16>().ok().filter(|n| (1..=netlabcraft_model::MAX_CHANNEL_GROUP).contains(n)).ok_or("% The group is 1-48")?;
                let mode = netlabcraft_model::ChannelMode::parse(arg(1)).ok_or("% on, active, passive, desirable or auto")?;
                Some(netlabcraft_model::ChannelGroup { number: n, mode })
            } else {
                None
            };
            // Every port of a group speaks the same protocol.
            if let Some(g) = group {
                let mine: Vec<usize> = match &c.cli.mode {
                    Mode::Iface(ifs) => ifs.iter().map(|r| r.port).collect(),
                    _ => Vec::new(),
                };
                let clash = c.d()?.ports.iter().enumerate().find_map(|(i, p)| {
                    let o = p.channel.filter(|o| o.number == g.number && !mine.contains(&i))?;
                    (o.mode.protocol() != g.mode.protocol()).then(|| (p.name.clone(), o.mode))
                });
                if let Some((name, m)) = clash {
                    return Err(format!("% Port-channel{} already uses {} ({name} is `mode {}`)", g.number, m.protocol(), m.name()));
                }
            }
            c.each_if(|p, sub| {
                if sub.is_some() {
                    return Err("% EtherChannel is for physical switch ports".into());
                }
                if group.is_some() && p.port_security.is_some() {
                    return Err(format!("% {} has port security: a channel member can't", p.name));
                }
                p.channel = group;
                Ok(())
            })
        }
        Id::ShowEtherchannel => Ok(render::etherchannel(c.t, c.d()?)),
        Id::PortSecurity | Id::NoPortSecurity | Id::PortSecMax | Id::PortSecViolation | Id::PortSecSticky | Id::PortSecMac => {
            let max = if spec.id == Id::PortSecMax {
                Some(arg(0).parse::<u16>().ok().filter(|n| (1..=132).contains(n)).ok_or("% The maximum is 1-132")?)
            } else {
                None
            };
            let violation = if spec.id == Id::PortSecViolation {
                Some(match arg(0).to_ascii_lowercase().as_str() {
                    "shutdown" => netlabcraft_model::Violation::Shutdown,
                    "restrict" => netlabcraft_model::Violation::Restrict,
                    "protect" => netlabcraft_model::Violation::Protect,
                    _ => return Err("% shutdown, restrict or protect".into()),
                })
            } else {
                None
            };
            let mac = if spec.id == Id::PortSecMac { Some(arg(0).parse::<netlabcraft_core::MacAddr>().map_err(|e| format!("% {e}"))?) } else { None };
            let id = spec.id;
            c.each_if(|p, _| {
                if id == Id::NoPortSecurity {
                    p.port_security = None;
                    p.err_disabled = false;
                    p.l2.err_cause = None;
                    return Ok(());
                }
                if p.switchport.mode != SwitchportMode::Access {
                    return Err(format!("% {} is {}: port security needs `switchport mode access`", p.name, p.switchport.mode.name()));
                }
                if p.channel.is_some() {
                    return Err(format!("% {} is in an EtherChannel: port security can't be used there", p.name));
                }
                let ps = p.port_security.get_or_insert_with(netlabcraft_model::PortSecurity::default);
                if let Some(m) = max {
                    ps.max = m;
                }
                if let Some(v) = violation {
                    ps.violation = v;
                }
                if id == Id::PortSecSticky {
                    ps.sticky = true;
                }
                if let Some(m) = mac
                    && !ps.macs.contains(&m)
                {
                    ps.macs.push(m);
                }
                Ok(())
            })
        }
        Id::ShowPortSecurity => Ok(render::port_security(c.sim, c.d()?)),
        Id::Telnet | Id::Ssh => {
            let (proto, user, addr) = if spec.id == Id::Telnet {
                (RemoteProto::Telnet, None, arg(0).to_string())
            } else {
                let w: Vec<&str> = arg(0).split_whitespace().collect();
                match w.as_slice() {
                    ["-l", u, a] | [a, "-l", u] => (RemoteProto::Ssh, Some(u.to_string()), a.to_string()),
                    [ua] if ua.contains('@') => {
                        let (u, a) = ua.split_once('@').unwrap_or(("", ua));
                        (RemoteProto::Ssh, Some(u.to_string()), a.to_string())
                    }
                    _ => return Err("% ssh -l <user> <address>".into()),
                }
            };
            let (addr, said) = c.name_to_address(&addr)?;
            let dst = parse_ip(&addr).map_err(|e| format!("% {e}"))?;
            Ok(format!("{said}{}", connect(c.t, c.sim, c.dev, c.cli, proto, dst, user)))
        }
        Id::TelnetPort => {
            let dst = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let port: u16 = arg(1).parse().map_err(|_| "% The port is a number: 23, or 2001 and up for the lines of an octal card".to_string())?;
            if port == 23 {
                return Ok(connect(c.t, c.sim, c.dev, c.cli, RemoteProto::Telnet, dst, None));
            }
            Ok(connect_line(c.t, c.sim, c.dev, c.cli, dst, port))
        }
        Id::ClearLine => {
            let n: u8 = arg(0).parse().ok().filter(|n| (1..=16).contains(n)).ok_or("% The line is 1-16")?;
            if c.d()?.octal_lines() == 0 {
                return Err("% This router has no octal card: there are no asynchronous lines".into());
            }
            Ok(match c.sim.async_owner(c.dev, n) {
                Some(_) => {
                    c.sim.async_release(c.dev, n);
                    format!("[Line {n} cleared: its session is closed]")
                }
                None => format!("[Line {n} has no session]"),
            })
        }
        Id::LineAsync => {
            let lines = c.d()?.octal_lines();
            if lines == 0 {
                return Err("% This router has no octal card: fit one (a Card-8A) in a bay first".into());
            }
            let num = |w: &str| w.parse::<u8>().ok().filter(|n| (1..=lines).contains(n)).ok_or_else(|| format!("% The line is 1-{lines}"));
            let first = num(arg(0))?;
            let last = if arg(1).is_empty() { first } else { num(arg(1))? };
            if last < first {
                return Err("% The last line is before the first".into());
            }
            c.cli.async_lines = Some((first, last));
            c.cli.mode = Mode::Line(false);
            Ok(String::new())
        }
        Id::ShowIpSsh => {
            let a = &c.d()?.access;
            Ok(match a.rsa_bits {
                Some(b) => format!(
                    "SSH enabled - version {}\nKey size {b} bits\nDomain {}\nLogin time-out {} s, {} password tries",
                    a.ssh_version.unwrap_or(2),
                    a.domain_name.clone().unwrap_or_default(),
                    a.ssh_timeout.unwrap_or(120),
                    a.ssh_retries.unwrap_or(3)
                ),
                None => "SSH disabled: generate keys with `crypto key generate rsa` (after `ip domain-name`).".into(),
            })
        }
        Id::SshTimeout => {
            let n: u32 = arg(0).parse().ok().filter(|n| (1..=120).contains(n)).ok_or("% 1-120 seconds")?;
            c.dm()?.access.ssh_timeout = Some(n);
            Ok(String::new())
        }
        Id::SshRetries => {
            let n: u8 = arg(0).parse().ok().filter(|n| *n <= 5).ok_or("% 0-5 tries")?;
            c.dm()?.access.ssh_retries = Some(n);
            Ok(String::new())
        }
        Id::ShowSsh => Ok(render::ssh_sessions(c.cli)),
        Id::SecurityMinLength | Id::NoSecurityMinLength => {
            let n = if spec.id == Id::SecurityMinLength {
                Some(arg(0).parse::<u8>().ok().filter(|n| *n <= 16).ok_or("% 0-16 characters")?)
            } else {
                None
            };
            c.dm()?.access.min_password_len = n.filter(|n| *n > 0);
            Ok(String::new())
        }
        Id::LoginBlockFor | Id::NoLoginBlockFor => {
            let block = if spec.id == Id::LoginBlockFor {
                let n = |i: usize| arg(i).parse::<u32>().ok().filter(|n| (1..=65_535).contains(n)).ok_or("% 1-65535");
                Some((n(0)?, n(1)?, n(2)?))
            } else {
                None
            };
            c.dm()?.access.login_block = block;
            Ok(String::new())
        }
        Id::IfSpeed => {
            let words: Vec<String> = line.split_whitespace().map(str::to_ascii_lowercase).collect();
            let value = if words.first().is_some_and(|w| w == "no") { "auto".to_string() } else { arg(0).to_ascii_lowercase() };
            let speed = match value.as_str() {
                "auto" => None,
                v => Some(v.parse::<u32>().ok().filter(|s| [10, 100, 1000].contains(s)).ok_or("% 10, 100, 1000 or auto")?),
            };
            c.each_if(|p, _| {
                let max = netlabcraft_sim::port_max_speed(&p.name).ok_or(format!("% {} has no Ethernet speed to set", p.name))?;
                if speed.is_some_and(|s| s > max) {
                    return Err(format!("% {} goes up to {max} Mbit/s", p.name));
                }
                p.speed = speed;
                Ok(())
            })
        }
        Id::IfDuplex => {
            let words: Vec<String> = line.split_whitespace().map(str::to_ascii_lowercase).collect();
            let value = if words.first().is_some_and(|w| w == "no") { "auto".to_string() } else { arg(0).to_ascii_lowercase() };
            let duplex = match value.as_str() {
                "auto" => None,
                "full" => Some(netlabcraft_model::Duplex::Full),
                "half" => Some(netlabcraft_model::Duplex::Half),
                _ => return Err("% full, half or auto".into()),
            };
            c.each_if(|p, _| {
                if netlabcraft_sim::port_max_speed(&p.name).is_none() {
                    return Err(format!("% {} has no duplex to set", p.name));
                }
                p.duplex = duplex;
                Ok(())
            })
        }
        Id::IfProxyArp | Id::NoIfProxyArp => {
            let off = spec.id == Id::NoIfProxyArp;
            c.each_if(|p, _| {
                p.proxy_arp_off = off;
                Ok(())
            })
        }
        Id::IfTransceiver => {
            let removed = line.split_whitespace().next().is_some_and(|w| w.eq_ignore_ascii_case("no"));
            let single = if removed {
                false
            } else {
                match arg(0).to_ascii_lowercase().as_str() {
                    "single-mode" => true,
                    "multi-mode" => false,
                    _ => return Err("% multi-mode or single-mode".into()),
                }
            };
            let ifs = match &c.cli.mode {
                Mode::Iface(ifs) => ifs.clone(),
                _ => return Err("% Not in interface mode".into()),
            };
            let d = c.d()?;
            for r in &ifs {
                if !matches!(d.port_medium(r.port), Some(netlabcraft_model::cable::Medium::Fiber | netlabcraft_model::cable::Medium::Combo)) {
                    let name = d.ports.get(r.port).map_or(String::new(), |p| p.name.clone());
                    return Err(format!("% {name} takes no transceiver: only fiber and combo ports do"));
                }
            }
            c.each_if(|p, _| {
                p.single_mode = single;
                Ok(())
            })
        }
        Id::IfMdix | Id::NoIfMdix => {
            let off = spec.id == Id::NoIfMdix;
            c.each_if(|p, _| {
                p.mdix_off = off;
                Ok(())
            })
        }
        Id::IfKeepalive | Id::NoIfKeepalive => {
            let secs = if spec.id == Id::NoIfKeepalive {
                Some(0)
            } else if arg(0).is_empty() {
                None
            } else {
                Some(arg(0).parse::<u32>().ok().filter(|n| (1..=32_767).contains(n)).ok_or("% 1-32767")?)
            };
            c.each_if(|p, _| {
                p.keepalive = secs;
                Ok(())
            })
        }
        Id::ShowProtocols => Ok(render::protocols(c.t, c.d()?)),
        Id::ShowIntDescription => Ok(render::int_descriptions(c.t, c.d()?, None)),
        Id::ShowLogin => Ok(render::login_state(c.d()?, c.sim.login_blocked(c.dev))),
        Id::ShowPrivilege => Ok(format!("Current privilege level is {}", effective_level(c.cli))),
        Id::ShowBoot => {
            let d = c.d()?;
            let skip = d.nvram.register() == netlabcraft_model::mgmt::CONFREG_SKIP_STARTUP;
            Ok(format!(
                "Boot image: flash:{}\nConfiguration at start-up: {}\nConfiguration register: 0x{:04x}",
                mgmt::boot_image(d),
                if skip {
                    "ignored at the next reload (register 0x2142)"
                } else if d.startup.is_some() {
                    "startup-config (saved)"
                } else {
                    "none saved: factory settings"
                },
                d.nvram.register()
            ))
        }
        Id::DeleteVlanDat => {
            let file = arg(0).trim().to_ascii_lowercase();
            if !matches!(file.as_str(), "vlan.dat" | "flash:vlan.dat" | "flash:/vlan.dat") {
                return Err("% Only flash:vlan.dat (the VLAN database) can be deleted here".into());
            }
            c.dm()?.vlan_dat_deleted = true;
            Ok("vlan.dat deleted: the VLANs go back to factory at the next reload.".into())
        }
        Id::ShowIpv6Interface => {
            let r = c.iface_ref(arg(0))?;
            render::ipv6_interface(c.t, c.d()?, r)
        }
        Id::ClearCounters => {
            c.sim.clear_qos(c.dev);
            c.sim.clear_port_counters(c.dev);
            Ok("Interface counters cleared.".into())
        }
        Id::ShowSessions => Ok(match &c.cli.remote {
            Some(r) => format!(
                "Conn Host                Protocol\n*  1 {:<19} {}",
                c.t.device(r.target).map_or("?".to_string(), |d| d.name.clone()),
                r.proto.name()
            ),
            None => "No open sessions.".into(),
        }),
        Id::ShowHosts => {
            let a = &c.d()?.access;
            let servers = if a.name_servers.is_empty() {
                "no name servers set".to_string()
            } else {
                format!("name servers {}", a.name_servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
            };
            let mut s = format!(
                "Default domain: {}\nName lookup: {} ({servers})",
                a.domain_name.clone().unwrap_or_else(|| "not set".into()),
                if a.no_domain_lookup { "off (no ip domain-lookup)" } else { "on" },
            );
            if !a.hosts.is_empty() {
                s.push_str(&format!("\n\n{:<24} {}", "Host", "Address"));
                for (n, ip) in &a.hosts {
                    s.push_str(&format!("\n{n:<24} {ip} (static)"));
                }
            }
            Ok(s)
        }
        Id::NatSideCmd | Id::NoNatSide => {
            let side = match arg(0).to_ascii_lowercase().as_str() {
                "inside" => NatSide::Inside,
                "outside" => NatSide::Outside,
                _ => return Err("% `inside` or `outside`".into()),
            };
            let set = spec.id == Id::NatSideCmd;
            if let Mode::Svi(v) = c.cli.mode {
                let svi = c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?;
                if set {
                    svi.nat = Some(side);
                } else if svi.nat == Some(side) {
                    svi.nat = None;
                }
                return Ok(String::new());
            }
            c.each_if(|p, sub| {
                let slot = match sub {
                    Some(s) => &mut s.nat,
                    None => &mut p.nat,
                };
                if set {
                    *slot = Some(side);
                } else if *slot == Some(side) {
                    *slot = None;
                }
                Ok(())
            })
        }
        Id::NatSource | Id::NoNatSource => {
            let words: Vec<&str> = arg(0).split_whitespace().collect();
            let add = spec.id == Id::NatSource;
            let lower: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
            match lower.first().map(String::as_str) {
                Some("static") => {
                    let (Some(l), Some(g)) = (words.get(1), words.get(2)) else { return Err("% static <inside local> <inside global>".into()) };
                    let pair = (parse_ip(l).map_err(|e| format!("% {e}"))?, parse_ip(g).map_err(|e| format!("% {e}"))?);
                    // `static A B vrf NAME`: the translation of that VRF's traffic only.
                    let vrf = match (lower.get(3).map(String::as_str), words.get(4)) {
                        (None, _) => None,
                        (Some("vrf"), Some(name)) if words.len() == 5 => {
                            if add && c.d()?.vrf(name).is_none() {
                                return Err(format!("% VRF {name} does not exist"));
                            }
                            Some(name.to_string())
                        }
                        _ => return Err("% static <inside local> <inside global> [vrf NAME]".into()),
                    };
                    let n = &mut c.dm()?.nat;
                    match vrf {
                        None => {
                            n.statics.retain(|s| *s != pair);
                            if add {
                                n.statics.push(pair);
                            }
                        }
                        Some(vrf) => {
                            n.vrf_statics.retain(|s| !(s.vrf == vrf && s.local == pair.0 && s.global == pair.1));
                            if add {
                                n.vrf_statics.push(netlabcraft_model::VrfStatic { local: pair.0, global: pair.1, vrf });
                            }
                        }
                    }
                    Ok(String::new())
                }
                Some("list") => {
                    let acl = words.get(1).ok_or("% list <access list> ...")?.to_string();
                    let overload = lower.last().is_some_and(|w| w == "overload");
                    let mut end = if overload { words.len() - 1 } else { words.len() };
                    // `... vrf NAME` ends the rule: it translates that VRF's traffic only.
                    let mut vrf = None;
                    if end >= 5 && lower.get(end - 2).is_some_and(|w| w == "vrf") {
                        let name = words.get(end - 1).map(|w| w.to_string()).unwrap_or_default();
                        if c.d()?.vrf(&name).is_none() {
                            return Err(format!("% VRF {name} does not exist"));
                        }
                        vrf = Some(name);
                        end -= 2;
                    }
                    let target = match lower.get(2).map(String::as_str) {
                        Some("interface") => {
                            let name = words.get(3..end).map(|w| w.join(" ")).unwrap_or_default();
                            let r = c.iface_ref(&name)?;
                            let p = c.d()?.ports.get(r.port).ok_or("% No such port")?;
                            NatTarget::Interface(r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name)))
                        }
                        Some("pool") => NatTarget::Pool(words.get(3).ok_or("% pool <name>")?.to_string()),
                        _ => return Err("% list <acl> interface <name> overload | list <acl> pool <name> [overload]".into()),
                    };
                    let rule = NatRule { acl, target, overload, vrf };
                    let n = &mut c.dm()?.nat;
                    n.rules.retain(|r| !(r.acl == rule.acl && r.vrf == rule.vrf));
                    if add {
                        n.rules.push(rule);
                    }
                    Ok(String::new())
                }
                _ => Err("% `static` or `list`".into()),
            }
        }
        Id::NatPool => {
            let w: Vec<&str> = arg(1).split_whitespace().collect();
            let (Some(a), Some(b)) = (w.first(), w.get(1)) else { return Err("% <start> <end> netmask <mask>".into()) };
            let (start, end) = (parse_ip(a).map_err(|e| format!("% {e}"))?, parse_ip(b).map_err(|e| format!("% {e}"))?);
            if u32::from(start) > u32::from(end) {
                return Err("% The start address must not be above the end".into());
            }
            let prefix = match (w.get(2).map(|s| s.to_ascii_lowercase()).as_deref(), w.get(3)) {
                (Some("netmask"), Some(m)) => {
                    netlabcraft_core::mask_to_prefix(parse_ip(m).map_err(|e| format!("% {e}"))?).ok_or("% Not a contiguous mask")?
                }
                (Some("prefix-length"), Some(n)) => n.parse::<u8>().ok().filter(|n| *n <= 32).ok_or("% prefix-length is 0-32")?,
                _ => return Err("% Give `netmask <mask>` or `prefix-length <n>`".into()),
            };
            let name = arg(0).to_string();
            let n = &mut c.dm()?.nat;
            n.pools.retain(|p| p.name != name);
            n.pools.push(NatPool { name, start, end, prefix });
            Ok(String::new())
        }
        Id::NatTimeout | Id::NoNatTimeout => {
            let value = if spec.id == Id::NatTimeout {
                let n = arg(1).trim().parse::<u32>().ok().filter(|n| (1..=netlabcraft_model::NAT_MAX_TIMEOUT_SECS).contains(n));
                Some(n.ok_or(format!("% The timeout is 1-{} seconds", netlabcraft_model::NAT_MAX_TIMEOUT_SECS))?)
            } else {
                None
            };
            let to = &mut c.dm()?.nat.timeouts;
            let slot = match arg(0).to_ascii_lowercase().as_str() {
                "timeout" => &mut to.all,
                "udp-timeout" => &mut to.udp,
                "icmp-timeout" => &mut to.icmp,
                "tcp-timeout" => &mut to.tcp,
                _ => return Err("% timeout, udp-timeout, icmp-timeout or tcp-timeout".into()),
            };
            *slot = value;
            Ok(String::new())
        }
        Id::NoNatPool => {
            let n = &mut c.dm()?.nat;
            let before = n.pools.len();
            n.pools.retain(|p| p.name != arg(0));
            if n.pools.len() == before { Err(format!("% No pool {}", arg(0))) } else { Ok(String::new()) }
        }
        Id::ShowNat => {
            let w = arg(0).trim().to_ascii_lowercase();
            if !w.is_empty() && !"verbose".starts_with(&w) {
                return Err("% show ip nat translations, or show ip nat translations verbose".into());
            }
            Ok(render::nat_translations(c.sim, c.d()?, !w.is_empty()))
        }
        Id::ClearNatStats => {
            c.sim.clear_nat_counts(c.dev);
            Ok(String::new())
        }
        Id::ClearNat => {
            c.sim.clear_nat(c.dev);
            Ok(String::new())
        }
        Id::EncapSerial => {
            let enc = match arg(0).to_ascii_lowercase().as_str() {
                "hdlc" => netlabcraft_model::Encapsulation::Hdlc,
                "ppp" => netlabcraft_model::Encapsulation::Ppp,
                "dot1q" => return Err("% dot1Q is for subinterfaces: `interface g0/0.10` first".into()),
                _ => return Err("% hdlc or ppp".into()),
            };
            c.each_if(|p, _| {
                if !netlabcraft_model::ifname::is_serial(&p.name) {
                    return Err(format!("% {} is not a serial interface", p.name));
                }
                p.serial.encapsulation = enc;
                // PPP's own settings go with it.
                if enc == netlabcraft_model::Encapsulation::Hdlc {
                    p.serial.ppp_auth.clear();
                    p.serial.pap_sent = None;
                }
                Ok(())
            })
        }
        Id::ClockRate | Id::NoClockRate => {
            let rate = if spec.id == Id::ClockRate {
                let r: u32 = arg(0).parse().map_err(|_| "% The clock rate is a number of bit/s")?;
                if !netlabcraft_model::CLOCK_RATES.contains(&r) {
                    let list: Vec<String> = netlabcraft_model::CLOCK_RATES.iter().map(u32::to_string).collect();
                    return Err(format!("% Unsupported clock rate; use one of {}", list.join(", ")));
                }
                Some(r)
            } else {
                None
            };
            c.each_if(|p, _| {
                if !netlabcraft_model::ifname::is_serial(&p.name) {
                    return Err(format!("% {} is not a serial interface", p.name));
                }
                p.serial.clock_rate = rate;
                Ok(())
            })?;
            // On the DTE end the setting is kept but has no effect; say so.
            let dte = match &c.cli.mode {
                Mode::Iface(ifs) => ifs.iter().any(|r| {
                    let e = netlabcraft_model::End { device: c.dev, port: r.port };
                    c.t.dce_of(e).is_some_and(|dce| dce != e)
                }),
                _ => false,
            };
            Ok(if rate.is_some() && dte { "This end of the cable is DTE: the clock comes from the other (DCE) end.".into() } else { String::new() })
        }
        Id::ShowControllers => {
            let r = c.iface_ref(arg(0))?;
            let d = c.d()?;
            let p = d.ports.get(r.port).ok_or("% No such port")?;
            Ok(if !netlabcraft_model::ifname::is_serial(&p.name) {
                render::ethernet_controller(c.t, d, r.port)
            } else {
                render::serial_controller(c.t, d, r.port)
            })
        }
        Id::RipVersion
        | Id::RipNetwork
        | Id::NoRipNetwork
        | Id::RipPassive
        | Id::NoRipPassive
        | Id::RipDefaultOriginate
        | Id::NoRipDefaultOriginate
        | Id::RipAutoSummary
        | Id::NoRipAutoSummary
            if c.cli.mode == Mode::Rip6 =>
        {
            Err("% Not part of RIPng here: interfaces join with `ipv6 rip NAME enable`".into())
        }
        Id::RouterRip if c.d()?.kind == DeviceKind::Switch && !c.d()?.ip_routing => Err("% RIP needs `ip routing` (multilayer switches)".into()),
        Id::RouterRip => {
            let d = c.dm()?;
            if d.rip.is_none() {
                d.rip = Some(netlabcraft_model::Rip::default());
            }
            c.cli.mode = Mode::Rip;
            Ok(String::new())
        }
        Id::NoRouterRip => {
            let d = c.dm()?;
            if d.rip.take().is_none() {
                return Err("% RIP is not running".into());
            }
            for v in &mut d.vrfs {
                v.rip = None;
            }
            Ok(String::new())
        }
        Id::RipVersion => {
            let v: u8 = arg(0).parse().ok().filter(|v| (1..=2).contains(v)).ok_or("% Version 1 or 2")?;
            c.dm()?.rip.as_mut().ok_or("% Not in RIP mode")?.version = v;
            Ok(String::new())
        }
        Id::RipNetwork | Id::NoRipNetwork => {
            let a = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let net = netlabcraft_model::Rip::classful(a).addr;
            let r = c.dm()?.rip.as_mut().ok_or("% Not in RIP mode")?;
            if spec.id == Id::RipNetwork {
                if !r.networks.contains(&net) {
                    if r.networks.len() >= 256 {
                        return Err("% At most 256 network statements".into());
                    }
                    r.networks.push(net);
                    r.networks.sort();
                }
                // RIP takes the classful network, whatever was typed.
                Ok(if net == a { String::new() } else { format!("Taken as network {net} (RIP networks are classful).") })
            } else {
                let before = r.networks.len();
                r.networks.retain(|n| *n != net);
                if r.networks.len() == before { Err("% No such network statement".into()) } else { Ok(String::new()) }
            }
        }
        Id::RipPassive | Id::NoRipPassive => {
            let r = c.iface_ref(arg(0))?;
            let d = c.d()?;
            let port = d.ports.get(r.port).ok_or("% No such port")?;
            let name = r.sub.map_or(port.name.clone(), |s| format!("{}.{s}", port.name));
            let rip = c.dm()?.rip.as_mut().ok_or("% Not in RIP mode")?;
            rip.passive.retain(|p| *p != name);
            if spec.id == Id::RipPassive {
                rip.passive.push(name);
            }
            Ok(String::new())
        }
        Id::RipDefaultOriginate | Id::NoRipDefaultOriginate => {
            c.dm()?.rip.as_mut().ok_or("% Not in RIP mode")?.default_originate = spec.id == Id::RipDefaultOriginate;
            Ok(String::new())
        }
        Id::RipAutoSummary | Id::NoRipAutoSummary => {
            c.dm()?.rip.as_mut().ok_or("% Not in RIP mode")?.auto_summary = spec.id == Id::RipAutoSummary;
            Ok(String::new())
        }
        Id::ShowIpRipDatabase => {
            let st = c.sim.rip_state(c.t);
            Ok(render::rip_database(c.t, c.d()?, &st))
        }
        Id::Ipv6RouterEigrp
        | Id::NoIpv6RouterEigrp
        | Id::Ipv6EigrpIf
        | Id::NoIpv6EigrpIf
        | Id::EigrpShutdown
        | Id::NoEigrpShutdown
        | Id::ShowIpv6EigrpNeighbors
        | Id::ShowIpv6EigrpTopology
        | Id::ShowIpv6EigrpInterfaces => eigrp6::command(&mut c, spec.id, &args),
        Id::FhrpVrrpV3
        | Id::NoFhrpVrrpV3
        | Id::VrrpIp
        | Id::VrrpPriority
        | Id::NoVrrpPriority
        | Id::VrrpPreempt
        | Id::NoVrrpPreempt
        | Id::NoVrrp
        | Id::ShowVrrp
        | Id::SrVrrpTimers
        | Id::SrVrrpTimersMsec
        | Id::SrNoVrrpTimers
        | Id::SrVrrpTrack
        | Id::SrNoVrrpTrack
        | Id::SrVrrpIpv6
        | Id::SrNoVrrpIpv6
        | Id::GlbpIp
        | Id::GlbpPriority
        | Id::NoGlbpPriority
        | Id::GlbpPreempt
        | Id::NoGlbpPreempt
        | Id::GlbpBalancing
        | Id::NoGlbp
        | Id::ShowGlbp => fhrp::command(&mut c, spec.id, &args),
        Id::EigrpNetwork
        | Id::NoEigrpNetwork
        | Id::EigrpPassive
        | Id::NoEigrpPassive
        | Id::EigrpRouterId
        | Id::NoEigrpRouterId
        | Id::EigrpMaximumPaths
        | Id::NoEigrpMaximumPaths
        | Id::EigrpVariance
        | Id::NoEigrpVariance
        | Id::EigrpAutoSummary
        | Id::NoEigrpAutoSummary
            if c.cli.mode == Mode::Eigrp6 =>
        {
            eigrp6::command(&mut c, spec.id, &args)
        }
        Id::RouterEigrp if c.d()?.kind == DeviceKind::Switch && !c.d()?.ip_routing => Err("% EIGRP needs `ip routing` (multilayer switches)".into()),
        Id::RouterEigrp => {
            let n: u16 = arg(0).parse().ok().filter(|n| *n >= 1).ok_or("% The autonomous system number is 1-65535")?;
            let d = c.dm()?;
            match &d.eigrp {
                Some(e) if e.asn != n => {
                    return Err(format!("% EIGRP already runs here in AS {}; NetLabCraft runs one EIGRP process per router", e.asn));
                }
                Some(_) => {}
                None => d.eigrp = Some(netlabcraft_model::Eigrp { asn: n, ..Default::default() }),
            }
            c.cli.mode = Mode::Eigrp;
            Ok(String::new())
        }
        Id::NoRouterEigrp => {
            let d = c.dm()?;
            if d.eigrp.as_ref().is_none_or(|e| e.asn.to_string() != arg(0)) {
                return Err(format!("% No EIGRP process for AS {}", arg(0)));
            }
            d.eigrp = None;
            for v in &mut d.vrfs {
                v.eigrp = None;
            }
            Ok(String::new())
        }
        Id::EigrpNetwork | Id::NoEigrpNetwork => {
            let address = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let wildcard = match args.get(1) {
                Some(w) => {
                    let w = parse_ip(w).map_err(|e| format!("% {e}"))?;
                    if netlabcraft_core::mask_to_prefix(Ipv4Addr::from(!u32::from(w))).is_none() {
                        return Err(format!("% {w} is not a wildcard mask (the inverse of a subnet mask, such as 0.0.0.255)"));
                    }
                    Some(w)
                }
                None => None,
            };
            // Without a wildcard the statement is classful: keep the classful network.
            let address = match wildcard {
                Some(w) => Ipv4Addr::from(u32::from(address) & !u32::from(w)),
                None => netlabcraft_model::Rip::classful(address).addr,
            };
            let n = netlabcraft_model::EigrpNetwork { address, wildcard };
            let e = c.dm()?.eigrp.as_mut().ok_or("% Not in EIGRP mode")?;
            if spec.id == Id::EigrpNetwork {
                if !e.networks.contains(&n) {
                    if e.networks.len() >= netlabcraft_model::MAX_NETWORKS {
                        return Err("% At most 256 network statements".into());
                    }
                    e.networks.push(n);
                }
                Ok(String::new())
            } else {
                let before = e.networks.len();
                e.networks.retain(|x| *x != n);
                if e.networks.len() == before { Err("% No such network statement".into()) } else { Ok(String::new()) }
            }
        }
        Id::EigrpPassive | Id::NoEigrpPassive => {
            let r = c.iface_ref(arg(0))?;
            let d = c.d()?;
            let port = d.ports.get(r.port).ok_or("% No such port")?;
            let name = r.sub.map_or(port.name.clone(), |s| format!("{}.{s}", port.name));
            let e = c.dm()?.eigrp.as_mut().ok_or("% Not in EIGRP mode")?;
            e.passive.retain(|p| *p != name);
            if spec.id == Id::EigrpPassive {
                if e.passive.len() >= netlabcraft_model::MAX_NETWORKS {
                    return Err("% Too many passive interfaces".into());
                }
                e.passive.push(name);
            }
            Ok(String::new())
        }
        Id::EigrpRouterId | Id::NoEigrpRouterId => {
            let id = if spec.id == Id::EigrpRouterId { Some(parse_ip(arg(0)).map_err(|e| format!("% {e}"))?) } else { None };
            c.dm()?.eigrp.as_mut().ok_or("% Not in EIGRP mode")?.router_id = id;
            Ok(String::new())
        }
        Id::EigrpMaximumPaths | Id::NoEigrpMaximumPaths | Id::OspfMaximumPaths | Id::NoOspfMaximumPaths => {
            let n = match spec.id {
                Id::EigrpMaximumPaths | Id::OspfMaximumPaths => {
                    Some(arg(0).parse::<u8>().ok().filter(|n| (1..=16).contains(n)).ok_or("% Maximum paths is 1-16")?)
                }
                _ => None,
            };
            let d = c.dm()?;
            if matches!(spec.id, Id::EigrpMaximumPaths | Id::NoEigrpMaximumPaths) {
                d.eigrp.as_mut().ok_or("% Not in EIGRP mode")?.maximum_paths = n;
            } else {
                d.ospf.as_mut().ok_or("% Not in OSPF mode")?.maximum_paths = n;
            }
            Ok(String::new())
        }
        Id::EigrpVariance | Id::NoEigrpVariance => {
            let n = if spec.id == Id::EigrpVariance {
                Some(arg(0).parse::<u8>().ok().filter(|n| (1..=128).contains(n)).ok_or("% Variance is 1-128")?)
            } else {
                None
            };
            c.dm()?.eigrp.as_mut().ok_or("% Not in EIGRP mode")?.variance = n.filter(|n| *n > 1);
            Ok(String::new())
        }
        Id::IpHelloEigrp
        | Id::NoIpHelloEigrp
        | Id::IpHoldEigrp
        | Id::NoIpHoldEigrp
        | Id::Ipv6HelloEigrp
        | Id::NoIpv6HelloEigrp
        | Id::Ipv6HoldEigrp
        | Id::NoIpv6HoldEigrp => {
            let asn: u16 = arg(0).parse().ok().filter(|n| *n >= 1).ok_or("% The autonomous system number is 1-65535")?;
            let secs = match spec.id {
                Id::IpHelloEigrp | Id::IpHoldEigrp | Id::Ipv6HelloEigrp | Id::Ipv6HoldEigrp => {
                    Some(arg(1).parse::<u16>().ok().filter(|n| *n >= 1).ok_or("% Seconds are 1-65535")?)
                }
                _ => None,
            };
            let names: Vec<String> = match &c.cli.mode {
                Mode::Svi(v) => vec![format!("Vlan{v}")],
                Mode::Tunnel(n) => vec![format!("Tunnel{n}")],
                Mode::Loopback(n) => vec![format!("Loopback{n}")],
                Mode::Iface(ifs) => {
                    let d = c.d()?;
                    ifs.iter().filter_map(|r| d.ports.get(r.port).map(|p| r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name)))).collect()
                }
                _ => return Err("% Not in interface mode".into()),
            };
            let id = spec.id;
            let d = c.dm()?;
            for n in names {
                let e = d.eigrp_if.entry(n.clone()).or_default();
                let slot = match id {
                    Id::IpHelloEigrp | Id::NoIpHelloEigrp => &mut e.hello,
                    Id::IpHoldEigrp | Id::NoIpHoldEigrp => &mut e.hold,
                    Id::Ipv6HelloEigrp | Id::NoIpv6HelloEigrp => &mut e.hello6,
                    _ => &mut e.hold6,
                };
                match secs {
                    Some(v) => *slot = Some((asn, v)),
                    None => {
                        if slot.is_some_and(|(a, _)| a == asn) {
                            *slot = None;
                        }
                    }
                }
                if *e == netlabcraft_model::EigrpIfConf::default() {
                    d.eigrp_if.remove(&n);
                }
            }
            Ok(String::new())
        }
        Id::EigrpAutoSummary | Id::NoEigrpAutoSummary => {
            c.dm()?.eigrp.as_mut().ok_or("% Not in EIGRP mode")?.auto_summary = spec.id == Id::EigrpAutoSummary;
            Ok(String::new())
        }
        Id::ShowIpEigrpNeighbors => {
            let st = c.sim.eigrp_state(c.t);
            Ok(render::eigrp_neighbors(c.t, c.d()?, &st, c.sim.now_us()))
        }
        Id::ShowIpEigrpTopology => {
            let st = c.sim.eigrp_state(c.t);
            Ok(render::eigrp_topology(c.d()?, &st))
        }
        Id::ShowIpEigrpInterfaces => {
            let st = c.sim.eigrp_state(c.t);
            Ok(render::eigrp_interfaces(c.d()?, &st))
        }
        Id::BgpRouter
        | Id::NoBgpRouter
        | Id::BgpRouterId
        | Id::NoBgpRouterId
        | Id::BgpLogChanges
        | Id::NoBgpLogChanges
        | Id::BgpDefaultLocalPref
        | Id::NoBgpDefaultLocalPref
        | Id::BgpNeighborRemoteAs
        | Id::NoBgpNeighbor
        | Id::BgpNeighborUpdateSource
        | Id::NoBgpNeighborUpdateSource
        | Id::BgpNeighborNextHopSelf
        | Id::NoBgpNeighborNextHopSelf
        | Id::BgpNeighborShutdown
        | Id::NoBgpNeighborShutdown
        | Id::BgpNeighborDescription
        | Id::NoBgpNeighborDescription
        | Id::BgpNeighborMultihop
        | Id::NoBgpNeighborMultihop
        | Id::BgpNeighborWeight
        | Id::NoBgpNeighborWeight
        | Id::BgpNetwork
        | Id::NoBgpNetwork
        | Id::BgpRedistribute
        | Id::NoBgpRedistribute
        | Id::ShowIpBgp
        | Id::ShowIpBgpPrefix
        | Id::ShowIpBgpSummary
        | Id::ShowIpBgpNeighbors
        | Id::ClearIpBgp
        | Id::DebugIpBgp
        | Id::NoDebugIpBgp
        | Id::ClearIpBgpSoft
        | Id::BgpNeighborPrefixList
        | Id::NoBgpNeighborPrefixList
        | Id::BgpNeighborRouteMap
        | Id::NoBgpNeighborRouteMap
        | Id::BgpNeighborSendCommunity
        | Id::NoBgpNeighborSendCommunity
        | Id::BgpNeighborTimers
        | Id::NoBgpNeighborTimers
        | Id::BgpNeighborFilterList
        | Id::NoBgpNeighborFilterList
        | Id::BgpAggregate
        | Id::NoBgpAggregate
        | Id::BgpMaximumPaths
        | Id::NoBgpMaximumPaths
        | Id::ShowIpBgpCommunity
        | Id::ShowIpBgpCommunityList
        | Id::BgpNeighborRrClient
        | Id::NoBgpNeighborRrClient
        | Id::BgpClusterId
        | Id::NoBgpClusterId
        | Id::BgpConfedId
        | Id::NoBgpConfedId
        | Id::BgpConfedPeers
        | Id::NoBgpConfedPeers
        | Id::BgpNeighborDefaultOriginate
        | Id::NoBgpNeighborDefaultOriginate
        | Id::BgpNeighborPassword
        | Id::NoBgpNeighborPassword
        | Id::BgpNeighborRemovePrivate
        | Id::NoBgpNeighborRemovePrivate
        | Id::BgpNeighborLocalAs
        | Id::NoBgpNeighborLocalAs
        | Id::BgpNeighborSoftReconf
        | Id::NoBgpNeighborSoftReconf
        | Id::BgpAlwaysCompareMed
        | Id::NoBgpAlwaysCompareMed
        | Id::BgpAsPathIgnore
        | Id::NoBgpAsPathIgnore
        | Id::BgpMaximumPathsIbgp
        | Id::NoBgpMaximumPathsIbgp
        | Id::ShowIpBgpReceived
        | Id::BgpTimers
        | Id::NoBgpTimers
        | Id::BgpDampening
        | Id::NoBgpDampening
        | Id::ShowIpBgpDampened
        | Id::ShowIpBgpFlapStatistics
        | Id::ClearIpBgpDampening
        | Id::ShowIpBgpAdvertised
        | Id::ShowIpBgpNeighborRoutes
        | Id::ShowIpBgpRegexp
        | Id::ShowIpBgpFilterList
        | Id::BgpPeerGroup
        | Id::NoBgpPeerGroup
        | Id::BgpNeighborPeerGroup
        | Id::NoBgpNeighborPeerGroup
        | Id::BgpNeighborDistribute
        | Id::NoBgpNeighborDistribute
        | Id::ShowIpBgpPeerGroup => bgp::command(&mut c, spec.id, &args),
        Id::BgpOption
        | Id::NoBgpOption
        | Id::BgpNeighborOption
        | Id::NoBgpNeighborOption
        | Id::BgpNeighborActivate
        | Id::NoBgpNeighborActivate
        | Id::BgpAddressFamily
        | Id::BgpAddressFamily6
        | Id::BgpAddressFamilyVpnv4
        | Id::ShowBgpIpv6Summary
        | Id::ShowBgpIpv6Table
        | Id::ShowBgpIpv6Prefix
        | Id::ShowBgpIpv6Neighbors
        | Id::ShowBgpIpv6Advertised
        | Id::BgpExitAddressFamily
        | Id::BgpAddressFamilyOther => {
            // A plain address family, or leaving one, ends a VRF's address family.
            c.cli.vrf_ctx = None;
            bgp::option_command(&mut c, spec, &args)
        }
        Id::MplsIp
        | Id::NoMplsIp
        | Id::MplsLdpRouterId
        | Id::NoMplsLdpRouterId
        | Id::ShowIpBgpVpnv4All
        | Id::ShowIpBgpVpnv4Vrf
        | Id::ShowMplsInterfaces
        | Id::ShowMplsLdpNeighbor
        | Id::ShowMplsLdpBindings
        | Id::ShowMplsForwarding => mpls::command(&mut c, spec.id, &args),
        Id::FlowExportDestination
        | Id::NoFlowExportDestination
        | Id::FlowExportVersion
        | Id::NoFlowExportVersion
        | Id::FlowIngress
        | Id::NoFlowIngress
        | Id::ShowIpFlowExport
        | Id::ShowIpCacheFlow
        | Id::ClearIpFlowStats => netflow::command(&mut c, spec.id, &args),
        Id::Prefix6ListLine
        | Id::NoPrefix6List
        | Id::NoPrefix6ListLine
        | Id::ShowIpv6PrefixList
        | Id::RmMatchAddress6
        | Id::NoRmMatchAddress6
        | Id::RmSetNextHop6
        | Id::NoRmSetNextHop6 => policy6::command(&mut c, spec.id, &args),
        Id::PrefixListLine
        | Id::NoPrefixList
        | Id::NoPrefixListLine
        | Id::ShowIpPrefixList
        | Id::ShowRouteMap
        | Id::RouteMapEnter
        | Id::NoRouteMap
        | Id::RmMatchAddress
        | Id::NoRmMatchAddress
        | Id::RmMatchMetric
        | Id::NoRmMatchMetric
        | Id::RmMatchTag
        | Id::NoRmMatchTag
        | Id::RmSetTag
        | Id::NoRmSetTag
        | Id::RmSetDampening
        | Id::NoRmSetDampening
        | Id::RmSetLocalPref
        | Id::NoRmSetLocalPref
        | Id::RmSetMetric
        | Id::NoRmSetMetric
        | Id::RmSetMetricType
        | Id::NoRmSetMetricType
        | Id::RmSetWeight
        | Id::NoRmSetWeight
        | Id::RmSetPrepend
        | Id::NoRmSetPrepend
        | Id::RmSetNextHop
        | Id::NoRmSetNextHop
        | Id::RmSetOrigin
        | Id::NoRmSetOrigin
        | Id::CommunityListLine
        | Id::ExtCommunityListLine
        | Id::NoExtCommunityList
        | Id::ShowIpExtCommunityList
        | Id::RmMatchExtCommunity
        | Id::NoRmMatchExtCommunity
        | Id::RmSetExtCommunity
        | Id::NoRmSetExtCommunity
        | Id::NoCommunityList
        | Id::AsPathListLine
        | Id::NoAsPathList
        | Id::BgpCommunityNewFormat
        | Id::NoBgpCommunityNewFormat
        | Id::ShowIpCommunityList
        | Id::ShowIpAsPathList
        | Id::RmMatchCommunity
        | Id::NoRmMatchCommunity
        | Id::RmMatchAsPath
        | Id::NoRmMatchAsPath
        | Id::RmSetCommunity
        | Id::NoRmSetCommunity => policy::command(&mut c, spec.id, &args),
        Id::Bandwidth | Id::NoBandwidth => {
            let bw = if spec.id == Id::Bandwidth {
                Some(arg(0).parse::<u32>().ok().filter(|b| (1..=10_000_000).contains(b)).ok_or("% Bandwidth is 1-10000000 kbit/s")?)
            } else {
                None
            };
            c.each_if(|p, _| {
                p.bandwidth = bw;
                Ok(())
            })
        }
        Id::Delay | Id::NoDelay => {
            let delay = if spec.id == Id::Delay {
                Some(arg(0).parse::<u32>().ok().filter(|b| (1..=16_777_215).contains(b)).ok_or("% Delay is 1-16777215 tens of microseconds")?)
            } else {
                None
            };
            c.each_if(|p, _| {
                p.delay = delay;
                Ok(())
            })
        }
        Id::RouterOspf if c.d()?.kind == DeviceKind::Switch && !c.d()?.ip_routing => Err("% OSPF needs `ip routing` (multilayer switches)".into()),
        Id::RouterOspf => {
            let n: u16 = arg(0).parse().ok().filter(|n| *n >= 1).ok_or("% The process id is 1-65535")?;
            let d = c.dm()?;
            match &mut d.ospf {
                Some(o) if o.process != n => {
                    return Err(format!("% OSPF process {} already runs here; NetLabCraft runs one process per router", o.process));
                }
                Some(_) => {}
                None => d.ospf = Some(Ospf { process: n, ..Ospf::default() }),
            }
            c.cli.mode = Mode::Ospf;
            Ok(String::new())
        }
        Id::NoRouterOspf => {
            let d = c.dm()?;
            if d.ospf.as_ref().is_some_and(|o| o.process.to_string() == arg(0)) {
                d.ospf = None;
                Ok(String::new())
            } else {
                Err(format!("% No OSPF process {}", arg(0)))
            }
        }
        Id::OspfNetwork | Id::NoOspfNetwork => {
            let address = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let wildcard = parse_ip(arg(1)).map_err(|e| format!("% {e}"))?;
            let area: u32 = arg(2).parse().map_err(|_| "% The area is a number")?;
            if netlabcraft_core::mask_to_prefix(Ipv4Addr::from(!u32::from(wildcard))).is_none() {
                return Err(format!("% {wildcard} is not a wildcard mask (the inverse of a subnet mask, such as 0.0.0.255)"));
            }
            let o = c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?;
            let n = OspfNetwork { address, wildcard, area };
            if spec.id == Id::OspfNetwork {
                if !o.networks.contains(&n) {
                    if o.networks.len() >= 256 {
                        return Err("% At most 256 network statements".into());
                    }
                    o.networks.push(n);
                }
                Ok(String::new())
            } else {
                let before = o.networks.len();
                o.networks.retain(|x| *x != n);
                if o.networks.len() == before { Err("% No such network statement".into()) } else { Ok(String::new()) }
            }
        }
        Id::OspfRouterId | Id::NoOspfRouterId => {
            let id = if spec.id == Id::OspfRouterId { Some(parse_ip(arg(0)).map_err(|e| format!("% {e}"))?) } else { None };
            if c.cli.mode == Mode::Ospf6 {
                c.dm()?.ospf6.as_mut().ok_or("% Not in OSPFv3 mode")?.router_id = id;
            } else {
                c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?.router_id = id;
            }
            Ok(String::new())
        }
        Id::OspfTimersThrottleSpf | Id::NoOspfTimersThrottleSpf => {
            let o = c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?;
            if spec.id == Id::NoOspfTimersThrottleSpf {
                o.spf_throttle = None;
                return Ok(String::new());
            }
            let ms = |i: usize| arg(i).parse::<u32>().ok().filter(|n| *n <= 600_000).ok_or("% Milliseconds: 0-600000".to_string());
            let (start, hold, max) = (ms(0)?, ms(1)?, ms(2)?);
            if max < hold {
                return Err("% The longest wait must be at least the hold interval".into());
            }
            o.spf_throttle = Some((start, hold, max));
            Ok(String::new())
        }
        Id::OspfPassive | Id::NoOspfPassive if c.cli.mode == Mode::Ospf => routing::ospf_passive(&mut c, spec.id == Id::OspfPassive, arg(0)),
        Id::OspfPassive | Id::NoOspfPassive => {
            let r = c.iface_ref(arg(0))?;
            let d = c.d()?;
            let port = d.ports.get(r.port).ok_or("% No such port")?;
            let name = r.sub.map_or(port.name.clone(), |s| format!("{}.{s}", port.name));
            let add = spec.id == Id::OspfPassive;
            let six = c.cli.mode == Mode::Ospf6;
            let d = c.dm()?;
            let list = if six {
                &mut d.ospf6.as_mut().ok_or("% Not in OSPFv3 mode")?.passive
            } else {
                &mut d.ospf.as_mut().ok_or("% Not in OSPF mode")?.passive
            };
            list.retain(|p| *p != name);
            if add {
                list.push(name);
            }
            Ok(String::new())
        }
        Id::OspfDefaultOriginate | Id::NoOspfDefaultOriginate => {
            let on = spec.id == Id::OspfDefaultOriginate;
            if c.cli.mode == Mode::Ospf6 {
                c.dm()?.ospf6.as_mut().ok_or("% Not in OSPFv3 mode")?.default_originate = on;
            } else {
                c.dm()?.ospf.as_mut().ok_or("% Not in OSPF mode")?.default_originate = on;
            }
            Ok(String::new())
        }
        Id::Ipv6RouterOspf => {
            let n: u16 = arg(0).parse().ok().filter(|n| *n >= 1).ok_or("% The process id is 1-65535")?;
            let d = c.dm()?;
            match &d.ospf6 {
                Some(o) if o.process != n => {
                    return Err(format!("% OSPFv3 process {} already runs here; NetLabCraft runs one process per router", o.process));
                }
                Some(_) => {}
                None => d.ospf6 = Some(netlabcraft_model::Ospf6 { process: n, ..Default::default() }),
            }
            let note = if netlabcraft_sim::ospf6::router_id(d).is_none() {
                "OSPFv3 needs a router ID: give one with `router-id A.B.C.D` (there's no IPv4 address to take it from)."
            } else {
                ""
            };
            c.cli.mode = Mode::Ospf6;
            Ok(note.into())
        }
        Id::NoIpv6RouterOspf => {
            let d = c.dm()?;
            if d.ospf6.as_ref().is_none_or(|o| o.process.to_string() != arg(0)) {
                return Err(format!("% No OSPFv3 process {}", arg(0)));
            }
            d.ospf6 = None;
            Ok(String::new())
        }
        Id::Ipv6OspfArea | Id::NoIpv6OspfArea => {
            let process: u16 = arg(0).parse().ok().filter(|n| *n >= 1).ok_or("% The process id is 1-65535")?;
            let area: u32 = arg(1).parse().map_err(|_| "% Area number 0-4294967295")?;
            let add = spec.id == Id::Ipv6OspfArea;
            c.each_v6(|v6, _, _| {
                if add {
                    v6.ospf = Some((process, area));
                } else if v6.ospf == Some((process, area)) {
                    v6.ospf = None;
                }
                Ok(())
            })
        }
        Id::Ospfv3AuthIpsec | Id::Ospfv3AuthNull | Id::NoOspfv3Auth => {
            let auth = match spec.id {
                Id::Ospfv3AuthIpsec => Some(ospf6_auth(arg(0), arg(1), arg(2))?),
                Id::Ospfv3AuthNull => Some(netlabcraft_model::Ospf6Auth::Null),
                _ => None,
            };
            c.each_v6(|v6, _, _| {
                v6.ospf_auth = auth.clone();
                Ok(())
            })
        }
        Id::Ospf6AreaAuthIpsec | Id::Ospf6AreaAuthNull | Id::NoOspf6AreaAuth => {
            let area: u32 = arg(0).parse().map_err(|_| "% Area number 0-4294967295")?;
            let auth = match spec.id {
                Id::Ospf6AreaAuthIpsec => Some(ospf6_auth(arg(1), arg(2), arg(3))?),
                Id::Ospf6AreaAuthNull => Some(netlabcraft_model::Ospf6Auth::Null),
                _ => None,
            };
            let o = c.dm()?.ospf6.as_mut().ok_or("% Not in OSPFv3 mode")?;
            match auth {
                Some(a) => {
                    o.area_auth.insert(area, a);
                }
                None => {
                    o.area_auth.remove(&area);
                }
            }
            Ok(String::new())
        }
        Id::ShowIpv6OspfNeighbor => {
            let st = c.sim.ospf6_state(c.t);
            Ok(render::ospf6_neighbors(c.t, c.d()?, &st))
        }
        Id::ShowIpv6Ospf => {
            let st = c.sim.ospf6_state(c.t);
            Ok(render::ospf6_summary(c.d()?, &st))
        }
        Id::ShowOspfNeighbor => {
            let st = c.sim.ospf_state(c.t);
            let all = render::ospf_neighbors(c.t, c.d()?, &st, &*c.sim);
            let want = arg(0).trim();
            if want.is_empty() {
                return Ok(all);
            }
            // `show ip ospf neighbor 2.2.2.2` or `… gi0/1`: the header and the matching rows.
            let key = match parse_ip(want) {
                Ok(_) => want.to_string(),
                Err(_) => {
                    let r = c.iface_ref(want)?;
                    let d = c.d()?;
                    d.ports.get(r.port).map(|p| ifname::short(&p.name)).ok_or("% No such interface")?
                }
            };
            let rows: Vec<&str> = all
                .lines()
                .filter(|l| {
                    l.starts_with("Neighbour ID") || l.split_whitespace().any(|w| w == key) || (l.starts_with("Not a neighbour") && l.contains(&key))
                })
                .collect();
            if rows.iter().all(|l| l.starts_with("Neighbour ID")) {
                return Ok(format!("% No OSPF neighbour matches {want}"));
            }
            Ok(rows.join("\n"))
        }
        Id::IpPolicyRouteMap
        | Id::NoIpPolicyRouteMap
        | Id::IpLocalPolicy
        | Id::NoIpLocalPolicy
        | Id::ShowIpPolicy
        | Id::RmMatchLength
        | Id::NoRmMatchLength
        | Id::RmSetDefaultNextHop
        | Id::NoRmSetDefaultNextHop
        | Id::RmSetInterface
        | Id::NoRmSetInterface
        | Id::RmSetPrecedence
        | Id::NoRmSetPrecedence
        | Id::RmSetDscp
        | Id::NoRmSetDscp
        | Id::RmSetNextHopVerify => pbr::command(&mut c, spec.id, &args),
        Id::ShowIpProtocols => {
            let st = c.sim.ospf_state(c.t);
            let rs = c.sim.rip_state(c.t);
            let es = c.sim.eigrp_state(c.t);
            let w = arg(0).trim().to_ascii_lowercase();
            if !w.is_empty() {
                if !"summary".starts_with(&w) {
                    return Err("% show ip protocols, or show ip protocols summary".into());
                }
                let text = render::ip_protocols_summary(c.d()?, &st, &rs, &es);
                let view = c.sim.bgp_state(c.t);
                return Ok(bgp::with_protocol(c.d()?, &view, text));
            }
            let text = render::ip_protocols(c.d()?, &st, &rs, &es);
            let view = c.sim.bgp_state(c.t);
            Ok(bgp::with_protocol(c.d()?, &view, text))
        }
        Id::HelperAddress | Id::NoHelperAddress => {
            let target =
                if args.first().is_some_and(|a| !a.trim().is_empty()) { Some(parse_ip(arg(0).trim()).map_err(|e| format!("% {e}"))?) } else { None };
            let add = spec.id == Id::HelperAddress;
            let edit = |list: &mut Vec<Ipv4Addr>| match (add, target) {
                (true, Some(a)) if !list.contains(&a) && list.len() < 8 => list.push(a),
                (true, _) => {}
                (false, Some(a)) => list.retain(|x| *x != a),
                (false, None) => list.clear(),
            };
            if let Mode::Svi(v) = c.cli.mode {
                edit(&mut c.dm()?.svi_mut(v).ok_or("% Too many VLAN interfaces")?.helpers);
                return Ok(String::new());
            }
            c.each_if(|p, sub| {
                edit(match sub {
                    Some(s) => &mut s.helpers,
                    None => &mut p.helpers,
                });
                Ok(())
            })
        }
        Id::NoInterfaceVlan => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let d = c.dm()?;
            let before = d.svis.len();
            d.svis.retain(|s| s.vlan != v);
            if d.svis.len() == before { Err(format!("% There is no interface vlan {v}")) } else { Ok(String::new()) }
        }
        Id::DefaultGateway => {
            let g = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            c.dm()?.gateway = Some(g);
            Ok(String::new())
        }
        Id::NoDefaultGateway => {
            c.dm()?.gateway = None;
            Ok(String::new())
        }
        Id::IpAddress => c.ip_address(arg(0), arg(1)),
        Id::NoIpAddress => c.each_if(|p, sub| {
            match sub {
                Some(s) => s.ip = None,
                None => {
                    p.ip = None;
                    p.dhcp = false;
                    p.dhcp_router = None;
                }
            }
            Ok(())
        }),
        Id::IpAddressDhcp => {
            let l2 = c.d()?.switchport_names();
            c.each_if(|p, sub| {
                if sub.is_some() {
                    return Err("% `ip address dhcp` goes on the physical interface here".into());
                }
                if l2.contains(&p.name) {
                    return Err(format!("% {} is a switch port: `no switchport` first", p.name));
                }
                p.dhcp = true;
                p.ip = None;
                p.dhcp_router = None;
                Ok(())
            })?;
            Ok(dhcp_leases(c.t, c.sim, c.dev).join("\n"))
        }
        Id::Shutdown | Id::NoShutdown => {
            let down = spec.id == Id::Shutdown;
            c.each_if(|p, sub| {
                match sub {
                    Some(s) => s.shutdown = down,
                    None => {
                        p.shutdown = down;
                        // shutdown / no shutdown is how an err-disabled port comes back.
                        p.err_disabled = false;
                        p.l2.err_cause = None;
                    }
                }
                Ok(())
            })?;
            let notice = c.link_notice();
            if down {
                return Ok(notice);
            }
            // An IPv6 client interface asks for its address once it comes up.
            Ok([notice, routing::ipv6_client_retry(&mut c)].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("\n"))
        }
        Id::Description => {
            let text: String = arg(0).chars().take(MAX_DESCRIPTION).collect();
            c.each_if(|p, sub| {
                match sub {
                    Some(s) => s.description = text.clone(),
                    None => p.description = text.clone(),
                }
                Ok(())
            })
        }
        Id::NoDescription => c.each_if(|p, sub| {
            match sub {
                Some(s) => s.description.clear(),
                None => p.description.clear(),
            }
            Ok(())
        }),
        Id::SwModeAccess | Id::SwModeTrunk | Id::SwModeDynAuto | Id::SwModeDynDesirable => {
            let mode = match spec.id {
                Id::SwModeTrunk => SwitchportMode::Trunk,
                Id::SwModeDynAuto => SwitchportMode::DynamicAuto,
                Id::SwModeDynDesirable => SwitchportMode::DynamicDesirable,
                _ => SwitchportMode::Access,
            };
            c.each_if(|p, _| {
                if mode != SwitchportMode::Access && p.port_security.is_some() {
                    return Err(format!("% {} has port security: it stays an access port", p.name));
                }
                p.switchport.mode = mode;
                Ok(())
            })
        }
        Id::SwNonegotiate | Id::NoSwNonegotiate => {
            let on = spec.id == Id::SwNonegotiate;
            c.each_if(|p, _| {
                if on && matches!(p.switchport.mode, SwitchportMode::DynamicAuto | SwitchportMode::DynamicDesirable) {
                    return Err(format!("% {} negotiates its mode: set `switchport mode access` or `trunk` first", p.name));
                }
                p.switchport.nonegotiate = on;
                Ok(())
            })
        }
        Id::SwAccessVlan => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let created = {
                let d = c.dm()?;
                let new = !d.vlans.contains_key(&v);
                d.vlans.entry(v).or_insert_with(|| Device::default_vlan_name(v));
                new
            };
            c.each_if(|p, _| {
                p.switchport.access_vlan = v;
                Ok(())
            })?;
            Ok(if created { format!("VLAN {v} did not exist; created it.") } else { String::new() })
        }
        Id::NoSwAccessVlan => c.each_if(|p, _| {
            p.switchport.access_vlan = VlanId::DEFAULT;
            Ok(())
        }),
        Id::SwNativeVlan | Id::NoSwNativeVlan => {
            let v = if spec.id == Id::SwNativeVlan { arg(0).parse::<VlanId>().map_err(|e| format!("% {e}"))? } else { VlanId::DEFAULT };
            c.each_if(|p, _| {
                p.switchport.native_vlan = v;
                Ok(())
            })
        }
        Id::SwAllowed => {
            let spec_text = arg(0).to_string();
            c.each_if(|p, _| {
                p.switchport.allowed = allowed_list(&p.switchport.allowed, &spec_text)?;
                Ok(())
            })
        }
        Id::NoSwAllowed => c.each_if(|p, _| {
            p.switchport.allowed = VlanSet::all();
            Ok(())
        }),
        Id::Encapsulation => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let Mode::Iface(ifs) = &c.cli.mode else { return Err("% Not in interface mode".into()) };
            let ifs = ifs.clone();
            let d = c.dm()?;
            for r in ifs {
                let port = d.ports.get_mut(r.port).ok_or("% No such port")?;
                if port.subifs.iter().any(|s| Some(s.number) != r.sub && s.vlan == Some(v)) {
                    return Err(format!("% VLAN {v} is already used by another subinterface of {}", port.name));
                }
                let s = r.sub.and_then(|n| port.subif_mut(n)).ok_or("% Encapsulation applies to subinterfaces")?;
                s.vlan = Some(v);
            }
            Ok(String::new())
        }
        Id::EnableSecret if arg(0).split_whitespace().next().is_some_and(|w| w.eq_ignore_ascii_case("level")) => {
            // `enable secret level 7 PASSWORD`, typed where the free text took it.
            let rest: Vec<&str> = arg(0).split_whitespace().skip(1).collect();
            let (n, pw) = rest.split_first().ok_or("% enable secret level <1-15> PASSWORD")?;
            aaa::command(&mut c, Id::EnableSecretLevel, &[(*n).to_string(), pw.join(" ")])
        }
        Id::EnableSecret => {
            let hash = match password_words(arg(0)) {
                (Some("5"), Some(h)) if h.starts_with("$pc$") => h.to_string(),
                (Some("5"), _) => return Err("% Give the secret itself, or a hash NetLabCraft wrote (`$pc$…`)".into()),
                (_, Some(plain)) => {
                    c.check_length(plain)?;
                    secret_hash(plain)
                }
                _ => return Err("% Give a password".into()),
            };
            c.dm()?.access.enable_secret = Some(hash);
            Ok(String::new())
        }
        Id::EnablePassword => {
            let p = line_password(arg(0))?;
            c.check_length(&p)?;
            c.dm()?.access.enable_password = Some(p);
            Ok(String::new())
        }
        Id::NoEnableSecret => {
            c.dm()?.access.enable_secret = None;
            Ok(String::new())
        }
        Id::NoEnablePassword => {
            c.dm()?.access.enable_password = None;
            Ok(String::new())
        }
        Id::LineConsole => {
            if arg(0) != "0" {
                return Err("% There is one console line: `line console 0`".into());
            }
            c.cli.mode = Mode::Line(false);
            c.cli.async_lines = None;
            Ok(String::new())
        }
        Id::LineVty => {
            let nums: Vec<u32> =
                arg(0).split_whitespace().map(|n| n.parse::<u32>().map_err(|_| format!("% `{n}` is not a line number"))).collect::<Result<_, _>>()?;
            if nums.is_empty() || nums.len() > 2 || nums.iter().any(|n| *n > 15) {
                return Err("% vty lines are 0-15: `line vty 0 4` or `line vty 0 15`".into());
            }
            c.cli.mode = Mode::Line(true);
            c.cli.async_lines = None;
            Ok(String::new())
        }
        Id::LinePassword | Id::NoLinePassword | Id::Login | Id::NoLogin => {
            let Mode::Line(vty) = c.cli.mode else { return Err("% Not in line mode".into()) };
            let pw = if spec.id == Id::LinePassword { Some(line_password(arg(0))?) } else { None };
            if let Some(p) = &pw {
                c.check_length(p)?;
            }
            let d = c.dm()?;
            let line = if vty { &mut d.access.vty } else { &mut d.access.console };
            match spec.id {
                Id::LinePassword => line.password = pw,
                Id::NoLinePassword => line.password = None,
                Id::Login => line.login = true,
                _ => line.login = false,
            }
            let warn = line.login && line.password.is_none();
            Ok(if warn { "Login is on but the line has no password yet: it won't ask for one until you set it.".into() } else { String::new() })
        }
        Id::Accepted => Ok("Accepted (not simulated yet).".into()),
        Id::Knob | Id::NoKnob => knobs::command(&mut c, spec, &args),
        Id::ShowTerminal
        | Id::ShowLine
        | Id::ShowCdpInterface
        | Id::ShowMacAging
        | Id::More
        | Id::Pwd
        | Id::ShowSnmpCommunity
        | Id::ShowSnmpHost
        | Id::ShowSnmpGroup
        | Id::ShowSnmpUser => sweep::command(&mut c, spec.id, &args),
        Id::BannerMotd => {
            let text = arg(0);
            let mut chars = text.chars();
            let Some(delim) = chars.next() else {
                return Err("% Give the message between two delimiters: banner motd #Authorised users only#".into());
            };
            let body: String = chars.collect();
            let msg = body.split(delim).next().unwrap_or("").chars().take(2_000).collect::<String>();
            c.dm()?.access.banner_motd = msg;
            Ok(String::new())
        }
        Id::NoBannerMotd => {
            c.dm()?.access.banner_motd.clear();
            Ok(String::new())
        }
        Id::ServicePasswordEncryption | Id::NoServicePasswordEncryption => {
            c.dm()?.access.password_encryption = spec.id == Id::ServicePasswordEncryption;
            Ok(String::new())
        }
        Id::DomainLookup | Id::NoDomainLookup => {
            c.dm()?.access.no_domain_lookup = spec.id == Id::NoDomainLookup;
            Ok(String::new())
        }
        Id::DhcpPool => {
            let name: String = arg(0).chars().take(32).collect();
            let d = c.dm()?;
            if !d.dhcp_pools.iter().any(|p| p.name == name) {
                if d.dhcp_pools.len() >= MAX_DHCP_POOLS {
                    return Err(format!("% At most {MAX_DHCP_POOLS} pools"));
                }
                d.dhcp_pools.push(DhcpPool { name: name.clone(), ..DhcpPool::default() });
            }
            c.cli.mode = Mode::DhcpPool(name);
            Ok(String::new())
        }
        Id::NoDhcpPool => {
            let d = c.dm()?;
            let before = d.dhcp_pools.len();
            d.dhcp_pools.retain(|p| p.name != arg(0));
            if d.dhcp_pools.len() == before { Err(format!("% No pool named {}", arg(0))) } else { Ok(String::new()) }
        }
        Id::DhcpExcluded | Id::NoDhcpExcluded => {
            let ips: Vec<Ipv4Addr> = arg(0).split_whitespace().map(|w| parse_ip(w).map_err(|e| format!("% {e}"))).collect::<Result<_, _>>()?;
            let (a, b) = match ips.as_slice() {
                [a] => (*a, *a),
                [a, b] if u32::from(*a) <= u32::from(*b) => (*a, *b),
                [_, _] => return Err("% The first address must not be above the second".into()),
                _ => return Err("% Give one address, or the first and last of a range".into()),
            };
            let d = c.dm()?;
            if spec.id == Id::DhcpExcluded {
                if !d.dhcp_excluded.contains(&(a, b)) {
                    if d.dhcp_excluded.len() >= MAX_DHCP_POOLS {
                        return Err(format!("% At most {MAX_DHCP_POOLS} excluded ranges"));
                    }
                    d.dhcp_excluded.push((a, b));
                }
            } else {
                d.dhcp_excluded.retain(|r| *r != (a, b));
            }
            Ok(String::new())
        }
        Id::DhcpNetwork | Id::DhcpDefaultRouter | Id::DhcpDns => {
            let Mode::DhcpPool(name) = c.cli.mode.clone() else { return Err("% Not in DHCP pool mode".into()) };
            let first = parse_ip(arg(0)).map_err(|e| format!("% {e}"))?;
            let network = if spec.id == Id::DhcpNetwork {
                let n = Ipv4Net::with_mask(first, parse_ip(arg(1)).map_err(|e| format!("% {e}"))?).map_err(|e| format!("% {e}"))?;
                Some(n.network())
            } else {
                None
            };
            let d = c.dm()?;
            let pool = d.dhcp_pools.iter_mut().find(|p| p.name == name).ok_or("% The pool was deleted")?;
            match spec.id {
                Id::DhcpNetwork => pool.network = network,
                Id::DhcpDefaultRouter => pool.default_router = Some(first),
                _ => pool.dns = Some(first),
            }
            Ok(String::new())
        }
        Id::StpPriority | Id::NoStpPriority | Id::StpRoot => {
            let set = VlanSet::parse_list(arg(0)).map_err(|e| format!("% {e}"))?;
            let pri: Option<u16> = match spec.id {
                Id::StpPriority => {
                    let p: u16 = arg(1).parse().map_err(|_| "% The priority is a number, 0-61440")?;
                    if p > 61_440 || !p.is_multiple_of(4096) {
                        return Err("% The priority is a multiple of 4096 from 0 to 61440".into());
                    }
                    Some(p)
                }
                Id::StpRoot => match arg(1).to_ascii_lowercase().as_str() {
                    "primary" => Some(24_576),
                    "secondary" => Some(28_672),
                    _ => return Err("% `root primary` or `root secondary`".into()),
                },
                _ => None,
            };
            let d = c.dm()?;
            for v in set.iter() {
                match pri {
                    Some(p) => {
                        d.stp_priority.insert(v, p);
                    }
                    None => {
                        d.stp_priority.remove(&v);
                    }
                }
            }
            Ok(String::new())
        }
        Id::Portfast | Id::NoPortfast => {
            let on = spec.id == Id::Portfast;
            c.each_if(|p, _| {
                p.portfast = on;
                Ok(())
            })?;
            Ok(if on { "Portfast is for ports facing a single host: on a port to another switch it risks a loop.".into() } else { String::new() })
        }
        Id::ShowStp => {
            let d = c.d()?.clone();
            let vlans: Vec<VlanId> = d.vlans.keys().copied().collect();
            let mut out = Vec::new();
            for v in vlans {
                let tree = c.sim.spanning_tree(c.t, v).clone();
                if tree.bridges.contains_key(&d.id) {
                    out.push(render::spanning_tree(c.t, c.sim, &d, v, &tree));
                }
            }
            Ok(if out.is_empty() { "No VLAN has a port in a spanning tree yet.".into() } else { out.join("\n\n") })
        }
        Id::ShowStpRoot | Id::ShowStpBridge | Id::ShowStpBlocked => {
            let d = c.d()?.clone();
            let vlans: Vec<VlanId> = d.vlans.keys().copied().collect();
            let mut trees = Vec::new();
            for v in vlans {
                let tree = c.sim.spanning_tree(c.t, v).clone();
                if tree.bridges.contains_key(&d.id) {
                    trees.push((v, tree));
                }
            }
            Ok(match spec.id {
                Id::ShowStpRoot => render::stp_root(c.t, &d, &trees),
                Id::ShowStpBridge => render::stp_bridge(&d, &trees),
                _ => render::stp_blocked(c.t, &d, &trees),
            })
        }
        Id::ShowStpVlan => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let d = c.d()?.clone();
            if !d.vlans.contains_key(&v) {
                return Err(format!("% VLAN {v} does not exist on this switch"));
            }
            let tree = c.sim.spanning_tree(c.t, v).clone();
            Ok(render::spanning_tree(c.t, c.sim, &d, v, &tree))
        }
        Id::ShowDhcpBinding => Ok(render::dhcp_bindings(c.sim, c.d()?)),
        Id::ShowDhcpPool => {
            let name = arg(0).trim();
            render::dhcp_pools(c.sim, c.d()?, Some(name).filter(|n| !n.is_empty()))
        }
        Id::ClearDhcpBinding => match arg(0).trim() {
            "*" => {
                c.sim.clear_leases(c.dev);
                Ok(String::new())
            }
            a => {
                let ip = parse_ip(a).map_err(|_| "% `*` for every lease, or one leased address".to_string())?;
                if c.sim.clear_lease(c.dev, ip) { Ok(String::new()) } else { Err(format!("% {ip} is not leased")) }
            }
        },
        Id::ShowDhcpConflict => Ok(render::dhcp_conflicts(c.sim, c.d()?)),
        Id::ShowDhcpStats => Ok(render::dhcp_stats(c.sim, c.d()?)),
        Id::ClearDhcpConflict => {
            if arg(0).trim() != "*" {
                return Err("% `clear ip dhcp conflict *`".into());
            }
            c.sim.clear_dhcp_conflicts(c.dev);
            Ok(String::new())
        }
        Id::ClearDhcpStats => {
            c.sim.clear_dhcp_stats(c.dev);
            Ok(String::new())
        }
        Id::DebugDhcpPacket | Id::NoDebugDhcpPacket => {
            let on = spec.id == Id::DebugDhcpPacket;
            c.sim.set_dhcp_packet_debug(c.dev, on);
            Ok(if on { "DHCP packet debugging is on: every message the server handles is reported." } else { "DHCP packet debugging is off." }.into())
        }
        Id::DhcpLease | Id::NoDhcpLease | Id::DhcpDomain | Id::NoDhcpDomain => {
            let Mode::DhcpPool(name) = c.cli.mode.clone() else { return Err("% Not in DHCP pool mode".into()) };
            let lease = if spec.id == Id::DhcpLease { Some(parse_lease(arg(0))?) } else { None };
            let domain: String = arg(0).chars().take(64).collect();
            if spec.id == Id::DhcpDomain && !domain.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '.') {
                return Err("% A domain name has letters, digits, `-` and `.`".into());
            }
            let pool = c.dm()?.dhcp_pools.iter_mut().find(|p| p.name == name).ok_or("% The pool was deleted")?;
            match spec.id {
                Id::DhcpLease | Id::NoDhcpLease => pool.lease_secs = lease,
                Id::DhcpDomain => pool.domain = Some(domain),
                _ => pool.domain = None,
            }
            Ok(String::new())
        }
        Id::VlanName | Id::NoVlanName => {
            let Mode::Vlan(ids) = &c.cli.mode else { return Err("% Not in VLAN mode".into()) };
            let ids = ids.clone();
            let name: String = arg(0).split_whitespace().next().unwrap_or("").chars().take(32).collect();
            let d = c.dm()?;
            vtp_may_edit(d, &ids)?;
            let before = d.vlans.clone();
            for v in ids {
                let n = if spec.id == Id::VlanName { name.clone() } else { Device::default_vlan_name(v) };
                d.vlans.insert(v, n);
            }
            vtp_bump(d, &before);
            Ok(String::new())
        }
    }
}

/// `lease DAYS [HOURS [MINUTES]]` or `lease infinite`, in seconds (`u32::MAX`: infinite).
fn parse_lease(rest: &str) -> Result<u32, String> {
    let words: Vec<&str> = rest.split_whitespace().collect();
    if let [w] = words.as_slice()
        && w.eq_ignore_ascii_case("infinite")
    {
        return Ok(u32::MAX);
    }
    let usage = "% lease DAYS [HOURS [MINUTES]] (0-365, 0-23, 0-59) or lease infinite";
    if words.is_empty() || words.len() > 3 {
        return Err(usage.into());
    }
    let mut secs = 0u32;
    for (w, (max, unit)) in words.iter().zip([(365u32, 86_400u32), (23, 3_600), (59, 60)]) {
        let n: u32 = w.parse().map_err(|_| usage.to_string())?;
        if n > max {
            return Err(usage.into());
        }
        secs = secs.saturating_add(n.saturating_mul(unit));
    }
    if secs == 0 {
        return Err("% A lease lasts at least a minute".into());
    }
    Ok(secs)
}

/// Whether a word is all digits.
fn is_number(w: &str) -> bool {
    !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit())
}

/// An access-list sequence number (1 to 2147483647).
fn parse_seq(w: &str) -> Result<u32, String> {
    match w.parse::<u32>() {
        Ok(n) if (1..=acl::MAX_SEQ).contains(&n) => Ok(n),
        _ => Err(format!("% `{w}` is not a sequence number (1-{})", acl::MAX_SEQ)),
    }
}

/// Parses an access-list line after the list name: `permit|deny <src>` (standard) or
/// `permit|deny <proto> <src> [<port>] <dst> [<port>]` (extended).
fn parse_acl_entry(words: &[&str], extended: bool) -> Result<acl::AclEntry, String> {
    let mut it = words.iter().copied().peekable();
    let permit = match it.next().map(str::to_ascii_lowercase).as_deref() {
        Some("permit") => true,
        Some("deny") => false,
        _ => return Err("% A line starts with `permit` or `deny`".into()),
    };
    let proto = if extended {
        let w = it.next().ok_or("% Give a protocol: ip, icmp, tcp, udp, gre, esp, ahp or ospf")?;
        acl::AclProto::from_name(w).ok_or_else(|| format!("% `{w}` is not a protocol NetLabCraft knows (ip, icmp, tcp, udp, gre, esp, ahp, ospf)"))?
    } else {
        acl::AclProto::Ip
    };
    let addr = |it: &mut std::iter::Peekable<std::iter::Copied<std::slice::Iter<'_, &str>>>| -> Result<acl::AclAddr, String> {
        let w = it.next().ok_or("% Give an address: any, host A.B.C.D, or A.B.C.D wildcard")?;
        if w.eq_ignore_ascii_case("any") {
            return Ok(acl::AclAddr::ANY);
        }
        if w.eq_ignore_ascii_case("host") {
            let a = parse_ip(it.next().ok_or("% `host` needs an address")?).map_err(|e| format!("% {e}"))?;
            return Ok(acl::AclAddr::host(a));
        }
        let a = parse_ip(w).map_err(|e| format!("% {e}"))?;
        let wildcard = match it.peek().and_then(|n| parse_ip(n).ok()) {
            Some(wc) => {
                it.next();
                wc
            }
            None => Ipv4Addr::UNSPECIFIED,
        };
        Ok(acl::AclAddr { addr: a, wildcard })
    };
    let ports = |it: &mut std::iter::Peekable<std::iter::Copied<std::slice::Iter<'_, &str>>>| -> Result<Option<acl::PortMatch>, String> {
        let Some(op) = it.peek().map(|w| w.to_ascii_lowercase()) else { return Ok(None) };
        let num = |w: Option<&str>| -> Result<u16, String> {
            let w = w.ok_or("% Give a port")?;
            port_number(w).ok_or_else(|| format!("% `{w}` is not a port"))
        };
        let m = match op.as_str() {
            "eq" | "neq" | "lt" | "gt" => {
                it.next();
                let n = num(it.next())?;
                match op.as_str() {
                    "eq" => acl::PortMatch::Eq(n),
                    "neq" => acl::PortMatch::Neq(n),
                    "lt" => acl::PortMatch::Lt(n),
                    _ => acl::PortMatch::Gt(n),
                }
            }
            "range" => {
                it.next();
                let (a, b) = (num(it.next())?, num(it.next())?);
                acl::PortMatch::Range(a.min(b), a.max(b))
            }
            _ => return Ok(None),
        };
        Ok(Some(m))
    };
    let src = addr(&mut it)?;
    let with_ports = matches!(proto, acl::AclProto::Tcp | acl::AclProto::Udp);
    let src_port = if extended && with_ports { ports(&mut it)? } else { None };
    let (dst, dst_port) = if extended {
        let d = addr(&mut it)?;
        (d, if with_ports { ports(&mut it)? } else { None })
    } else {
        (acl::AclAddr::ANY, None)
    };
    let mut entry = acl::AclEntry { src_port, dst_port, ..acl::AclEntry::new(permit, proto, src, dst) };
    while let Some(w) = it.next() {
        let lw = w.to_ascii_lowercase();
        match lw.as_str() {
            "log" => entry.log = true,
            "established" if extended && proto == acl::AclProto::Tcp => entry.established = true,
            _ if extended && proto == acl::AclProto::Icmp && entry.icmp_type.is_none() && acl::icmp_spec_from_name(w).is_some() => {
                let (ty, code) = acl::icmp_spec_from_name(w).unwrap_or((0, None));
                entry.icmp_type = Some(ty);
                entry.icmp_code = code;
                // `permit icmp any any 3 4`: a number type may be followed by a code.
                if code.is_none()
                    && w.parse::<u8>().is_ok()
                    && let Some(c) = it.peek().and_then(|n| n.parse::<u8>().ok())
                {
                    entry.icmp_code = Some(c);
                    it.next();
                }
            }
            _ => return Err(format!("% Unexpected `{w}` at the end of the line")),
        }
    }
    Ok(entry)
}

/// A port by number or by its usual name.
fn port_number(w: &str) -> Option<u16> {
    w.parse().ok().or(match w.to_ascii_lowercase().as_str() {
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "domain" => Some(53),
        "bootps" => Some(67),
        "bootpc" => Some(68),
        "tftp" => Some(69),
        "www" | "http" => Some(80),
        "pop3" => Some(110),
        "snmp" => Some(161),
        "https" => Some(443),
        _ => None,
    })
}

/// `vlan 10`, `vlan10`, `Vlan 10`: `Some(Ok(id))`; another interface name: `None`.
fn vlan_iface(text: &str) -> Option<Result<VlanId, String>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();
    let num = lower.strip_prefix("vlan").or_else(|| lower.strip_prefix("vl"))?;
    Some(num.parse::<VlanId>().map_err(|e| format!("% {e}")))
}

/// `[type] password`: the type word (`0`, `5`, `7`) if present, and the password.
fn password_words(text: &str) -> (Option<&str>, Option<&str>) {
    let mut w = text.split_whitespace();
    match (w.next(), w.next()) {
        (Some(t @ ("0" | "5" | "7")), Some(p)) => (Some(t), Some(p)),
        (Some(p), _) => (None, Some(p)),
        (None, _) => (None, None),
    }
}

/// A line or enable password as typed: plain, `0 plain`, or `7 <obscured>` (as NetLabCraft
/// writes it with `service password-encryption`).
fn line_password(text: &str) -> Result<String, String> {
    match password_words(text) {
        (Some("7"), Some(o)) => unobscure(o).ok_or_else(|| "% That is not an obscured password NetLabCraft wrote".to_string()),
        (Some("5"), _) => Err("% Type-5 hashes are for `enable secret` only".into()),
        (_, Some(p)) => Ok(p.chars().take(64).collect()),
        _ => Err("% Give a password".into()),
    }
}

/// `switchport trunk allowed vlan` argument: `all`, `none`, `add L`, `remove L`, `except L` or `L`.
fn allowed_list(current: &VlanSet, text: &str) -> Result<VlanSet, String> {
    let mut words = text.split_whitespace();
    let first = words.next().unwrap_or("");
    let rest: String = words.collect::<Vec<_>>().join("");
    let parse = |s: &str| VlanSet::parse_list(s).map_err(|e| format!("% {e}"));
    Ok(match first.to_ascii_lowercase().as_str() {
        "add" => {
            let mut s = current.clone();
            s.union(&parse(&rest)?);
            s
        }
        "remove" => {
            let mut s = current.clone();
            s.subtract(&parse(&rest)?);
            s
        }
        "except" => {
            let mut s = VlanSet::all();
            s.subtract(&parse(&rest)?);
            s
        }
        _ => parse(&text.split_whitespace().collect::<String>())?,
    })
}

struct Ctx<'a> {
    t: &'a mut Topology,
    sim: &'a mut Sim,
    dev: DeviceId,
    cli: &'a mut Cli,
}

impl Ctx<'_> {
    fn d(&self) -> Result<&Device, String> {
        self.t.device(self.dev).ok_or_else(|| "% That device no longer exists".to_string())
    }

    fn dm(&mut self) -> Result<&mut Device, String> {
        self.t.device_mut(self.dev).ok_or_else(|| "% That device no longer exists".to_string())
    }

    fn acl_add(&mut self, name: &str, extended: bool, entry: acl::AclEntry) -> R {
        let d = self.dm()?;
        if !d.acls.iter().any(|a| a.name == name) {
            if d.acls.len() >= acl::MAX_ACLS {
                return Err(format!("% At most {} access lists", acl::MAX_ACLS));
            }
            d.acls.push(acl::Acl::new(name, extended));
        }
        let list = d.acls.iter_mut().find(|a| a.name == name).ok_or("% No such list")?;
        if list.entries.len() >= acl::MAX_ENTRIES {
            return Err(format!("% At most {} lines per list", acl::MAX_ENTRIES));
        }
        if list.extended != extended {
            return Err(format!("% {name} is a{} list", if list.extended { "n extended" } else { " standard" }));
        }
        Ok(match list.insert(entry)? {
            Some(seq) => {
                format!("Line {seq} already holds this rule, so nothing was added (type it with a sequence number to repeat it)")
            }
            None => String::new(),
        })
    }

    /// Adds (or with `add` false removes) a remark on a list, creating the list if needed.
    fn acl_remark(&mut self, name: &str, extended: bool, text: &str, add: bool) -> R {
        let text: String = text.trim().chars().take(100).collect();
        let d = self.dm()?;
        if !add {
            let list = d.acls.iter_mut().find(|a| a.name == name).ok_or_else(|| format!("% No access list {name}"))?;
            let before = list.remarks.len();
            list.remarks.retain(|r| *r != text);
            return if list.remarks.len() == before { Err("% No such remark".into()) } else { Ok(String::new()) };
        }
        if text.is_empty() {
            return Err("% Give the remark's text".into());
        }
        if !d.acls.iter().any(|a| a.name == name) {
            if d.acls.len() >= acl::MAX_ACLS {
                return Err(format!("% At most {} access lists", acl::MAX_ACLS));
            }
            d.acls.push(acl::Acl::new(name, extended));
        }
        let list = d.acls.iter_mut().find(|a| a.name == name).ok_or("% No such list")?;
        if list.remarks.len() >= acl::MAX_REMARKS {
            return Err(format!("% At most {} remarks per list", acl::MAX_REMARKS));
        }
        if !list.remarks.contains(&text) {
            list.remarks.push(text);
        }
        Ok(String::new())
    }

    /// Ends the session: back to user mode, asking for the line password again if set.
    fn logout(&mut self) -> R {
        self.cli.mode = Mode::User;
        self.cli.logged_in = false;
        self.cli.enable_prompt = None;
        Ok(format!("Session ended.\n\n{}", greeting(self.t, self.dev)).trim_end().to_string())
    }

    fn set_mode(&mut self, m: Mode) -> R {
        self.cli.mode = m;
        Ok(String::new())
    }

    /// Resolves an interface name on this device.
    fn iface_ref(&self, name: &str) -> Result<IfRef, String> {
        let d = self.d()?;
        let parsed = ifname::parse(name).ok_or_else(|| format!("% `{name}` is not an interface name"))?;
        let port = d.port_index(&parsed.port_name()).ok_or_else(|| format!("% {} has no interface {}", d.name, parsed.port_name()))?;
        if parsed.sub.is_some() && d.kind != DeviceKind::Router {
            return Err("% Subinterfaces exist only on routers".into());
        }
        Ok(IfRef { port, sub: parsed.sub })
    }

    /// `f0/1 - 4, f0/7, g0/1-2`
    fn iface_range(&self, text: &str) -> Result<Vec<IfRef>, String> {
        let mut out = Vec::new();
        for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let compact: String = item.chars().filter(|c| !c.is_whitespace()).collect();
            match compact.rsplit_once('-') {
                Some((start, end)) if !start.is_empty() => {
                    let first = ifname::parse(start).ok_or_else(|| format!("% `{start}` is not an interface name"))?;
                    let last: u32 = end.parse().map_err(|_| format!("% `{end}` is not a port number"))?;
                    let from = *first.numbers.last().ok_or("% Bad range")?;
                    if last < from || first.sub.is_some() {
                        return Err(format!("% Bad range `{item}`"));
                    }
                    for n in from..=last {
                        let mut name = first.clone();
                        if let Some(x) = name.numbers.last_mut() {
                            *x = n;
                        }
                        out.push(self.iface_ref(&name.port_name())?);
                        if out.len() > MAX_RANGE {
                            return Err(format!("% A range selects at most {MAX_RANGE} interfaces"));
                        }
                    }
                }
                _ => out.push(self.iface_ref(&compact)?),
            }
        }
        out.dedup();
        if out.is_empty() { Err("% No interfaces given".into()) } else { Ok(out) }
    }

    /// Applies `f` to every interface of the current interface mode.
    fn each_if(&mut self, mut f: impl FnMut(&mut netlabcraft_model::Port, Option<&mut netlabcraft_model::SubIf>) -> Result<(), String>) -> R {
        let Mode::Iface(ifs) = &self.cli.mode else { return Err("% Not in interface mode".into()) };
        let ifs = ifs.clone();
        let d = self.dm()?;
        for r in ifs {
            let port = d.ports.get_mut(r.port).ok_or("% No such port")?;
            match r.sub {
                Some(n) => {
                    let mut sub = port.subif(n).cloned().ok_or("% No such subinterface")?;
                    f(port, Some(&mut sub))?;
                    if let Some(s) = port.subif_mut(n) {
                        *s = sub;
                    }
                }
                None => f(port, None)?,
            }
        }
        Ok(String::new())
    }

    /// The names of the interfaces the mode configures (`GigabitEthernet0/0`, `…0/0.10`,
    /// `Vlan10`).
    fn mode_iface_names(&self) -> Result<Vec<String>, String> {
        if let Mode::Svi(v) = &self.cli.mode {
            return Ok(vec![format!("Vlan{v}")]);
        }
        let Mode::Iface(ifs) = &self.cli.mode else { return Err("% Not in interface mode".into()) };
        let d = self.d()?;
        Ok(ifs.iter().filter_map(|r| d.ports.get(r.port).map(|p| r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name)))).collect())
    }

    /// `security passwords min-length`: a new password must be at least that long.
    fn check_length(&self, password: &str) -> Result<(), String> {
        match self.d()?.access.min_password_len {
            Some(n) if password.chars().count() < usize::from(n) => {
                Err(format!("% Password too short: at least {n} characters (security passwords min-length)"))
            }
            _ => Ok(()),
        }
    }

    /// Applies `f` to the IPv6 settings of each interface the mode is on (ports, subinterfaces
    /// or a VLAN interface), with the MAC address and name of the interface.
    fn each_v6(&mut self, mut f: impl FnMut(&mut netlabcraft_model::Ipv6Conf, netlabcraft_core::MacAddr, &str) -> Result<(), String>) -> R {
        if let Mode::Svi(v) = self.cli.mode {
            let d = self.dm()?;
            let mac = netlabcraft_sim::svi_mac(d);
            let svi = d.svi_mut(v).ok_or("% Too many VLAN interfaces")?;
            f(&mut svi.ipv6, mac, &format!("Vlan{v}"))?;
            return Ok(String::new());
        }
        if let Mode::Loopback(n) = self.cli.mode {
            let d = self.dm()?;
            let mac = netlabcraft_core::MacAddr::local(d.id, 0xfffc);
            let lo = d.loopback_mut(n).ok_or("% Too many loopback interfaces")?;
            f(&mut lo.ipv6, mac, &format!("Loopback{n}"))?;
            return Ok(String::new());
        }
        let l2 = self.d()?.switchport_names();
        self.each_if(|p, sub| {
            if l2.contains(&p.name) {
                return Err(format!("% {} is a switch port: IPv6 goes on a VLAN interface, or `no switchport` first", p.name));
            }
            match sub {
                Some(s) => {
                    let name = format!("{}.{}", p.name, s.number);
                    f(&mut s.ipv6, p.mac, &name)
                }
                None => {
                    let name = p.name.clone();
                    f(&mut p.ipv6, p.mac, &name)
                }
            }
        })
    }

    /// The names of the interfaces the mode is on.
    fn v6_names(&self) -> Vec<String> {
        match &self.cli.mode {
            Mode::Svi(v) => vec![format!("Vlan{v}")],
            Mode::Loopback(n) => vec![format!("Loopback{n}")],
            Mode::Iface(ifs) => self.d().map_or(Vec::new(), |d| {
                ifs.iter()
                    .filter_map(|r| {
                        let p = d.ports.get(r.port)?;
                        Some(r.sub.map_or(p.name.clone(), |n| format!("{}.{n}", p.name)))
                    })
                    .collect()
            }),
            _ => Vec::new(),
        }
    }

    /// After `shutdown` / `no shutdown`: the resulting state of each interface.
    fn link_notice(&self) -> String {
        let (Mode::Iface(ifs), Ok(d)) = (&self.cli.mode, self.d()) else { return String::new() };
        ifs.iter()
            .filter_map(|r| {
                let p = d.ports.get(r.port)?;
                let (name, admin_down) = match r.sub.and_then(|n| p.subif(n)) {
                    Some(s) => (format!("{}.{}", p.name, s.number), s.shutdown || p.shutdown),
                    None => (p.name.clone(), p.shutdown),
                };
                let state = if admin_down {
                    "administratively down"
                } else if port_up(self.t, netlabcraft_model::End { device: d.id, port: r.port }) {
                    "up"
                } else if self.t.peer(netlabcraft_model::End { device: d.id, port: r.port }).is_none() {
                    "down (no cable)"
                } else {
                    "down (the far end is shut down)"
                };
                Some(format!("{name} is now {state}"))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn ip_address(&mut self, addr: &str, mask: &str) -> R {
        let net = Ipv4Net::with_mask(parse_ip(addr).map_err(|e| format!("% {e}"))?, parse_ip(mask).map_err(|e| format!("% {e}"))?)
            .map_err(|e| format!("% {e}"))?;
        if net.is_network_or_broadcast() {
            return Err(format!("% {} is the network or broadcast address of {}", net.addr, net.network()));
        }
        let Mode::Iface(ifs) = &self.cli.mode else { return Err("% Not in interface mode".into()) };
        let [r] = ifs.as_slice() else { return Err("% Set addresses one interface at a time".into()) };
        let r = *r;
        let d = self.d()?;
        if d.is_switchport(r.port) {
            return Err("% This is a switch port: `no switchport` first (multilayer switches), or address a VLAN interface".into());
        }
        // Addresses may repeat across VRFs: only interfaces of the same table can overlap.
        let my_name = d.ports.get(r.port).map(|p| r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name))).unwrap_or_default();
        let my_vrf = d.vrf_of(&my_name);
        if let Some(l) = d.loopbacks.iter().find(|l| d.vrf_of(&l.name()) == my_vrf && l.ip.is_some_and(|ip| ip.overlaps(net))) {
            return Err(format!("% {} overlaps {}", net.network(), l.name()));
        }
        // VLAN interfaces count too on a switch.
        if let Some(s) = d.svis.iter().find(|s| d.vrf_of(&format!("Vlan{}", s.vlan)) == my_vrf && s.ip.is_some_and(|ip| ip.overlaps(net))) {
            return Err(format!("% {} overlaps Vlan{}", net.network(), s.vlan));
        }
        // No two interfaces of one router on overlapping subnets.
        for (i, p) in d.ports.iter().enumerate() {
            let others = std::iter::once((None, p.ip)).chain(p.subifs.iter().map(|s| (Some(s.number), s.ip)));
            for (sub, ip) in others {
                let name = sub.map_or(p.name.clone(), |n| format!("{}.{n}", p.name));
                if let Some(ip) = ip
                    && !(i == r.port && sub == r.sub)
                    && d.vrf_of(&name) == my_vrf
                    && ip.overlaps(net)
                {
                    return Err(format!("% {} overlaps {} on {name}", net.network(), ip.network()));
                }
            }
        }
        if let Some(n) = r.sub
            && d.ports.get(r.port).and_then(|p| p.subif(n)).is_none_or(|s| s.vlan.is_none())
        {
            return Err("% Set `encapsulation dot1Q <vlan>` (on the firewall: `vlan <vlan>`) on the subinterface first".into());
        }
        self.each_if(|p, sub| {
            match sub {
                Some(s) => s.ip = Some(net),
                None => p.ip = Some(net),
            }
            Ok(())
        })
    }

    fn ip_route(&mut self, net: &str, mask: &str, target: Option<&str>, add: bool) -> R {
        if self.d()?.kind == DeviceKind::Switch && !self.d()?.ip_routing {
            return Err("% Static routes need `ip routing` (multilayer switches); a plain switch uses `ip default-gateway`".into());
        }
        let n = Ipv4Net::with_mask(parse_ip(net).map_err(|e| format!("% {e}"))?, parse_ip(mask).map_err(|e| format!("% {e}"))?)
            .map_err(|e| format!("% {e}"))?;
        if n.network() != n {
            return Err(format!("% {n} has host bits set; the network is {}", n.network()));
        }
        let (target, permanent, track) = match target {
            Some(t) => {
                let (rest, permanent, track) = routing::split_route_flags(t)?;
                (Some(rest), permanent, track)
            }
            None => (None, false, None),
        };
        let target = target.as_deref();
        let (target, distance, tag) = match target {
            Some(t) => {
                let (t, tag) = routing::split_tag(t)?;
                let (rest, distance) = routing::split_distance(&t)?;
                (Some(rest).filter(|r| !r.is_empty()), distance, tag)
            }
            None => (None, None, 0),
        };
        let via = match target.as_deref() {
            None => None,
            Some(t) => Some(match t.parse::<Ipv4Addr>() {
                Ok(a) => NextHop::Address(a),
                Err(_) if netlabcraft_model::pppoe::dialer_number(t).is_some() => {
                    let n = netlabcraft_model::pppoe::dialer_number(t).unwrap_or(0);
                    if self.d()?.kind != DeviceKind::Router {
                        return Err("% Dialer interfaces exist only on routers".into());
                    }
                    NextHop::Interface(format!("Dialer{n}"))
                }
                Err(_) if netlabcraft_model::vpn::tunnel_number(t).is_some() => {
                    let n = netlabcraft_model::vpn::tunnel_number(t).unwrap_or(0);
                    if self.d()?.kind != DeviceKind::Router {
                        return Err("% Tunnel interfaces exist only on routers".into());
                    }
                    NextHop::Interface(format!("Tunnel{n}"))
                }
                Err(_) => {
                    let r = self.iface_ref(t)?;
                    let d = self.d()?;
                    let p = d.ports.get(r.port).ok_or("% No such port")?;
                    NextHop::Interface(r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name)))
                }
            }),
        };
        let d = self.dm()?;
        if add {
            let Some(via) = via else { return Err("% Give a next-hop address or an exit interface".into()) };
            let route = StaticRoute { net: n, via, distance, tag };
            let key = netlabcraft_model::track::route_key(&route.net, &route.via);
            if track.is_some() && d.track.route_track.len() >= netlabcraft_model::track::MAX_BOUND_ROUTES {
                return Err("% Too many routes follow a tracked object".into());
            }
            // One route per network and next hop: typing it again changes its distance.
            d.routes.retain(|r| !(r.net == route.net && r.via == route.via));
            if !d.routes.contains(&route) {
                if d.routes.len() >= MAX_ROUTES {
                    return Err(format!("% At most {MAX_ROUTES} static routes"));
                }
                d.routes.push(route);
                d.routes.sort();
            }
            d.track.route_track.remove(&key);
            d.track.permanent.remove(&key);
            if let Some(id) = track {
                d.track.route_track.insert(key.clone(), id);
            }
            if permanent {
                d.track.permanent.insert(key);
            }
        } else {
            let gone: Vec<String> = d
                .routes
                .iter()
                .filter(|r| r.net == n && via.as_ref().is_none_or(|v| *v == r.via))
                .map(|r| netlabcraft_model::track::route_key(&r.net, &r.via))
                .collect();
            let before = d.routes.len();
            d.routes.retain(|r| !(r.net == n && via.as_ref().is_none_or(|v| *v == r.via)));
            if d.routes.len() == before {
                return Err("% No such static route".into());
            }
            for key in gone {
                d.track.route_track.remove(&key);
                d.track.permanent.remove(&key);
            }
        }
        Ok(String::new())
    }

    /// `copy … ftp: <address> [file]` and `copy ftp: … <address> <file>`, as the `ip ftp` user.
    fn ftp_copy(&mut self, upload: bool, line: &str, rest: &str) -> R {
        use netlabcraft_sim::ftp::FtpOp;
        let words: Vec<&str> = rest.split_whitespace().collect();
        let (addr, file) = match words.as_slice() {
            [a] => (*a, None),
            [a, f] => (*a, Some(f.to_string())),
            _ => return Err("% Give the server's address and the file name".into()),
        };
        let server = parse_ip(addr).map_err(|e| format!("% {e}"))?;
        let d = self.d()?.clone();
        let (user, pass) = d.ftp_login.clone().ok_or("% Set the account first: ip ftp username <name>, ip ftp password <password>")?;
        let startup = line.contains("startup-config");
        if upload {
            let name = file.unwrap_or_else(|| format!("{}-confg", d.name.to_lowercase()));
            let text = if startup { d.startup.clone().ok_or("% No startup-config to copy")? } else { render::running_config(&d) };
            let r = self.sim.ftp(self.t, self.dev, server, &user, &pass, &FtpOp::Put(name.clone(), text.clone().into_bytes()));
            crate::host::apply_ftp_changes(self.t, self.sim);
            r.map_err(|e| format!("% {e}"))?;
            Ok(format!("Copied {} bytes to ftp://{server}/{name}", text.len()))
        } else {
            let name = file.ok_or("% Give the file name to copy")?;
            let (_, bytes) = self.sim.ftp(self.t, self.dev, server, &user, &pass, &FtpOp::Get(name.clone())).map_err(|e| format!("% {e}"))?;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if startup {
                self.dm()?.startup = Some(text.clone());
                Ok(format!("Copied {} bytes from ftp://{server}/{name} to startup-config", text.len()))
            } else {
                let failed = apply_config(self.t, self.sim, self.dev, &text);
                let mut out = format!("Merged {} bytes from ftp://{server}/{name} into the running configuration", text.len());
                for f in failed.iter().take(10) {
                    out.push_str(&format!("\n% {f}"));
                }
                Ok(out)
            }
        }
    }

    /// `copy … tftp: <address> [file]` and `copy tftp: … <address> <file>` (or `tftp://a/file`).
    fn tftp_copy(&mut self, upload: bool, line: &str, rest: &str) -> R {
        let words: Vec<&str> = rest.split_whitespace().collect();
        let (addr, file) = match words.as_slice() {
            [url] if url.to_ascii_lowercase().starts_with("tftp://") => {
                let u = url.get(7..).unwrap_or("");
                let (a, f) = u.split_once('/').unwrap_or((u, ""));
                (a.to_string(), (!f.is_empty()).then(|| f.to_string()))
            }
            [a] => (a.to_string(), None),
            [a, f] => (a.to_string(), Some(f.to_string())),
            _ => return Err("% Give the server's address and the file name".into()),
        };
        let server = parse_ip(&addr).map_err(|e| format!("% {e}"))?;
        let startup = line.contains("startup-config");
        let d = self.d()?.clone();
        if upload {
            let name = file.unwrap_or_else(|| format!("{}-confg", d.name.to_lowercase()));
            let text = if startup { d.startup.clone().ok_or("% No startup-config to copy")? } else { render::running_config(&d) };
            self.sim.tftp_put(self.t, self.dev, server, &name, text.as_bytes()).map_err(|e| format!("% {e}"))?;
            keep_on_tftp_server(self.t, server, &name, &text);
            Ok(format!("Copied {} bytes to tftp://{server}/{name}", text.len()))
        } else {
            let name = file.ok_or("% Give the file name to copy")?;
            let bytes = self.sim.tftp_get(self.t, self.dev, server, &name).map_err(|e| format!("% {e}"))?;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if startup {
                self.dm()?.startup = Some(text.clone());
                Ok(format!("Copied {} bytes from tftp://{server}/{name} to startup-config", text.len()))
            } else {
                let failed = apply_config(self.t, self.sim, self.dev, &text);
                let mut out = format!("Merged {} bytes from tftp://{server}/{name} into the running configuration", text.len());
                for f in failed.iter().take(10) {
                    out.push_str(&format!("\n% {f}"));
                }
                Ok(out)
            }
        }
    }

    /// The `<next hop and/or interface>` part of `ipv6 route`.
    fn route6_via(&self, rest: &str) -> Result<(Option<String>, Option<std::net::Ipv6Addr>), String> {
        let words: Vec<&str> = rest.split_whitespace().collect();
        let addr = |w: &str| w.parse::<std::net::Ipv6Addr>().map_err(|_| format!("% `{w}` is not an IPv6 address"));
        match words.as_slice() {
            [w] if w.contains(':') => {
                let nh = addr(w)?;
                if netlabcraft_core::Ipv6Net::is_link_local(nh) {
                    return Err("% A link-local next hop needs its interface: `ipv6 route P/L <interface> FE80::X`".into());
                }
                Ok((None, Some(nh)))
            }
            [i] => Ok((Some(self.port_name(i)?), None)),
            [i, w] => Ok((Some(self.port_name(i)?), Some(addr(w)?))),
            _ => Err("% Give a next hop, an interface, or an interface and a next hop".into()),
        }
    }

    fn port_name(&self, name: &str) -> Result<String, String> {
        let r = self.iface_ref(name)?;
        if r.sub.is_some() {
            return Err("% IPv6 on subinterfaces is not simulated yet".into());
        }
        self.d()?.ports.get(r.port).map(|p| p.name.clone()).ok_or_else(|| "% No such port".into())
    }

    /// `ping A [repeat N] [size S] [source IF|A.B.C.D] [timeout T]` (keywords may be shortened).
    fn ping_extended(&mut self, target: &str, rest: &str) -> R {
        let words: Vec<&str> = rest.split_whitespace().collect();
        let mut opts = PingOptions::default();
        let mut i = 0;
        let usage = "% ping A.B.C.D [repeat N] [size S] [source INTERFACE|A.B.C.D] [timeout SECONDS] [df-bit]";
        while let Some(w) = words.get(i) {
            let lw = w.to_ascii_lowercase();
            if lw.len() >= 2 && "df-bit".starts_with(&lw) {
                opts.df = true;
                i += 1;
                continue;
            }
            let key = ["repeat", "size", "source", "timeout"].into_iter().find(|k| !lw.is_empty() && k.starts_with(&lw)).ok_or(usage)?;
            let v = *words.get(i + 1).ok_or(usage)?;
            match key {
                "repeat" => opts.count = v.parse().ok().filter(|n| (1..=1000).contains(n)).ok_or("% Repeat count must be 1-1000")?,
                // The size counts the IP and ICMP headers (28 bytes); the rest is data.
                "size" => opts.size = v.parse::<usize>().ok().filter(|n| (36..=18_024).contains(n)).ok_or("% Datagram size 36-18024")? - 28,
                "timeout" => opts.timeout_us = v.parse::<u64>().ok().filter(|n| *n <= 3_600).ok_or("% Timeout 0-3600 seconds")?.max(1) * 1_000_000,
                _ => {
                    let d = self.d()?;
                    let addrs = netlabcraft_sim::l3_ifaces(d);
                    let src = match parse_ip(v) {
                        Ok(a) => addrs.iter().find(|i| i.net.addr == a).map(|i| i.net.addr),
                        Err(_) => {
                            let r = self.iface_ref(v)?;
                            let d = self.d()?;
                            let name = d.ports.get(r.port).map(|p| r.sub.map_or(p.name.clone(), |s| format!("{}.{s}", p.name))).unwrap_or_default();
                            addrs.iter().find(|i| i.name == name).map(|i| i.net.addr)
                        }
                    };
                    opts.source = Some(src.ok_or_else(|| format!("% `{v}` is not an address of an interface that is up here"))?);
                }
            }
            i += 2;
        }
        if let Ok(dst6) = target.parse::<std::net::Ipv6Addr>() {
            if opts.source.is_some() {
                return Err("% `source` is for IPv4 pings".into());
            }
            let probes = self.sim.ping6(self.t, self.dev, dst6, opts).map_err(|e| format!("% {e}"))?;
            return Ok(render::ping(dst6.into(), &probes, opts));
        }
        let dst = parse_ip(target).map_err(|e| format!("% {e}"))?;
        let probes = self.sim.ping(self.t, self.dev, dst, opts).map_err(|e| format!("% {e}"))?;
        Ok(render::ping(dst.into(), &probes, opts))
    }

    /// A name typed where an address goes: the device's own host table first, then its DNS server.
    /// Returns the address as text and the line that says how the name was resolved.
    fn name_to_address(&mut self, target: &str) -> Result<(String, String), String> {
        let t = target.trim();
        if t.parse::<std::net::IpAddr>().is_ok() || !t.chars().any(|ch| ch.is_ascii_alphabetic()) {
            return Ok((t.to_string(), String::new()));
        }
        let d = self.d()?;
        if let Some((_, a)) = d.access.hosts.iter().find(|(n, _)| n.eq_ignore_ascii_case(t)) {
            return Ok((a.to_string(), format!("Translating \"{t}\"...static [OK]\n")));
        }
        let (Some(server), false) = (d.dns, d.access.no_domain_lookup) else {
            return Err("% Unrecognized host or address, or protocol not running.".into());
        };
        let name = match &d.access.domain_name {
            Some(dn) if !t.contains('.') => format!("{t}.{dn}"),
            _ => t.to_string(),
        };
        let a = self.sim.dns_resolve(self.t, self.dev, &name).map_err(|e| format!("% {e}"))?;
        Ok((a.to_string(), format!("Translating \"{t}\"...domain server ({server}) [OK]\n")))
    }

    fn ping(&mut self, target: &str, count: u16, data: Option<usize>) -> R {
        let (target, said) = self.name_to_address(target)?;
        let out = self.ping_address(&target, count, data)?;
        Ok(format!("{said}{out}"))
    }

    fn ping_address(&mut self, target: &str, count: u16, data: Option<usize>) -> R {
        let mut opts = PingOptions { count, ..PingOptions::default() };
        if let Some(n) = data {
            opts.size = n;
        }
        if let Ok(dst6) = target.parse::<std::net::Ipv6Addr>() {
            let probes = self.sim.ping6(self.t, self.dev, dst6, opts).map_err(|e| format!("% {e}"))?;
            return Ok(render::ping(dst6.into(), &probes, opts));
        }
        let dst = parse_ip(target).map_err(|e| format!("% {e}"))?;
        let probes = self.sim.ping(self.t, self.dev, dst, opts).map_err(|e| format!("% {e}"))?;
        Ok(render::ping(dst.into(), &probes, opts))
    }

    fn traceroute(&mut self, target: &str) -> R {
        let (target, said) = self.name_to_address(target)?;
        let out = self.traceroute_address(&target)?;
        Ok(format!("{said}{out}"))
    }

    fn traceroute_address(&mut self, target: &str) -> R {
        self.traceroute_with(target, 30, 2_000_000)
    }

    fn traceroute_with(&mut self, target: &str, max_hops: u8, timeout_us: u64) -> R {
        if let Ok(dst6) = target.parse::<std::net::Ipv6Addr>() {
            let hops = self.sim.traceroute6(self.t, self.dev, dst6, max_hops, timeout_us).map_err(|e| format!("% {e}"))?;
            return Ok(render::traceroute(dst6.into(), &hops));
        }
        let dst = parse_ip(target).map_err(|e| format!("% {e}"))?;
        let hops = self.sim.traceroute(self.t, self.dev, dst, max_hops, timeout_us).map_err(|e| format!("% {e}"))?;
        Ok(render::traceroute(dst.into(), &hops))
    }

    fn reload(&mut self) -> R {
        // Configuration register 0x2142 (password recovery): start without the saved
        // configuration, which stays in NVRAM.
        let skip = self.d()?.nvram.register() == netlabcraft_model::mgmt::CONFREG_SKIP_STARTUP;
        let startup = if skip { None } else { self.d()?.startup.clone() };
        let d = self.dm()?;
        if d.vlan_dat_deleted {
            d.vlans.clear();
            d.vlan_dat_deleted = false;
            d.ensure_default_vlan();
        }
        self.dm()?.reset_config();
        self.sim.reset_device(self.dev);
        self.cli.mode = Mode::User;
        self.cli.logged_in = false;
        self.cli.enable_prompt = None;
        match startup {
            Some(cfg) => {
                let failed = apply_config(self.t, self.sim, self.dev, &cfg);
                let mut out = "Restarted with the saved configuration.".to_string();
                for f in failed {
                    out.push_str(&format!("\n% startup-config: {f}"));
                }
                Ok(out)
            }
            None if skip => {
                self.sim.topology_changed(self.t);
                Ok("Restarted without reading the saved configuration (configuration register 0x2142); it is still in NVRAM.".into())
            }
            None => {
                self.sim.topology_changed(self.t);
                Ok("Restarted with factory settings (no saved configuration).".into())
            }
        }
    }
}

/// Stores a file a device sent with TFTP on the server that has that address.
pub(crate) fn keep_on_tftp_server(t: &mut Topology, server: Ipv4Addr, name: &str, text: &str) {
    if let Some(sd) = t.devices.iter_mut().find(|x| x.kind == DeviceKind::Server && x.ports.iter().any(|p| p.ip.is_some_and(|n| n.addr == server))) {
        let files = &mut sd.services.tftp.files;
        files.retain(|f| f.name != name);
        if files.len() < netlabcraft_model::services::MAX_ITEMS {
            files.push(netlabcraft_model::services::WebFile {
                name: name.to_string(),
                content: text.chars().take(netlabcraft_model::services::MAX_FILE).collect(),
            });
        }
    }
}

/// `port-channel 1`, `Port-channel1`, `po1`: the group number, if the name is a port channel.
fn port_channel(name: &str) -> Option<Result<u16, String>> {
    let compact: String = name.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    let digits = ["port-channel", "port-chan", "port-ch", "po"].iter().find_map(|p| compact.strip_prefix(p))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(
        digits
            .parse::<u16>()
            .ok()
            .filter(|n| (1..=netlabcraft_model::MAX_CHANNEL_GROUP).contains(n))
            .ok_or_else(|| "% Port channels are 1-48".to_string()),
    )
}

/// Whether this switch may change these VLANs under its VTP mode.
fn vtp_may_edit(d: &Device, ids: &[VlanId]) -> Result<(), String> {
    use netlabcraft_model::VtpMode;
    if d.vtp.mode == VtpMode::Client {
        return Err("% This switch is a VTP client: VLANs are changed on a server of the domain".into());
    }
    if d.vtp.mode == VtpMode::Server && ids.iter().any(|v| v.get() > netlabcraft_model::VTP_MAX_VLAN) {
        return Err("% VLANs 1006-4094 need `vtp mode transparent`".into());
    }
    Ok(())
}

/// A server's VLAN database changed: one revision more, so the domain takes it.
fn vtp_bump(d: &mut Device, before: &std::collections::BTreeMap<VlanId, String>) {
    if d.vtp.mode == netlabcraft_model::VtpMode::Server && d.vlans != *before {
        d.vtp.revision = d.vtp.revision.saturating_add(1);
    }
}

/// The AH settings an `ospfv3 authentication ipsec spi N md5|sha1 [0] KEY` line gives: the SPI is
/// at least 256 (the lower numbers are reserved), the key is hexadecimal, 32 digits for md5 and
/// 40 for sha1.
fn ospf6_auth(spi: &str, alg: &str, key: &str) -> Result<netlabcraft_model::Ospf6Auth, String> {
    use netlabcraft_model::{Ospf6Auth, Ospf6AuthAlg};
    let spi: u32 = spi.parse().ok().filter(|n| *n >= 256).ok_or("% The SPI is 256-4294967295")?;
    let alg = match alg.to_ascii_lowercase().as_str() {
        "md5" => Ospf6AuthAlg::Md5,
        "sha1" => Ospf6AuthAlg::Sha1,
        _ => return Err("% The algorithm is md5 or sha1".into()),
    };
    let mut words = key.split_whitespace();
    let first = words.next().unwrap_or("");
    let text = if first == "0" {
        words.next().unwrap_or("")
    } else if first == "7" {
        return Err("% Encrypted (type 7) keys are not read: give the key as hexadecimal digits".into());
    } else {
        first
    };
    let want = if alg == Ospf6AuthAlg::Md5 { 32 } else { 40 };
    if text.len() != want || !text.chars().all(|ch| ch.is_ascii_hexdigit()) || words.next().is_some() {
        return Err(format!("% The key is {want} hexadecimal digits for {}", if want == 32 { "md5" } else { "sha1" }));
    }
    Ok(Ospf6Auth::Ipsec { spi, alg, key: text.to_ascii_lowercase() })
}
