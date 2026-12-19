//! NetLabCraft L2: the lab document.
//!
//! A [`Topology`] holds devices (each with its ports and configuration) and the cables between
//! ports. It is plain data: the simulator (`netlabcraft-sim`) reads it, the command line
//! (`netlabcraft-ios`) and the engine change it. Saved as JSON (`.nlcraft`, see [`file`]).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use netlabcraft_core::{DeviceId, Ipv4Net, Ipv6Net, MacAddr, VlanId, VlanSet};
use serde::{Deserialize, Serialize};

pub mod acl;
pub mod activity;
pub mod archive;
pub mod automation;
pub mod backdrop;
pub mod bgp;
pub mod board;
pub mod cable;
pub mod cable_ref;
pub mod cellular;
pub mod cloud;
pub mod drawing;
pub mod envcustom;
pub mod environment;
pub mod environments;
pub mod expr;
pub mod fhrp;
pub mod file;
pub mod firewall;
pub mod furniture;
pub mod hardware;
pub mod hostfw;
pub mod ifname;
pub mod igmp;
pub mod iot;
pub mod keychain;
pub mod knobs;
pub mod l2sec;
pub mod mgmt;
pub mod models;
pub mod mpls;
pub mod mst;
pub mod netflow;
pub mod pbr;
pub mod physical;
pub mod pim;
pub mod pki;
pub mod poe;
pub mod policy;
pub mod policy6;
pub mod pppoe;
pub mod proximity;
pub mod psu;
pub mod qos;
pub mod redist;
pub mod routing;
pub mod scenario;
pub mod security;
pub mod services;
pub mod sla;
pub mod span;
pub mod textmatch;
pub mod track;
pub mod usb;
pub mod voice;
pub mod vpn;
pub mod vpnclient;
pub mod vrf;
pub mod wlan;

pub use drawing::{Cluster, MAX_CLUSTERS, MAX_FREEHAND_POINTS, MAX_POLYGON_POINTS, Shown};

/// Most devices a lab may hold (hostile files and scripts).
pub const MAX_DEVICES: usize = 2_000;
/// Longest hostname or description accepted.
pub const MAX_NAME: usize = 63;
pub const MAX_DESCRIPTION: usize = 240;
/// Most static routes per device.
pub const MAX_ROUTES: usize = 1_000;
/// Most subinterfaces per port.
pub const MAX_SUBIFS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    #[error("no device {0}")]
    NoDevice(String),
    #[error("{0} has no port {1}")]
    NoPort(String, String),
    #[error("{0} {1} is already cabled")]
    PortInUse(String, String),
    #[error("a cable needs two different ports")]
    SamePort,
    #[error("{0} has no free port")]
    NoFreePort(String),
    #[error("the lab is full ({MAX_DEVICES} devices)")]
    TooManyDevices,
    #[error("a device named {0} already exists")]
    NameTaken(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, ModelError>;

/// What a device is. The kind fixes its ports and which commands it understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceKind {
    /// Three gigabit routed ports.
    Router,
    /// 24 fast + 2 gigabit switched ports.
    Switch,
    /// A repeater: every frame goes out of every other port.
    Hub,
    /// One fast port, a host.
    Pc,
    /// One fast port, a host.
    Laptop,
    /// One gigabit port, a host.
    Server,
    /// One fast port, a host.
    Printer,
    /// An IP phone: a host with a built-in 2-port switch (network port, PC port).
    Phone,
    /// A smart sensor or smart device: a host that registers with an IoT server.
    Iot,
}

impl DeviceKind {
    pub const ALL: [DeviceKind; 9] = [
        DeviceKind::Router,
        DeviceKind::Switch,
        DeviceKind::Hub,
        DeviceKind::Pc,
        DeviceKind::Laptop,
        DeviceKind::Server,
        DeviceKind::Printer,
        DeviceKind::Phone,
        DeviceKind::Iot,
    ];

    pub fn id(self) -> &'static str {
        match self {
            DeviceKind::Router => "router",
            DeviceKind::Switch => "switch",
            DeviceKind::Hub => "hub",
            DeviceKind::Pc => "pc",
            DeviceKind::Laptop => "laptop",
            DeviceKind::Server => "server",
            DeviceKind::Printer => "printer",
            DeviceKind::Phone => "phone",
            DeviceKind::Iot => "iot",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Router => "Router",
            DeviceKind::Switch => "Switch",
            DeviceKind::Hub => "Hub",
            DeviceKind::Pc => "PC",
            DeviceKind::Laptop => "Laptop",
            DeviceKind::Server => "Server",
            DeviceKind::Printer => "Printer",
            DeviceKind::Phone => "IP Phone",
            DeviceKind::Iot => "IoT",
        }
    }

    pub fn from_id(s: &str) -> Option<DeviceKind> {
        DeviceKind::ALL.into_iter().find(|k| k.id().eq_ignore_ascii_case(s) || k.label().eq_ignore_ascii_case(s))
    }

    /// The name prefix of new devices (`R1`, `S1`, `PC1`, `SRV1`).
    pub fn name_prefix(self) -> &'static str {
        match self {
            DeviceKind::Router => "R",
            DeviceKind::Switch => "S",
            DeviceKind::Hub => "HUB",
            DeviceKind::Pc => "PC",
            DeviceKind::Laptop => "LAPTOP",
            DeviceKind::Server => "SRV",
            DeviceKind::Printer => "PRN",
            DeviceKind::Phone => "PHONE",
            DeviceKind::Iot => "IOT",
        }
    }

    /// Hosts run a desktop-style shell, have one port and a default gateway; they don't forward.
    pub fn is_host(self) -> bool {
        matches!(self, DeviceKind::Pc | DeviceKind::Laptop | DeviceKind::Server | DeviceKind::Printer | DeviceKind::Phone | DeviceKind::Iot)
    }

    /// The port names of a new device of this kind (its default model).
    pub fn port_names(self) -> Vec<String> {
        models::default_for(self).port_names()
    }

    /// Router ports start administratively down, as on real routers; everything else starts up.
    pub fn ports_start_shut(self) -> bool {
        self == DeviceKind::Router
    }
}

/// A switch port's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SwitchportMode {
    #[default]
    Access,
    Trunk,
    /// DTP: becomes a trunk if the other end asks (trunk or desirable).
    DynamicAuto,
    /// DTP: asks the other end to trunk (trunk, desirable or auto agree).
    DynamicDesirable,
}

impl SwitchportMode {
    pub fn name(self) -> &'static str {
        match self {
            SwitchportMode::Access => "access",
            SwitchportMode::Trunk => "trunk",
            SwitchportMode::DynamicAuto => "dynamic auto",
            SwitchportMode::DynamicDesirable => "dynamic desirable",
        }
    }
}

/// Layer-2 settings of a switch port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Switchport {
    pub mode: SwitchportMode,
    pub access_vlan: VlanId,
    pub native_vlan: VlanId,
    pub allowed: VlanSet,
    /// `switchport nonegotiate`: send no DTP messages.
    pub nonegotiate: bool,
    /// `switchport voice vlan V`: an IP phone on this access port sends its own traffic
    /// tagged in V; the computer behind it stays untagged in the access VLAN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice_vlan: Option<VlanId>,
}

impl Switchport {
    /// Whether an access port carries `vlan`: its access VLAN, or its voice VLAN.
    pub fn access_carries(&self, vlan: VlanId) -> bool {
        self.access_vlan == vlan || self.voice_vlan == Some(vlan)
    }
}

impl Default for Switchport {
    fn default() -> Self {
        Switchport {
            mode: SwitchportMode::Access,
            access_vlan: VlanId::DEFAULT,
            native_vlan: VlanId::DEFAULT,
            allowed: VlanSet::all(),
            nonegotiate: false,
            voice_vlan: None,
        }
    }
}

/// Port security of a switch port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSecurity {
    /// Most MAC addresses the port accepts.
    pub max: u16,
    pub violation: Violation,
    /// `mac-address sticky`: learned addresses are written into the configuration.
    #[serde(default)]
    pub sticky: bool,
    /// Configured and sticky addresses.
    #[serde(default)]
    pub macs: Vec<MacAddr>,
    /// `switchport port-security aging time N` (minutes; 0: learned addresses never age).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub aging_time: u32,
    /// `switchport port-security aging type …`.
    #[serde(default)]
    pub aging_type: l2sec::AgingType,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Default for PortSecurity {
    fn default() -> Self {
        PortSecurity {
            max: 1,
            violation: Violation::Shutdown,
            sticky: false,
            macs: Vec::new(),
            aging_time: 0,
            aging_type: l2sec::AgingType::Absolute,
        }
    }
}

/// VLANs VTP shares (the normal range); 1006-4094 only exist on transparent switches.
pub const VTP_MAX_VLAN: u16 = 1005;

/// A switch's VTP settings and its VLAN database revision. Like the VLAN database itself they
/// survive a reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vtp {
    pub mode: VtpMode,
    /// Empty until set, or learned from a neighbour's advertisement.
    #[serde(default)]
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub version: u8,
    /// Goes up by one with every VLAN change on a server; the highest revision wins.
    #[serde(default)]
    pub revision: u32,
    /// `vtp pruning` (set on a server, shared with the domain): trunks stop flooding a VLAN
    /// towards switches that have no use for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pruning: bool,
}

impl Default for Vtp {
    fn default() -> Self {
        Vtp { mode: VtpMode::Server, domain: String::new(), password: None, version: 1, revision: 0, pruning: false }
    }
}

impl Vtp {
    pub fn is_default(&self) -> bool {
        *self == Vtp::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VtpMode {
    /// Creates VLANs and advertises them.
    Server,
    /// Takes its VLANs from the domain's advertisements; can't create any.
    Client,
    /// Keeps its own VLANs; passes advertisements on.
    Transparent,
}

impl VtpMode {
    pub fn name(self) -> &'static str {
        match self {
            VtpMode::Server => "server",
            VtpMode::Client => "client",
            VtpMode::Transparent => "transparent",
        }
    }
}

/// Most EtherChannel groups on a switch.
pub const MAX_CHANNEL_GROUP: u16 = 48;

/// `channel-group N mode M`: the port belongs to EtherChannel `number`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChannelGroup {
    pub number: u16,
    pub mode: ChannelMode,
}

/// How a port joins its EtherChannel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChannelMode {
    /// Bundled without negotiation; the other end must say `on` too.
    On,
    /// LACP, starts the negotiation.
    Active,
    /// LACP, answers an active end.
    Passive,
    /// PAgP, starts the negotiation.
    Desirable,
    /// PAgP, answers a desirable end.
    Auto,
}

impl ChannelMode {
    pub const ALL: [ChannelMode; 5] = [ChannelMode::On, ChannelMode::Active, ChannelMode::Passive, ChannelMode::Desirable, ChannelMode::Auto];

    pub fn name(self) -> &'static str {
        match self {
            ChannelMode::On => "on",
            ChannelMode::Active => "active",
            ChannelMode::Passive => "passive",
            ChannelMode::Desirable => "desirable",
            ChannelMode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<ChannelMode> {
        ChannelMode::ALL.into_iter().find(|m| m.name().eq_ignore_ascii_case(s))
    }

    /// The negotiation protocol: LACP (IEEE 802.1AX), PAgP, or none.
    pub fn protocol(self) -> &'static str {
        match self {
            ChannelMode::On => "none",
            ChannelMode::Active | ChannelMode::Passive => "LACP",
            ChannelMode::Desirable | ChannelMode::Auto => "PAgP",
        }
    }

    /// Whether two ends in these modes form a bundle.
    pub fn bundles_with(self, other: ChannelMode) -> bool {
        use ChannelMode::*;
        matches!(
            (self, other),
            (On, On) | (Active, Active) | (Active, Passive) | (Passive, Active) | (Desirable, Desirable) | (Desirable, Auto) | (Auto, Desirable)
        )
    }
}

/// An HSRP group on an interface (`standby N …`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Standby {
    pub group: u8,
    /// The virtual gateway address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<Ipv4Addr>,
    /// 0-255, 100 by default; the highest is active.
    pub priority: u8,
    #[serde(default)]
    pub preempt: bool,
    /// `standby N track INTERFACE [decrement D]`: while that interface is down, the priority
    /// drops by D (10 by default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub track: Vec<(String, u8)>,
}

/// Most tracked interfaces per HSRP group.
pub const MAX_TRACK: usize = 8;

impl Standby {
    pub fn new(group: u8) -> Standby {
        Standby { group, ip: None, priority: 100, preempt: false, track: Vec::new() }
    }
}

/// Most HSRP groups on one interface.
pub const MAX_STANDBY: usize = 16;

/// Wi-Fi settings of a radio port: on an access point the network it offers, on a host the
/// network it joins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Wifi {
    pub ssid: String,
    /// WPA2-PSK passphrase; `None` is an open network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// 2.4 GHz channel (access points).
    #[serde(default = "default_channel")]
    pub channel: u8,
    /// Hosts: the username and password a WPA2-Enterprise network checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<wlan::WifiLogin>,
    /// How the network is secured, beyond the passphrase in `key`: the mode, the encryption
    /// type, a WEP key and an access point's RADIUS server. Files from before it existed have
    /// none, and read as WPA2-PSK with AES when `key` is set, open when it is not.
    #[serde(default, skip_serializing_if = "wlan::WifiSecurity::is_default")]
    pub security: wlan::WifiSecurity,
    /// Access points: the coverage range in centimetres (`None`: [`wlan::DEFAULT_COVERAGE_M`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_cm: Option<u32>,
}

impl Wifi {
    /// The security mode in force: the one set, else (a lab file from before the modes)
    /// WPA2-PSK when there is a passphrase, WPA2-Enterprise when there is only a login, and an
    /// open network when there is neither.
    pub fn mode(&self) -> wlan::WifiMode {
        self.security.mode.unwrap_or(if self.key.is_some() {
            wlan::WifiMode::Wpa2Psk
        } else if self.login.is_some() {
            wlan::WifiMode::Wpa2Enterprise
        } else {
            wlan::WifiMode::Open
        })
    }

    /// The coverage range in metres.
    pub fn coverage_m(&self) -> f32 {
        self.coverage_cm.map_or(wlan::DEFAULT_COVERAGE_M, |c| c as f32 / 100.0)
    }

    /// How far the radio reaches on the logical map (workspace units).
    pub fn range_units(&self) -> f32 {
        match self.coverage_cm {
            None => WIFI_RANGE,
            Some(c) => c as f32 * (WIFI_RANGE / (wlan::DEFAULT_COVERAGE_M * 100.0)),
        }
    }
}

fn default_channel() -> u8 {
    6
}

/// How far (workspace units) a radio reaches by default: 250 m, at 1.8 units to the metre.
pub const WIFI_RANGE: f32 = 450.0;

/// Layer-2 framing on a serial link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Encapsulation {
    /// Cisco-style HDLC, the default.
    #[default]
    Hdlc,
    /// PPP (RFC 1661).
    Ppp,
}

impl Encapsulation {
    pub fn name(self) -> &'static str {
        match self {
            Encapsulation::Hdlc => "HDLC",
            Encapsulation::Ppp => "PPP",
        }
    }
}

/// A serial port's settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SerialConf {
    #[serde(default)]
    pub encapsulation: Encapsulation,
    /// `clock rate N` (bit/s): needed on the DCE end of the cable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_rate: Option<u32>,
    /// `ppp authentication …`: what this end demands from the other, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ppp_auth: Vec<PppAuth>,
    /// `ppp pap sent-username U password P`: what this end answers to PAP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pap_sent: Option<(String, String)>,
}

/// A PPP authentication protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PppAuth {
    /// RFC 1994: a challenge answered with a hash of the shared secret.
    Chap,
    /// RFC 1334: the name and password sent as they are.
    Pap,
}

impl PppAuth {
    pub fn name(self) -> &'static str {
        match self {
            PppAuth::Chap => "chap",
            PppAuth::Pap => "pap",
        }
    }
}

impl SerialConf {
    pub fn is_default(&self) -> bool {
        *self == SerialConf::default()
    }
}

/// Clock rates a DCE accepts (bit/s).
pub const CLOCK_RATES: [u32; 13] = [1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 56_000, 64_000, 72_000, 125_000, 128_000, 148_000, 2_000_000];

/// What a port does when one address too many shows up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Violation {
    /// Drop it and shut the port down (err-disabled).
    Shutdown,
    /// Drop it and count it.
    Restrict,
    /// Drop it silently.
    Protect,
}

impl Violation {
    pub fn name(self) -> &'static str {
        match self {
            Violation::Shutdown => "shutdown",
            Violation::Restrict => "restrict",
            Violation::Protect => "protect",
        }
    }
}

/// A routed subinterface (`GigabitEthernet0/0.10`): one 802.1Q VLAN on a router port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubIf {
    pub number: u32,
    /// Set by `encapsulation dot1Q`; a subinterface without it carries no traffic.
    #[serde(default)]
    pub vlan: Option<VlanId>,
    #[serde(default)]
    pub ip: Option<Ipv4Net>,
    #[serde(default)]
    pub shutdown: bool,
    #[serde(default)]
    pub description: String,
    /// `ip helper-address`: DHCP servers to relay requests to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub helpers: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "AccessGroups::is_empty")]
    pub access: AccessGroups,
    /// `ip nat inside` / `ip nat outside`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<NatSide>,
    /// HSRP groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<Standby>,
    #[serde(default, skip_serializing_if = "Ipv6Conf::is_default")]
    pub ipv6: Ipv6Conf,
}

/// One physical port and its configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub name: String,
    pub mac: MacAddr,
    #[serde(default)]
    pub shutdown: bool,
    #[serde(default)]
    pub description: String,
    /// The port's own address (routers and hosts).
    #[serde(default)]
    pub ip: Option<Ipv4Net>,
    /// Layer-2 settings (switches).
    #[serde(default)]
    pub switchport: Switchport,
    /// Routed subinterfaces (routers), sorted by number.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subifs: Vec<SubIf>,
    /// Switches: `spanning-tree portfast` (an edge port: forwards at once).
    #[serde(default)]
    pub portfast: bool,
    /// Switches: `switchport port-security`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_security: Option<PortSecurity>,
    #[serde(default, skip_serializing_if = "Ipv6Conf::is_default")]
    pub ipv6: Ipv6Conf,
    /// HSRP groups (routers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<Standby>,
    /// Radio ports: the Wi-Fi network offered (access points) or joined (hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<Wifi>,
    /// Serial ports: encapsulation and clock rate.
    #[serde(default, skip_serializing_if = "SerialConf::is_default")]
    pub serial: SerialConf,
    /// `no cdp enable`.
    #[serde(default)]
    pub cdp_off: bool,
    /// `no lldp transmit`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lldp_tx_off: bool,
    /// `no lldp receive`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lldp_rx_off: bool,
    /// `speed 10|100|1000` in Mbit/s (`None`: auto).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<u32>,
    /// `duplex full|half` (`None`: auto).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplex: Option<Duplex>,
    /// `no mdix auto`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mdix_off: bool,
    /// Fiber ports: the transceiver is single-mode (1310 nm) instead of multi-mode (850 nm).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single_mode: bool,
    /// `keepalive N` seconds (`None`: the default, 10; `Some(0)`: `no keepalive`). The simulator
    /// sends no keepalives; the setting is kept and shown by `show interfaces`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u32>,
    /// Routers: `no ip proxy-arp` (the interface and its subinterfaces answer ARP only for their own addresses).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proxy_arp_off: bool,
    /// Routers and routed ports: `ip address dhcp` (the address comes from a DHCP server).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dhcp: bool,
    /// The router the DHCP lease named: a default route with distance 254.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_router: Option<Ipv4Addr>,
    /// Multilayer switches: `no switchport` made this a routed port (it takes `ip address`).
    #[serde(default)]
    pub routed: bool,
    /// Switches: `channel-group N mode M`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<ChannelGroup>,
    /// Shut down by a port-security violation, until `shutdown` / `no shutdown`.
    #[serde(default)]
    pub err_disabled: bool,
    /// `ip helper-address`: DHCP servers to relay requests to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub helpers: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "AccessGroups::is_empty")]
    pub access: AccessGroups,
    /// `ip nat inside` / `ip nat outside`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<NatSide>,
    /// `bandwidth N` (kbit/s): what EIGRP's metric takes; the port's speed when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<u32>,
    /// `delay N` (tens of microseconds): what EIGRP's metric adds up; a default by port type
    /// when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay: Option<u32>,
    /// PoE switches: `power inline never` (the port powers nothing).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub poe_never: bool,
    /// Switches: DHCP snooping, ARP inspection and spanning-tree port settings.
    #[serde(default, skip_serializing_if = "l2sec::PortL2::is_default")]
    pub l2: l2sec::PortL2,
    /// Hosts: the 802.1X login this wired port answers a switch's EAPOL requests with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplicant: Option<wlan::WifiLogin>,
}

impl Port {
    pub fn subif(&self, number: u32) -> Option<&SubIf> {
        self.subifs.iter().find(|s| s.number == number)
    }

    /// The subinterface, created (unconfigured) if missing. `None` past [`MAX_SUBIFS`].
    pub fn subif_mut(&mut self, number: u32) -> Option<&mut SubIf> {
        if let Some(i) = self.subifs.iter().position(|s| s.number == number) {
            return self.subifs.get_mut(i);
        }
        if self.subifs.len() >= MAX_SUBIFS {
            return None;
        }
        let at = self.subifs.iter().position(|s| s.number > number).unwrap_or(self.subifs.len());
        self.subifs.insert(
            at,
            SubIf {
                number,
                vlan: None,
                ip: None,
                shutdown: false,
                description: String::new(),
                helpers: Vec::new(),
                access: AccessGroups::default(),
                nat: None,
                standby: Vec::new(),
                ipv6: Ipv6Conf::default(),
            },
        );
        self.subifs.get_mut(at)
    }
}

/// Most `ip default-network` candidates on one device.
pub const MAX_DEFAULT_NETWORKS: usize = 8;

/// Where a static route sends traffic.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NextHop {
    Address(Ipv4Addr),
    /// Out of an interface, by name (`GigabitEthernet0/1`, `GigabitEthernet0/0.10`).
    Interface(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StaticRoute {
    /// Network (host bits clear).
    pub net: Ipv4Net,
    pub via: NextHop,
    /// Administrative distance (1 when not set). A higher one makes a floating route: it stays
    /// out of the routing table while a protocol with a lower distance knows the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance: Option<u8>,
    /// `tag N`: a label the route carries (0: none) that route maps and redistribution can read.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tag: u32,
}

/// An IPv6 static route: out of an interface, towards a next hop, or both (a link-local next
/// hop needs its interface).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StaticRoute6 {
    /// Network (host bits clear).
    pub net: Ipv6Net,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<Ipv6Addr>,
    /// Administrative distance (1 when not set); see [`StaticRoute::distance`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance: Option<u8>,
    /// `tag N`, as on [`StaticRoute::tag`].
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tag: u32,
}

/// Most IPv6 addresses on one interface.
pub const MAX_IPV6_ADDRESSES: usize = 8;

/// A DHCPv6 pool (`ipv6 dhcp pool NAME`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp6Pool {
    pub name: String,
    /// `address prefix X::/64`: where stateful addresses come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Ipv6Net>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

/// A port's IPv6 settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Conf {
    /// `ipv6 enable`: IPv6 with only a link-local address. Any address enables it too.
    #[serde(default)]
    pub enabled: bool,
    /// Global (and unique-local) addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<Ipv6Net>,
    /// `ipv6 address X link-local`; otherwise the EUI-64 one from the MAC address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_local: Option<Ipv6Addr>,
    /// Hosts: addresses come from router advertisements (stateless autoconfiguration).
    #[serde(default)]
    pub autoconfig: bool,
    /// Routers: `ipv6 dhcp server POOL` on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_server: Option<String>,
    /// Routers: `ipv6 dhcp relay destination X`: DHCPv6 servers this interface's clients are
    /// relayed to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_relay: Vec<Ipv6Addr>,
    /// `ipv6 ospf PROCESS area N`: (process, area).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<(u16, u32)>,
    /// `ospfv3 authentication ipsec spi …` or `ospfv3 authentication null`: this interface's own
    /// protection of OSPFv3 packets, which wins over its area's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf_auth: Option<Ospf6Auth>,
    /// `ipv6 eigrp AS`: the interface runs EIGRP for IPv6 in that autonomous system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eigrp: Option<u16>,
    /// `ipv6 rip NAME enable`: the interface runs that RIPng process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<String>,
    /// Routers: `ipv6 nd managed-config-flag` (hosts take addresses from DHCPv6).
    #[serde(default)]
    pub nd_managed: bool,
    /// Routers: `ipv6 nd other-config-flag` (hosts take DNS and domain from DHCPv6).
    #[serde(default)]
    pub nd_other: bool,
    /// Routers: `ipv6 nd ra suppress`: no router advertisement is sent here, solicited or not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nd_suppress: bool,
    /// Routers: `ipv6 nd ra lifetime N`: seconds the advertisement says this router may serve as a
    /// default router (1800 when not set; 0 says it may not).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nd_ra_lifetime: Option<u16>,
    /// `ipv6 traffic-filter NAME in` / `out`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_out: Option<String>,
    /// Routers: `ipv6 address autoconfig default` (with `autoconfig`): the advertising router
    /// becomes a default route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub autoconfig_default: bool,
    /// Routers: `ipv6 address dhcp` (the address comes from a DHCPv6 server).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dhcp_client: bool,
    /// Routers: the addresses autoconfiguration or DHCPv6 handed out (a lease, not
    /// configuration: the running configuration shows how they are obtained).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub learned: Vec<Ipv6Net>,
    /// Routers: the router whose advertisement gave the address (the default route's next hop).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learned_router: Option<Ipv6Addr>,
}

impl Ipv6Conf {
    pub fn is_default(&self) -> bool {
        *self == Ipv6Conf::default()
    }

    pub fn active(&self) -> bool {
        self.enabled || self.autoconfig || self.dhcp_client || !self.addresses.is_empty() || self.link_local.is_some()
    }
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// A device: identity, position on the canvas, ports, and its configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub kind: DeviceKind,
    /// The catalogue model (`models::MODELS`); empty in old files means the kind's default.
    #[serde(default)]
    pub model: String,
    /// The hostname; unique in the lab (case-insensitive).
    pub name: String,
    /// The workspace label ("Display Name"); the hostname when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Canvas position (logical points).
    pub x: f32,
    pub y: f32,
    pub ports: Vec<Port>,
    /// Hosts: the default gateway.
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// Hosts: the IPv6 default gateway (often a router's link-local address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway6: Option<Ipv6Addr>,
    /// Multilayer switches: `ip routing`.
    #[serde(default)]
    pub ip_routing: bool,
    /// Routers and switches: `ntp server A.B.C.D`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp_servers: Vec<Ipv4Addr>,
    /// Routers and switches: `logging host A.B.C.D`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_hosts: Vec<Ipv4Addr>,
    /// Routers and switches: `no cdp run`.
    #[serde(default)]
    pub cdp_off: bool,
    /// Routers and switches: `lldp run` (off until turned on, as on most equipment).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lldp_on: bool,
    /// Routers: `ipv6 unicast-routing` (forward IPv6 and send router advertisements).
    #[serde(default)]
    pub ipv6_routing: bool,
    /// `ipv6 router ospf N`: OSPFv3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf6: Option<Ospf6>,
    /// `ipv6 router eigrp N`: EIGRP for IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eigrp6: Option<Eigrp6>,
    /// VRRP and GLBP groups, by interface.
    #[serde(default, skip_serializing_if = "fhrp::Fhrp::is_empty")]
    pub fhrp: fhrp::Fhrp,
    /// Object tracking (`track N …`) and the static routes that follow an object.
    #[serde(default, skip_serializing_if = "track::Track::is_empty")]
    pub track: track::Track,
    /// IP SLA operations (`ip sla N`) and what they measured.
    #[serde(default, skip_serializing_if = "sla::Sla::is_empty")]
    pub sla: sla::Sla,
    /// Policy-based routing: the route maps that choose a packet's path (`ip policy route-map`).
    #[serde(default, skip_serializing_if = "pbr::Pbr::is_empty")]
    pub pbr: pbr::Pbr,
    /// Routers: IPv6 static routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes6: Vec<StaticRoute6>,
    /// Routers: static routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<StaticRoute>,
    /// Routers: `ip default-network` candidates: a route to one becomes the default route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_networks: Vec<Ipv4Addr>,
    /// Switches: the VLAN database (id → name). VLAN 1 always exists.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vlans: BTreeMap<VlanId, String>,
    /// Switches: VTP.
    #[serde(default, skip_serializing_if = "Vtp::is_default")]
    pub vtp: Vtp,
    /// Switches: `spanning-tree mode rapid-pvst` (ports forward at once instead of listening
    /// and learning for 30 s).
    #[serde(default)]
    pub rapid_stp: bool,
    /// IGMP snooping on switches, joined groups on hosts.
    #[serde(default, skip_serializing_if = "is_default")]
    pub igmp: igmp::Igmp,
    /// Routers: multicast routing and PIM.
    #[serde(default, skip_serializing_if = "is_default")]
    pub pim: pim::Pim,
    /// Routers and switches: the configuration archive (kept in flash, so a reload keeps it).
    #[serde(default, skip_serializing_if = "is_default")]
    pub archive: archive::Archive,
    /// A USB stick's files (empty on every other device).
    #[serde(default, skip_serializing_if = "is_default")]
    pub usb: usb::Stick,
    /// A printer's jobs (empty on every other device).
    #[serde(default, skip_serializing_if = "is_default")]
    pub printer: usb::Printer,
    /// Switches: multiple spanning tree (`spanning-tree mode mst`, which also sets `rapid_stp`).
    #[serde(default, skip_serializing_if = "is_default")]
    pub mst: mst::Mst,
    /// Routers: VRFs (`ip vrf NAME`), each with its interfaces, static routes, OSPF and BGP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<vrf::Vrf>,
    /// Routers: MPLS label distribution (`mpls ip` on interfaces, `mpls ldp router-id`).
    #[serde(default, skip_serializing_if = "is_default")]
    pub mpls: mpls::Mpls,
    /// The saved configuration (`copy running-config startup-config`), as command lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<String>,
    /// Routers: DHCP pools (`ip dhcp pool`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_pools: Vec<DhcpPool>,
    /// Routers: addresses DHCP never hands out (`ip dhcp excluded-address`), inclusive ranges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_excluded: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Hosts: the address came from DHCP.
    #[serde(default)]
    pub dhcp_client: bool,
    /// Hosts: the DNS server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Ipv4Addr>,
    /// Hosts: what DHCP gave beyond the address (domain, lease time, server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_lease: Option<mgmt::HostLease>,
    /// Routers and switches: timestamps, log filters, NTP master and keys, boot lines.
    #[serde(default, skip_serializing_if = "is_default")]
    pub mgmt: mgmt::Mgmt,
    /// Routers and switches: the configuration register and files copied into flash (kept
    /// across reloads).
    #[serde(default, skip_serializing_if = "is_default")]
    pub nvram: mgmt::Nvram,
    /// Routers and switches: console settings that are kept and shown but change nothing in the
    /// simulation (`ip classless`, `load-interval`, line options, ...).
    #[serde(default, skip_serializing_if = "is_default")]
    pub knobs: knobs::Knobs,
    /// Routers and switches: access and management settings.
    #[serde(default)]
    pub access: Access,
    /// Switches: spanning-tree bridge priority per VLAN (`spanning-tree vlan N priority P`);
    /// VLANs not listed use 32768.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stp_priority: BTreeMap<VlanId, u16>,
    /// Switches: VLAN interfaces (`interface vlan N`), for management.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub svis: Vec<Svi>,
    /// Routers: IPv6 access lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acls6: Vec<acl::Acl6>,
    /// Routers: OSPF (`router ospf N`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Ospf>,
    /// Routers: DHCPv6 pools.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp6_pools: Vec<Dhcp6Pool>,
    /// Hosts: the IPv6 DNS server learned from DHCPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns6: Option<Ipv6Addr>,
    /// Per-interface OSPF settings, by interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ospf_if: BTreeMap<String, OspfIf>,
    /// Routers: RIP (`router rip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<Rip>,
    /// Routers: EIGRP (`router eigrp N`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eigrp: Option<Eigrp>,
    /// Routers: BGP (`router bgp N`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<bgp::Bgp>,
    /// Routers: prefix lists (`ip prefix-list`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix_lists: Vec<policy::PrefixList>,
    /// Routers: IPv6 prefix lists (`ipv6 prefix-list`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix_lists6: Vec<policy6::PrefixList6>,
    /// Routers: route maps (`route-map`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_maps: Vec<policy::RouteMap>,
    /// Routers: community lists (`ip community-list`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub community_lists: Vec<policy::CommunityList>,
    /// Routers: extended community lists (`ip extcommunity-list`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ext_community_lists: Vec<policy::ExtCommunityList>,
    /// Routers: AS-path lists (`ip as-path access-list`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path_lists: Vec<policy::AsPathList>,
    /// Routers: `ip bgp-community new-format` (communities shown as `AA:NN`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub bgp_community_new_format: bool,
    /// Per-interface EIGRP timers, by interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub eigrp_if: BTreeMap<String, EigrpIfConf>,
    /// EIGRP summary addresses, by interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub eigrp_summary: BTreeMap<String, routing::EigrpSummaries>,
    /// Routers: RIPng (`ipv6 router rip NAME`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip6: Option<routing::Rip6>,
    /// Routers: access lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acls: Vec<acl::Acl>,
    /// Routers: network address translation.
    #[serde(default, skip_serializing_if = "Nat::is_empty")]
    pub nat: Nat,
    /// Servers: HTTP, DNS and DHCP services.
    #[serde(default, skip_serializing_if = "services::Services::is_default")]
    pub services: services::Services,
    /// Hosts: files kept on the device (what `ftp` sends and fetches, `dir` lists).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<services::WebFile>,
    /// Hosts: the Email app's account and the messages received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail: Option<services::MailAccount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbox: Vec<services::Mail>,
    /// Routers and switches: `ip ftp username` and `ip ftp password`, for `copy … ftp:`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ftp_login: Option<(String, String)>,
    /// Routers and switches: the SNMP agent (`snmp-server …`).
    #[serde(default, skip_serializing_if = "SnmpConf::is_default")]
    pub snmp: SnmpConf,
    /// Switches: `delete vlan.dat` ran; the VLAN database goes back to factory at the next reload.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vlan_dat_deleted: bool,
    /// Routers: GRE tunnel interfaces (`interface Tunnel N`), sorted by number.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<vpn::Tunnel>,
    /// Routers and switches: loopback interfaces (`interface Loopback N`), sorted by number.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loopbacks: Vec<routing::Loopback>,
    /// Routers: IPsec (`crypto isakmp`, `crypto ipsec`, `crypto map`).
    #[serde(default, skip_serializing_if = "vpn::Crypto::is_empty")]
    pub crypto: vpn::Crypto,
    /// Routers and multilayer switches: QoS class maps, policy maps and service policies.
    #[serde(default, skip_serializing_if = "qos::Qos::is_empty")]
    pub qos: qos::Qos,
    /// Wireless LAN controllers: their WLANs; lightweight APs: the controller to join.
    #[serde(default, skip_serializing_if = "wlan::WlanConf::is_default")]
    pub wlan: wlan::WlanConf,
    /// The firewall appliance: named interfaces, security levels, objects, rules and NAT.
    #[serde(default, skip_serializing_if = "firewall::Firewall::is_default")]
    pub firewall: firewall::Firewall,
    /// End devices: the Firewall app's IPv4 and IPv6 rule lists (see [`hostfw`]).
    #[serde(default, skip_serializing_if = "hostfw::HostFw::is_default")]
    pub host_fw: hostfw::HostFw,
    /// End devices: the PPPoE Dialer's account and session (see [`pppoe`]).
    #[serde(default, skip_serializing_if = "pppoe::PppoeClient::is_default")]
    pub pppoe: pppoe::PppoeClient,
    /// Routers: PPPoE as an access concentrator (`bba-group pppoe`, virtual templates) and as a
    /// client (dialer interfaces), with the sessions of the dialers (see [`pppoe`]).
    #[serde(default, skip_serializing_if = "pppoe::RouterPppoe::is_default")]
    pub pppoe_router: pppoe::RouterPppoe,
    /// Routers: key chains (`key chain NAME`), read by `ip ospf authentication key-chain`.
    #[serde(default, skip_serializing_if = "keychain::KeyChains::is_default")]
    pub key_chains: keychain::KeyChains,
    /// The time `clock set` last gave the device (Unix seconds). The OSPF state is worked out
    /// from the configuration alone, so it reads key-chain lifetimes against this time (the
    /// simulator's default clock when none was set); the packets the simulator sends use the
    /// device's running clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_unix: Option<i64>,
    /// End devices: the VPN Client app's settings (see [`vpnclient`]).
    #[serde(default, skip_serializing_if = "vpnclient::VpnClientSettings::is_default")]
    pub vpn_client: vpnclient::VpnClientSettings,
    /// Routers: where flows are exported and which interfaces count them; end devices: the Netflow
    /// Collector's port (see [`netflow`]).
    #[serde(default, skip_serializing_if = "netflow::Netflow::is_default")]
    pub netflow: netflow::Netflow,
    /// Modular routers: the card in each bay (bay `0/1` → module id), see [`hardware`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub modules: BTreeMap<String, String>,
    /// Switched off with its power switch: no port carries anything, the running
    /// configuration is gone until it boots from the saved one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub powered_off: bool,
    /// Powered devices (IP phones, lightweight APs): whether their power adapter is plugged in
    /// (`None` for every other device, and for powered devices in older files, which count as
    /// plugged in). See [`poe`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<bool>,
    /// Clouds: the ports joined to each other (`("Coaxial0", "Phone0")`); see [`Topology::cloud_map`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<(String, String)>,
    /// Telephone clouds: the number of each phone port (`"Phone0"` to `"5551001"`); see [`Topology::cloud_number`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub phone_numbers: BTreeMap<String, String>,
    /// Smartphones and tablets: Cellular Data and the APN; central office servers: the address
    /// pool, the APN accepted and the data plan (see [`cellular`]).
    #[serde(default, skip_serializing_if = "cellular::CellConf::is_default")]
    pub cell: cellular::CellConf,
    /// Routers: call control for IP phones; phones: where they register (see [`voice`]).
    #[serde(default, skip_serializing_if = "voice::Voice::is_default")]
    pub voice: voice::Voice,
    /// Smart things: their IoT server and reading; servers: the IoT service and its rules.
    #[serde(default, skip_serializing_if = "iot::Iot::is_default")]
    pub iot: iot::Iot,
    /// Switches: DHCP snooping, ARP inspection, edge protection, errdisable recovery,
    /// EtherChannel load balancing and the SDM template.
    #[serde(default, skip_serializing_if = "l2sec::SwitchL2::is_default")]
    pub l2: l2sec::SwitchL2,
    /// Routers: the web server, RESTCONF and NETCONF; hosts: the Programming app's requests.
    #[serde(default, skip_serializing_if = "automation::Automation::is_default")]
    pub automation: automation::Automation,
    /// Routers and switches: RSA key pairs, trustpoints with their certificates, and the
    /// certificate authority (see [`pki`]).
    #[serde(default, skip_serializing_if = "pki::Pki::is_default")]
    pub pki: pki::Pki,
    /// Routers: zone-based firewall, classic inspection, IP MTU and TCP MSS clamping.
    #[serde(default, skip_serializing_if = "security::RouterSecurity::is_default")]
    pub security: security::RouterSecurity,
    /// Programmable boards: their program and the IoT custom cables of their pins.
    #[serde(default, skip_serializing_if = "board::Board::is_default")]
    pub board: board::Board,
    /// Routers and switches: which power-supply bays hold a supply (`None`: as from the
    /// factory, one in bay 1); see [`psu`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psu: Option<Vec<bool>>,
}

/// Which side of NAT an interface is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatSide {
    Inside,
    Outside,
}

/// A router's NAT configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Nat {
    /// `ip nat inside source static <local> <global>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statics: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// `ip nat inside source static <local> <global> vrf NAME`: the static translations of a VRF.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrf_statics: Vec<VrfStatic>,
    /// `ip nat inside source list …`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<NatRule>,
    /// `ip nat pool …`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<NatPool>,
    /// `ip nat translation [udp-|icmp-|tcp-]timeout N`.
    #[serde(default, skip_serializing_if = "NatTimeouts::is_default")]
    pub timeouts: NatTimeouts,
}

/// A static NAT translation that belongs to a VRF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfStatic {
    pub local: Ipv4Addr,
    pub global: Ipv4Addr,
    pub vrf: String,
}

impl Nat {
    /// The static translations of one routing table, as (inside local, inside global): `None` is
    /// the global table, whose lines carry no `vrf`.
    pub fn static_pairs<'a>(&'a self, vrf: Option<&'a str>) -> impl Iterator<Item = (Ipv4Addr, Ipv4Addr)> + 'a {
        let global = self.statics.iter().filter(move |_| vrf.is_none()).copied();
        let scoped = self.vrf_statics.iter().filter(move |s| vrf == Some(s.vrf.as_str())).map(|s| (s.local, s.global));
        global.chain(scoped)
    }

    pub fn is_empty(&self) -> bool {
        self.statics.is_empty() && self.vrf_statics.is_empty() && self.rules.is_empty() && self.pools.is_empty() && self.timeouts.is_default()
    }
}

/// Seconds a dynamic translation lives after the last packet through it, when the timeout is not set.
pub const NAT_DEFAULT_TIMEOUT_SECS: u32 = 86_400;
/// The default for translations kept per UDP flow.
pub const NAT_UDP_TIMEOUT_SECS: u32 = 300;
/// The default for translations kept per ICMP flow (an echo identifier).
pub const NAT_ICMP_TIMEOUT_SECS: u32 = 60;
/// The longest timeout the console takes.
pub const NAT_MAX_TIMEOUT_SECS: u32 = 2_147_483;

/// How long dynamic NAT translations live without traffic; `None` is the default of the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NatTimeouts {
    /// `timeout`: translations of an address alone (no port or identifier), and other protocols.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<u32>,
    /// `udp-timeout`: UDP flows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<u32>,
    /// `tcp-timeout`: TCP flows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<u32>,
    /// `icmp-timeout`: ICMP flows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp: Option<u32>,
}

impl NatTimeouts {
    pub fn is_default(&self) -> bool {
        *self == NatTimeouts::default()
    }

    /// Seconds a translation of this IP protocol lives idle; `per_flow` is whether it keeps a port or identifier.
    pub fn secs(&self, protocol: u8, per_flow: bool) -> u32 {
        if !per_flow {
            return self.all.unwrap_or(NAT_DEFAULT_TIMEOUT_SECS);
        }
        match protocol {
            1 => self.icmp.unwrap_or(NAT_ICMP_TIMEOUT_SECS),
            17 => self.udp.unwrap_or(NAT_UDP_TIMEOUT_SECS),
            6 => self.tcp.unwrap_or(NAT_DEFAULT_TIMEOUT_SECS),
            _ => self.all.unwrap_or(NAT_DEFAULT_TIMEOUT_SECS),
        }
    }

    /// Drops values outside what the console accepts (a hostile file).
    pub fn sanitize(&mut self) {
        for v in [&mut self.all, &mut self.udp, &mut self.tcp, &mut self.icmp] {
            *v = v.filter(|s| (1..=NAT_MAX_TIMEOUT_SECS).contains(s));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRule {
    /// The access list choosing which inside addresses are translated.
    pub acl: String,
    pub target: NatTarget,
    /// Port address translation: many inside hosts share one address.
    #[serde(default)]
    pub overload: bool,
    /// `vrf NAME`: the rule translates the traffic of this VRF only (`None`: the global table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatTarget {
    Pool(String),
    /// An interface's own address.
    Interface(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatPool {
    pub name: String,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub prefix: u8,
}

/// The access lists applied to an interface (`ip access-group`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccessGroups {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
}

impl AccessGroups {
    pub fn is_empty(&self) -> bool {
        self.inbound.is_none() && self.outbound.is_none()
    }
}

/// A router's OSPF process.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ospf {
    pub process: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// `network <address> <wildcard> area <n>`.
    #[serde(default)]
    pub networks: Vec<OspfNetwork>,
    /// Interfaces that advertise their network but form no neighbours.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive: Vec<String>,
    /// `default-information originate`: advertise this router's default route.
    #[serde(default)]
    pub default_originate: bool,
    /// `auto-cost reference-bandwidth N` (Mbit/s; 100 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_bw: Option<u32>,
    /// `timers throttle spf START HOLD MAX` (milliseconds): how long SPF waits after a change
    /// of the database, the least between two runs and the most the hold interval grows to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spf_throttle: Option<(u32, u32, u32)>,
    /// Area settings (`area N stub`, `area N range`), by area number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub areas: BTreeMap<u32, OspfArea>,
    /// `maximum-paths N`: equal-cost paths installed per destination (4 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths: Option<u8>,
    /// `passive-interface default`: every interface is passive except those in `not_passive`
    /// (`no passive-interface X`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_default: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_passive: Vec<String>,
    /// `redistribute static`: this router's static routes go to the others as external type-2
    /// routes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// `redistribute static route-map NAME`: only the static routes the map permits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_map: Option<String>,
    /// `redistribute SOURCE …` lines. (`redistribute_static` and `redistribute_map` above are
    /// what older lab files held; [`Ospf::sanitize`] moves them here on load.)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<redist::Redist>,
    /// `default-metric N`: the metric of redistributed routes that name none (20 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_metric: Option<u32>,
    /// `distribute-list … in|out`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distribute: Vec<redist::DistList>,
}

impl Ospf {
    /// Cleans what a lab file holds: the old static-only settings become a `redistribute`
    /// line, and the lists are bounded.
    pub fn sanitize(&mut self) {
        if self.redistribute_static {
            if !self.redistribute.iter().any(|r| r.source == redist::RedistSource::Static) {
                let mut r = redist::Redist::new(redist::RedistSource::Static);
                r.route_map = self.redistribute_map.take();
                self.redistribute.push(r);
            }
            self.redistribute_static = false;
        }
        self.redistribute_map = None;
        redist::sanitize_redistribute(&mut self.redistribute);
        redist::sanitize_dist_lists(&mut self.distribute);
        for a in self.areas.values_mut() {
            a.virtual_links.truncate(MAX_VIRTUAL_LINKS);
            // Options belong to a link that exists, once each, with a bounded key list.
            let links = a.virtual_links.clone();
            a.vlink_opts.retain(|v| links.contains(&v.peer));
            a.vlink_opts.dedup_by_key(|v| v.peer);
            for v in &mut a.vlink_opts {
                while v.md5_keys.len() > MAX_OSPF_MD5_KEYS {
                    v.md5_keys.pop_first();
                }
            }
            // A stub area and an NSSA exclude each other; the stub setting wins in a hostile file.
            if a.stub {
                a.nssa = false;
            }
        }
    }

    /// The `redistribute` line for a source, if there is one.
    pub fn redistributes(&self, source: redist::RedistSource) -> Option<&redist::Redist> {
        self.redistribute.iter().find(|r| r.source == source)
    }
}

/// The SNMP agent's settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SnmpConf {
    /// `snmp-server community NAME ro|rw`: (name, may write).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub communities: Vec<(String, bool)>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub contact: String,
    /// `snmp-server host A.B.C.D [version 2c] COMMUNITY`: managers that get traps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trap_hosts: Vec<(Ipv4Addr, String)>,
    /// `snmp-server enable traps …`: the notifications sent, of [`SNMP_TRAPS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traps: Vec<String>,
    /// `snmp-server group NAME v3 …`: SNMPv3 security levels and rights.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<SnmpGroup>,
    /// `snmp-server user NAME GROUP v3 …`: SNMPv3 users.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<SnmpUser>,
}

/// The notifications `snmp-server enable traps` turns on, in configuration order.
pub const SNMP_TRAPS: [&str; 3] = ["linkdown", "linkup", "coldstart"];
/// Most trap hosts, groups and users an agent keeps.
pub const MAX_SNMP_ITEMS: usize = 16;

impl SnmpConf {
    pub fn is_default(&self) -> bool {
        *self == SnmpConf::default()
    }

    /// Whether the agent answers at all (some community or SNMPv3 user).
    pub fn agent_on(&self) -> bool {
        !self.communities.is_empty() || !self.users.is_empty()
    }
}

/// An SNMPv3 group: the security level its users need, and whether they may write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpGroup {
    pub name: String,
    /// `auth`: messages must be authenticated; `noauth`: any message from a known user.
    #[serde(default)]
    pub auth: bool,
    /// `write VIEW` was given: sets are allowed.
    #[serde(default)]
    pub write: bool,
}

/// An SNMPv3 user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpUser {
    pub name: String,
    pub group: String,
    /// `auth md5|sha PASSWORD`: (`md5` or `sha`, the password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<(String, String)>,
}

/// A router's EIGRP for IPv6 process (RFC 7868): interfaces join it with `ipv6 eigrp N`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Eigrp6 {
    pub asn: u16,
    /// `eigrp router-id`: a 32-bit id, as for IPv4; without one, the highest IPv4 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive: Vec<String>,
    /// `shutdown` in the process: configured but not running.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shutdown: bool,
    /// `maximum-paths N` (4 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths: Option<u8>,
    /// `variance N`: feasible successors within N times the feasible distance are installed
    /// too (1 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variance: Option<u8>,
}

impl Eigrp6 {
    /// Paths installed per destination at most.
    pub fn max_paths(&self) -> usize {
        usize::from(self.maximum_paths.unwrap_or(4).max(1))
    }
}

/// A router's OSPFv3 process (RFC 5340): interfaces join it with `ipv6 ospf N area A`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ospf6 {
    pub process: u16,
    /// A 32-bit router ID, as in OSPFv2; without one, the highest IPv4 interface address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive: Vec<String>,
    /// `default-information originate`: advertise this router's IPv6 default route.
    #[serde(default)]
    pub default_originate: bool,
    /// `area N authentication ipsec spi …`: the protection every interface of the area uses
    /// unless it sets its own.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub area_auth: BTreeMap<u32, Ospf6Auth>,
}

/// The integrity algorithm of an OSPFv3 authentication header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ospf6AuthAlg {
    /// HMAC-MD5-96: a key of 32 hexadecimal digits.
    Md5,
    /// HMAC-SHA1-96: a key of 40 hexadecimal digits.
    Sha1,
}

/// How OSPFv3 packets are protected (RFC 4552: an IPsec Authentication Header on every packet).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ospf6Auth {
    /// `null`: no header, whatever the area says.
    Null,
    /// `ipsec spi N md5|sha1 KEY`: a header with that security parameter index and key.
    Ipsec { spi: u32, alg: Ospf6AuthAlg, key: String },
}

/// Most `area range` lines per area.
pub const MAX_AREA_RANGES: usize = 64;

/// Most `area N virtual-link` lines per area.
pub const MAX_VIRTUAL_LINKS: usize = 16;

/// One area's settings on a router.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OspfArea {
    /// `area N stub`: no external routes come in; the border router sends a default instead.
    #[serde(default)]
    pub stub: bool,
    /// `area N nssa`: a not-so-stubby area. External routes of its own routers travel as type 7
    /// LSAs and the border router translates them to type 5 for the rest of the network; no
    /// external routes come in. Exclusive with `stub`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nssa: bool,
    /// `area N stub no-summary` or `area N nssa no-summary` (on the border router): routes from
    /// other areas stay out too, a default route comes in instead.
    #[serde(default)]
    pub no_summary: bool,
    /// `area N nssa default-information-originate` (on the border router): a type 7 default
    /// route goes into the NSSA.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nssa_default: bool,
    /// `area N default-cost C` (on the border router): the metric of the default route the
    /// border router sends into a stub area or an NSSA (1 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cost: Option<u32>,
    /// `area N virtual-link ROUTER-ID`: the area carries a virtual link to that area border
    /// router, which joins a disconnected area (or the other end) to the backbone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_links: Vec<Ipv4Addr>,
    /// The options typed after `area N virtual-link ROUTER-ID` (timers and authentication), one
    /// entry per link that has any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vlink_opts: Vec<VirtualLinkOpts>,
    /// `area N nssa no-redistribution` (on the border router): its own redistributed routes
    /// stay out of the NSSA as type 7 LSAs (they still go to the rest of the network as type 5).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nssa_no_redist: bool,
    /// `area N nssa translate type7 always` (on a border router): this router translates the
    /// area's type 7 LSAs into type 5 whether or not it has the highest router ID.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nssa_translate_always: bool,
    /// `area N nssa default-information-originate nssa-only`: the default route's type 7 LSA has a
    /// clear P bit (it is never translated into a type 5 LSA; this simulator never translates a
    /// default route either way).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nssa_default_only: bool,
    /// `area N range`: the border router advertises these instead of the area's networks
    /// inside them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<Ipv4Net>,
    /// `area N authentication [message-digest]`: the type every interface in the area uses
    /// unless it sets its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<OspfAuthKind>,
}

/// The options of one `area N virtual-link ROUTER-ID` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualLinkOpts {
    /// The router ID at the far end.
    pub peer: Ipv4Addr,
    /// `hello-interval N` (seconds; 10 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello: Option<u16>,
    /// `dead-interval N` (seconds; four hello intervals when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead: Option<u16>,
    /// `retransmit-interval N` (seconds; 5 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmit: Option<u16>,
    /// `transmit-delay N` (seconds; 1 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transmit_delay: Option<u16>,
    /// `authentication [message-digest|null]`: the link's own type, which wins over the area's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<OspfAuthKind>,
    /// `authentication-key KEY`: the simple password (eight characters count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// `message-digest-key N md5 KEY`, by key id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub md5_keys: BTreeMap<u8, String>,
}

impl VirtualLinkOpts {
    /// A link with no option set.
    pub fn new(peer: Ipv4Addr) -> Self {
        VirtualLinkOpts {
            peer,
            hello: None,
            dead: None,
            retransmit: None,
            transmit_delay: None,
            auth: None,
            auth_key: None,
            md5_keys: BTreeMap::new(),
        }
    }

    /// Whether no option is set (the entry can go).
    pub fn is_empty(&self) -> bool {
        *self == VirtualLinkOpts::new(self.peer)
    }

    /// The hello and dead intervals in seconds (10, and four times the hello interval).
    pub fn timers(&self) -> (u16, u16) {
        let hello = self.hello.unwrap_or(10);
        (hello, self.dead.unwrap_or(hello.saturating_mul(4)))
    }
}

impl OspfArea {
    pub fn is_default(&self) -> bool {
        *self == OspfArea::default()
    }
}

impl Ospf {
    /// An area's settings (defaults when none were typed).
    pub fn area(&self, n: u32) -> OspfArea {
        self.areas.get(&n).cloned().unwrap_or_default()
    }
}

/// OSPF settings of one interface (`ip ospf cost`, `ip ospf priority`), kept apart from the
/// process as on real routers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OspfIf {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    /// `ip ospf hello-interval N` (seconds; 10 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello: Option<u16>,
    /// `ip ospf dead-interval N` (seconds; four hello intervals when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead: Option<u16>,
    /// `ip ospf retransmit-interval N` (seconds; 5 when not set): how long an update waits for its
    /// acknowledgement before it is sent again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmit: Option<u16>,
    /// `ip ospf transmit-delay N` (seconds; 1 when not set): added to the age of every LSA sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transmit_delay: Option<u16>,
    /// `ip ospf network point-to-point`: no DR or BDR on the link, and a loopback advertises
    /// its subnet instead of a host route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub p2p: bool,
    /// `ip ospf PROCESS area AREA`: (process, area), alongside or instead of `network`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<(u16, u32)>,
    /// `ip ospf authentication [message-digest|null]`: the interface's own type, which wins over
    /// the area's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<OspfAuthKind>,
    /// `ip ospf authentication-key KEY`: the simple password (eight characters count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// `ip ospf message-digest-key N md5 KEY`, by key id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub md5_keys: BTreeMap<u8, String>,
    /// `ip ospf authentication key-chain NAME`: the keys come from a key chain instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_chain: Option<String>,
}

/// How OSPF packets are authenticated (RFC 2328 Appendix D).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OspfAuthKind {
    /// Authentication type 0: nothing.
    Null,
    /// Authentication type 1: a clear-text password.
    Simple,
    /// Authentication type 2: a keyed MD5 digest.
    Md5,
}

/// Most message-digest keys one interface keeps.
pub const MAX_OSPF_MD5_KEYS: usize = 16;

/// `router rip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rip {
    /// 1 or 2 (both behave classless here; see the simulator).
    pub version: u8,
    /// `network <address>`: classful networks whose interfaces run RIP.
    #[serde(default)]
    pub networks: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive: Vec<String>,
    #[serde(default)]
    pub default_originate: bool,
    #[serde(default)]
    pub auto_summary: bool,
    /// `timers basic UPDATE INVALID HOLDDOWN FLUSH` (seconds; 30 180 180 240 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timers: Option<[u32; 4]>,
    /// `redistribute SOURCE [metric N] [route-map NAME]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<redist::Redist>,
    /// `default-metric N`: the hop count of redistributed routes that name none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_metric: Option<u8>,
    /// `distribute-list … in|out`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distribute: Vec<redist::DistList>,
}

impl Default for Rip {
    fn default() -> Self {
        Rip {
            version: 1,
            networks: Vec::new(),
            passive: Vec::new(),
            default_originate: false,
            auto_summary: false,
            timers: None,
            redistribute: Vec::new(),
            default_metric: None,
            distribute: Vec::new(),
        }
    }
}

/// RIP's timers when not set (RFC 2453 §3.8; hold-down as routers usually have it).
pub const RIP_TIMERS: [u32; 4] = [30, 180, 180, 240];

impl Rip {
    /// Update, invalid, hold-down and flush times (seconds).
    pub fn timers(&self) -> (u32, u32, u32, u32) {
        let [u, i, h, f] = self.timers.unwrap_or(RIP_TIMERS);
        (u.max(1), i.max(1), h, f.max(1))
    }

    /// The classful network of an address (class A /8, B /16, C /24).
    pub fn classful(a: Ipv4Addr) -> Ipv4Net {
        let first = a.octets()[0];
        let prefix = if first < 128 {
            8
        } else if first < 192 {
            16
        } else {
            24
        };
        Ipv4Net::new(a, prefix).network()
    }

    /// Whether an interface address falls under a `network` statement.
    pub fn covers(&self, ip: Ipv4Addr) -> bool {
        self.networks.iter().any(|n| Rip::classful(*n).contains(ip))
    }
}

/// Most `network` statements under one routing process.
pub const MAX_NETWORKS: usize = 256;

/// `router eigrp N` (RFC 7868), IPv4.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Eigrp {
    /// The autonomous system: routers only become neighbours within the same one.
    pub asn: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// `network A.B.C.D [wildcard]`.
    #[serde(default)]
    pub networks: Vec<EigrpNetwork>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive: Vec<String>,
    /// `auto-summary` (kept, not simulated: subnets are advertised as they are).
    #[serde(default)]
    pub auto_summary: bool,
    /// `maximum-paths N`: equal-cost (or, with `variance`, unequal-cost) paths installed per
    /// destination (4 when not set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_paths: Option<u8>,
    /// `variance N`: feasible successors whose distance is below N times the feasible distance
    /// are installed too (1 when not set: equal cost only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variance: Option<u8>,
    /// `redistribute SOURCE [metric BW DELAY REL LOAD MTU] [route-map NAME]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<redist::Redist>,
    /// `default-metric BW DELAY REL LOAD MTU`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_metric: Option<redist::EigrpMetric>,
    /// `distribute-list … in|out`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distribute: Vec<redist::DistList>,
}

impl Eigrp {
    /// Paths installed per destination at most.
    pub fn max_paths(&self) -> usize {
        usize::from(self.maximum_paths.unwrap_or(4).max(1))
    }
}

/// Per-interface EIGRP timers (`ip hello-interval eigrp AS N`, `ip hold-time eigrp AS N`):
/// (autonomous system, seconds). They live with the interface, so they survive `no router
/// eigrp`, and apply only to the process of that autonomous system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EigrpIfConf {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello: Option<(u16, u16)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<(u16, u16)>,
    /// The same for EIGRP for IPv6 (`ipv6 hello-interval eigrp AS N`, `ipv6 hold-time eigrp AS N`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello6: Option<(u16, u16)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold6: Option<(u16, u16)>,
}

impl Eigrp {
    /// Whether an interface address falls under a `network` statement.
    pub fn covers(&self, ip: Ipv4Addr) -> bool {
        self.networks.iter().any(|n| n.matches(ip))
    }
}

/// An EIGRP `network` statement: without a wildcard it takes the address's classful network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EigrpNetwork {
    pub address: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard: Option<Ipv4Addr>,
}

impl EigrpNetwork {
    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        match self.wildcard {
            Some(w) => {
                let keep = !u32::from(w);
                u32::from(ip) & keep == u32::from(self.address) & keep
            }
            None => Rip::classful(self.address).contains(ip),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfNetwork {
    pub address: Ipv4Addr,
    pub wildcard: Ipv4Addr,
    pub area: u32,
}

impl OspfNetwork {
    /// Whether an interface address falls under this statement.
    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        let keep = !u32::from(self.wildcard);
        u32::from(ip) & keep == u32::from(self.address) & keep
    }
}

/// A switch's VLAN interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Svi {
    pub vlan: VlanId,
    #[serde(default)]
    pub ip: Option<Ipv4Net>,
    /// HSRP groups (multilayer switches).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<Standby>,
    /// New VLAN interfaces start shut down, as on real switches.
    #[serde(default)]
    pub shutdown: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Ipv6Conf::is_default")]
    pub ipv6: Ipv6Conf,
    /// `ip nat inside` / `ip nat outside`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<NatSide>,
    /// `ip helper-address` (multilayer switches): DHCP relay targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub helpers: Vec<Ipv4Addr>,
    /// `ip access-group` (multilayer switches).
    #[serde(default, skip_serializing_if = "AccessGroups::is_empty")]
    pub access: AccessGroups,
}

impl Device {
    /// The tunnel interface, created (up, unconfigured) if missing. `None` past
    /// [`vpn::MAX_TUNNELS`].
    pub fn tunnel_mut(&mut self, number: u32) -> Option<&mut vpn::Tunnel> {
        if !self.tunnels.iter().any(|t| t.number == number) {
            if self.tunnels.len() >= vpn::MAX_TUNNELS {
                return None;
            }
            self.tunnels.push(vpn::Tunnel {
                number,
                ip: None,
                shutdown: false,
                description: String::new(),
                source: None,
                destination: None,
                protection: None,
                protection_shared: false,
                ipsec_vti: false,
            });
            self.tunnels.sort_by_key(|t| t.number);
        }
        self.tunnels.iter_mut().find(|t| t.number == number)
    }

    /// The VLAN interface, created (shut down, no address) if missing.
    pub fn svi_mut(&mut self, vlan: VlanId) -> Option<&mut Svi> {
        if !self.svis.iter().any(|s| s.vlan == vlan) {
            if self.svis.len() >= MAX_SUBIFS {
                return None;
            }
            self.svis.push(Svi {
                vlan,
                ip: None,
                standby: Vec::new(),
                shutdown: true,
                description: String::new(),
                ipv6: Ipv6Conf::default(),
                nat: None,
                helpers: Vec::new(),
                access: AccessGroups::default(),
            });
            self.svis.sort_by_key(|s| s.vlan);
        }
        self.svis.iter_mut().find(|s| s.vlan == vlan)
    }
}

/// The default spanning-tree bridge priority.
pub const STP_DEFAULT_PRIORITY: u16 = 32_768;

/// A DHCP pool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpPool {
    pub name: String,
    #[serde(default)]
    pub network: Option<Ipv4Net>,
    #[serde(default)]
    pub default_router: Option<Ipv4Addr>,
    #[serde(default)]
    pub dns: Option<Ipv4Addr>,
    /// `lease DAYS [HOURS [MINUTES]]` or `lease infinite` (`u32::MAX`), in seconds; one day
    /// when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_secs: Option<u32>,
    /// `domain-name NAME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// `vrf NAME`: the pool serves the interfaces of this VRF only (`None`: the global table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

/// Most DHCP pools and excluded ranges per device.
pub const MAX_DHCP_POOLS: usize = 64;

/// A console or vty line.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Line {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub login: bool,
    /// `login local`: ask for a username and check it against `username` lines.
    #[serde(default)]
    pub login_local: bool,
    /// `transport input`: the protocols remote logins may use (`None`: all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Vec<RemoteProto>>,
    /// `access-class N in`: who may log in (vty lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_class: Option<String>,
}

/// A remote login protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemoteProto {
    Telnet,
    Ssh,
}

impl RemoteProto {
    pub fn port(self) -> u16 {
        match self {
            RemoteProto::Telnet => 23,
            RemoteProto::Ssh => 22,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            RemoteProto::Telnet => "telnet",
            RemoteProto::Ssh => "ssh",
        }
    }
}

/// A local user (`username … secret|password …`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    /// A [`secret_hash`] (`secret`), or the password itself (`password`).
    pub credential: String,
    #[serde(default)]
    pub hashed: bool,
    /// `privilege 15`: the user logs in straight to privileged mode (1 otherwise).
    #[serde(default = "user_privilege", skip_serializing_if = "is_user_privilege")]
    pub privilege: u8,
}

fn user_privilege() -> u8 {
    1
}

fn is_user_privilege(p: &u8) -> bool {
    *p == 1
}

/// `duplex full` / `duplex half`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Duplex {
    Full,
    Half,
}

impl User {
    pub fn matches(&self, typed: &str) -> bool {
        if self.hashed { self.credential == secret_hash(typed) } else { self.credential == typed }
    }

    /// Whether two users hold the same secret (CHAP's shared secret), however each is stored.
    pub fn same_secret(&self, other: &User) -> bool {
        match (self.hashed, other.hashed) {
            (false, _) => other.matches(&self.credential),
            (true, false) => self.matches(&other.credential),
            (true, true) => self.credential == other.credential,
        }
    }
}

/// Passwords, lines and banner of a router or switch.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Access {
    /// `enable secret`: a hash (see [`secret_hash`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_secret: Option<String>,
    /// `enable password`: plain text (written obscured with password encryption on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_password: Option<String>,
    #[serde(default)]
    pub console: Line,
    #[serde(default)]
    pub vty: Line,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub banner_motd: String,
    #[serde(default)]
    pub password_encryption: bool,
    /// `no ip domain-lookup`.
    #[serde(default)]
    pub no_domain_lookup: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<User>,
    /// `ip domain-name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    /// `ip host NAME A.B.C.D`: names this device resolves by itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<(String, Ipv4Addr)>,
    /// `ip name-server A.B.C.D …`: the DNS servers, the first of which is asked (`Device::dns`
    /// holds it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_servers: Vec<Ipv4Addr>,
    /// The RSA key size, once `crypto key generate rsa` ran (SSH needs it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_bits: Option<u16>,
    /// `ip ssh version 2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_version: Option<u8>,
    /// `aaa new-model`: logins follow the AAA method list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub aaa: bool,
    /// `aaa authentication login default ...`, tried in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_methods: Vec<LoginMethod>,
    /// `radius-server host A.B.C.D key K`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub radius_servers: Vec<(Ipv4Addr, String)>,
    /// `tacacs-server host A.B.C.D key K`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tacacs_servers: Vec<(Ipv4Addr, String)>,
    /// `security passwords min-length N`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_password_len: Option<u8>,
    /// `login block-for S attempts N within W`: (block seconds, attempts, window seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_block: Option<(u32, u32, u32)>,
    /// `ip ssh time-out S`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_timeout: Option<u32>,
    /// `ip ssh authentication-retries N`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_retries: Option<u8>,
    /// `transport input` of the asynchronous lines of an octal card, by line number (1 to 16):
    /// what a reverse Telnet to port 2000 plus the line may use. A line with no entry takes none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub async_transport: BTreeMap<u8, Vec<RemoteProto>>,
}

/// A way to check a login, in an AAA method list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoginMethod {
    /// `group radius`: ask the RADIUS servers; if none answers, try the next method.
    Radius,
    /// `group tacacs+`: the same with the TACACS+ servers.
    Tacacs,
    /// `local`: the `username` lines.
    Local,
}

/// Most RADIUS servers a device knows.
pub const MAX_RADIUS_SERVERS: usize = 8;

impl Access {
    /// The login methods in force: the default list, else the local users.
    pub fn methods(&self) -> Vec<LoginMethod> {
        if self.login_methods.is_empty() { vec![LoginMethod::Local] } else { self.login_methods.clone() }
    }
    /// Whether the vty lines accept a login over this protocol right now.
    pub fn accepts(&self, p: RemoteProto) -> bool {
        let v = &self.vty;
        let allowed = v.transport.as_ref().is_none_or(|t| t.contains(&p));
        let aaa_ready = self.aaa
            && self.methods().iter().any(|m| match m {
                LoginMethod::Radius => !self.radius_servers.is_empty(),
                LoginMethod::Tacacs => !self.tacacs_servers.is_empty(),
                LoginMethod::Local => !self.users.is_empty(),
            });
        let auth = aaa_ready || (v.login_local && !self.users.is_empty()) || (v.login && v.password.is_some());
        let ssh_ready = p == RemoteProto::Telnet
            || (self.domain_name.is_some() && self.rsa_bits.is_some() && ((v.login_local && !self.users.is_empty()) || aaa_ready));
        allowed && auth && ssh_ready
    }
}

/// NetLabCraft's one-way hash for `enable secret` (64-bit FNV-1a, salted, iterated). Labs only:
/// it keeps the secret out of the configuration text; it is not meant to resist attack.
pub fn secret_hash(plain: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for _ in 0..1000 {
        for b in "netlabcraft:".bytes().chain(plain.bytes()) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("$pc${h:016x}")
}

/// `service password-encryption`'s reversible obscuring of line passwords (our own scheme).
pub fn obscure(plain: &str) -> String {
    plain.bytes().enumerate().map(|(i, b)| format!("{:02X}", b ^ 0x5a_u8.wrapping_add((i as u8).wrapping_mul(7)))).collect()
}

/// Reverses [`obscure`]; `None` for text that isn't obscured output.
pub fn unobscure(text: &str) -> Option<String> {
    if !text.len().is_multiple_of(2) || !text.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok().map(|b| b ^ 0x5a_u8.wrapping_add((i as u8).wrapping_mul(7))))
        .collect();
    String::from_utf8(bytes?).ok()
}

impl Device {
    /// A factory-fresh device of the kind's default model.
    pub fn new(id: DeviceId, kind: DeviceKind, name: String, x: f32, y: f32) -> Device {
        Device::of_model(id, models::default_for(kind), name, x, y)
    }

    /// A factory-fresh device of a catalogue model.
    pub fn of_model(id: DeviceId, model: &models::Model, name: String, x: f32, y: f32) -> Device {
        let kind = model.kind;
        let ports = model
            .port_names()
            .into_iter()
            .enumerate()
            .map(|(i, name)| Port {
                name,
                mac: MacAddr::local(id, u16::try_from(i).unwrap_or(u16::MAX)),
                shutdown: kind.ports_start_shut(),
                description: String::new(),
                ip: None,
                switchport: Switchport::default(),
                subifs: Vec::new(),
                portfast: false,
                port_security: None,
                ipv6: Ipv6Conf::default(),
                channel: None,
                serial: SerialConf::default(),
                standby: Vec::new(),
                wifi: None,
                cdp_off: false,
                lldp_tx_off: false,
                lldp_rx_off: false,
                speed: None,
                duplex: None,
                mdix_off: false,
                single_mode: false,
                keepalive: None,
                proxy_arp_off: false,
                dhcp: false,
                dhcp_router: None,
                bandwidth: None,
                delay: None,
                poe_never: false,
                routed: false,
                err_disabled: false,
                helpers: Vec::new(),
                access: AccessGroups::default(),
                nat: None,
                l2: l2sec::PortL2::default(),
                supplicant: None,
            })
            .collect();
        let mut d = Device {
            id,
            kind,
            model: model.id.to_string(),
            name,
            label: None,
            x,
            y,
            ports,
            gateway: None,
            gateway6: None,
            ip_routing: false,
            cdp_off: false,
            lldp_on: false,
            ntp_servers: Vec::new(),
            log_hosts: Vec::new(),
            ipv6_routing: false,
            ospf6: None,
            eigrp6: None,
            fhrp: fhrp::Fhrp::default(),
            track: track::Track::default(),
            sla: sla::Sla::default(),
            pbr: pbr::Pbr::default(),
            routes6: Vec::new(),
            routes: Vec::new(),
            default_networks: Vec::new(),
            vlans: BTreeMap::new(),
            vtp: Vtp::default(),
            rapid_stp: false,
            igmp: igmp::Igmp::default(),
            pim: pim::Pim::default(),
            archive: archive::Archive::default(),
            printer: usb::Printer::default(),
            usb: if model.id == usb::STICK_MODEL { usb::Stick::fresh() } else { usb::Stick::default() },
            mst: mst::Mst::default(),
            vrfs: Vec::new(),
            mpls: mpls::Mpls::default(),
            startup: None,
            dhcp_pools: Vec::new(),
            dhcp_excluded: Vec::new(),
            dhcp_client: false,
            dns: None,
            dhcp_lease: None,
            mgmt: mgmt::Mgmt::default(),
            nvram: mgmt::Nvram::default(),
            knobs: knobs::Knobs::default(),
            access: Access::default(),
            stp_priority: BTreeMap::new(),
            svis: Vec::new(),
            ospf: None,
            acls6: Vec::new(),
            ospf_if: BTreeMap::new(),
            dhcp6_pools: Vec::new(),
            dns6: None,
            rip: None,
            eigrp: None,
            bgp: None,
            prefix_lists: Vec::new(),
            prefix_lists6: Vec::new(),
            route_maps: Vec::new(),
            community_lists: Vec::new(),
            ext_community_lists: Vec::new(),
            as_path_lists: Vec::new(),
            bgp_community_new_format: false,
            eigrp_if: BTreeMap::new(),
            eigrp_summary: BTreeMap::new(),
            rip6: None,
            acls: Vec::new(),
            nat: Nat::default(),
            services: if kind == DeviceKind::Server { services::Services::server_defaults() } else { services::Services::default() },
            files: Vec::new(),
            mail: None,
            inbox: Vec::new(),
            ftp_login: None,
            snmp: SnmpConf::default(),
            vlan_dat_deleted: false,
            tunnels: Vec::new(),
            loopbacks: Vec::new(),
            crypto: vpn::Crypto::default(),
            qos: qos::Qos::default(),
            wlan: wlan::WlanConf::default(),
            firewall: firewall::Firewall::default(),
            host_fw: hostfw::HostFw::default(),
            pppoe: pppoe::PppoeClient::default(),
            pppoe_router: pppoe::RouterPppoe::default(),
            key_chains: keychain::KeyChains::default(),
            clock_unix: None,
            vpn_client: vpnclient::VpnClientSettings::default(),
            netflow: netflow::Netflow::default(),
            modules: BTreeMap::new(),
            powered_off: false,
            adapter: poe::needs_power(model).then_some(false),
            phone_numbers: BTreeMap::new(),
            bridges: if model.id == "Cloud" {
                vec![("Coaxial0".into(), "Phone0".into()), ("Coaxial1".into(), "Phone1".into()), ("Ethernet0".into(), "Ethernet1".into())]
            } else {
                Vec::new()
            },
            cell: cellular::CellConf::default(),
            voice: voice::Voice::default(),
            iot: if kind == DeviceKind::Iot { iot::Iot { interval: iot::DEFAULT_INTERVAL, ..iot::Iot::default() } } else { iot::Iot::default() },
            l2: l2sec::SwitchL2::default(),
            automation: automation::Automation::default(),
            pki: pki::Pki::default(),
            security: security::RouterSecurity::default(),
            board: board::Board::default(),
            psu: None,
        };
        // A board has no report timer of its own: its program reports when it says so.
        if !board::pins(model).is_empty() {
            d.iot.interval = 0;
        }
        d.ensure_default_vlan();
        if kind == DeviceKind::Iot {
            for p in d.ports.iter_mut().filter(|p| ifname::is_wireless(&p.name)) {
                p.wifi = Some(Wifi { ssid: iot::HOME_SSID.into(), key: None, channel: 6, login: None, ..Default::default() });
            }
        }
        d
    }

    /// Back to factory configuration, keeping identity, position and MACs.
    pub fn reset_config(&mut self) {
        let fresh = Device::of_model(self.id, self.catalogue_model(), self.name.clone(), self.x, self.y);
        // Card ports (modular routers) aren't in the model's list: they take the factory
        // settings every port of the kind starts with.
        let blank = fresh.ports.first().cloned();
        let switched: Vec<bool> = (0..self.ports.len()).map(|i| self.switch_card_port(i)).collect();
        for (i, p) in self.ports.iter_mut().enumerate() {
            let f = fresh.ports.iter().find(|f| f.name == p.name).cloned().or_else(|| blank.clone());
            if let Some(f) = f {
                // Switch-card ports start up, as a switch's do.
                let shutdown = f.shutdown && !switched.get(i).copied().unwrap_or(false);
                *p = Port { mac: p.mac, name: p.name.clone(), shutdown, ..f };
            }
        }
        self.gateway = None;
        self.gateway6 = None;
        self.ip_routing = false;
        self.cdp_off = false;
        self.lldp_on = false;
        self.ftp_login = None;
        self.snmp = SnmpConf::default();
        self.ntp_servers.clear();
        self.log_hosts.clear();
        self.netflow.reset_router();
        self.ipv6_routing = false;
        self.ospf6 = None;
        self.eigrp6 = None;
        self.fhrp = fhrp::Fhrp::default();
        self.track = track::Track::default();
        self.sla = sla::Sla::default();
        self.pbr = pbr::Pbr::default();
        self.routes6.clear();
        self.routes.clear();
        self.default_networks.clear();
        // The VLAN database and VTP settings live apart from the configuration (as in a
        // switch's flash) and survive a reload.
        self.dhcp_pools.clear();
        self.dhcp_excluded.clear();
        self.dhcp_client = false;
        self.dns = None;
        self.dhcp_lease = None;
        self.mgmt = mgmt::Mgmt::default();
        self.access = Access::default();
        self.stp_priority.clear();
        self.igmp = igmp::Igmp::default();
        self.pim = pim::Pim::default();
        self.mst = mst::Mst::default();
        self.svis.clear();
        self.ospf = None;
        self.rip = None;
        self.eigrp = None;
        self.bgp = None;
        self.prefix_lists.clear();
        self.prefix_lists6.clear();
        self.route_maps.clear();
        self.community_lists.clear();
        self.ext_community_lists.clear();
        self.as_path_lists.clear();
        self.bgp_community_new_format = false;
        self.acls6.clear();
        self.ospf_if.clear();
        self.key_chains = keychain::KeyChains::default();
        self.eigrp_if.clear();
        self.eigrp_summary.clear();
        self.rip6 = None;
        self.dhcp6_pools.clear();
        self.dns6 = None;
        self.acls.clear();
        self.nat = Nat::default();
        self.tunnels.clear();
        self.loopbacks.clear();
        self.crypto = vpn::Crypto::default();
        self.qos = qos::Qos::default();
        self.firewall = firewall::Firewall::default();
        self.voice = voice::Voice { tftp: self.voice.tftp, softphone: self.voice.softphone.take(), ..voice::Voice::default() };
        self.services = fresh.services;
        self.l2.reload();
        self.automation = automation::Automation {
            saved: std::mem::take(&mut self.automation.saved),
            managed: std::mem::take(&mut self.automation.managed),
            ..automation::Automation::default()
        };
        self.security = security::RouterSecurity::default();
        self.pki = pki::Pki::default();
    }

    /// What the workspace shows under the icon.
    pub fn display_name(&self) -> &str {
        self.label.as_deref().filter(|l| !l.trim().is_empty()).unwrap_or(&self.name)
    }

    /// Whether this device forwards IPv4 between its interfaces: a router, or a multilayer
    /// switch with `ip routing`.
    pub fn routes_ip(&self) -> bool {
        self.kind == DeviceKind::Router || (self.kind == DeviceKind::Switch && self.ip_routing)
    }

    /// The draw of this device in watts when it is on: a nominal figure per model (see
    /// [`models::Model::nominal_watts`]), what a power distribution device's breaker adds up.
    pub fn nominal_watts(&self) -> u32 {
        self.catalogue_model().nominal_watts()
    }

    /// The catalogue entry of this device (the kind's default if the id is unknown).
    pub fn catalogue_model(&self) -> &'static models::Model {
        models::find(&self.model).filter(|m| m.kind == self.kind).unwrap_or_else(|| models::default_for(self.kind))
    }

    pub fn ensure_default_vlan(&mut self) {
        if self.switches_frames() {
            self.vlans.entry(VlanId::DEFAULT).or_insert_with(|| "default".into());
        }
    }

    /// The port named `name`, accepting the usual abbreviations (`g0/1`, `fa 0/3`).
    pub fn port_index(&self, name: &str) -> Option<usize> {
        let target = ifname::parse(name)?;
        if target.sub.is_some() {
            return None;
        }
        self.ports.iter().position(|p| ifname::parse(&p.name).is_some_and(|n| n.same_port(&target)))
    }

    /// The default name a created VLAN gets (`VLAN0010`).
    pub fn default_vlan_name(v: VlanId) -> String {
        format!("VLAN{:04}", v.get())
    }
}

/// One end of a cable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct End {
    pub device: DeviceId,
    pub port: usize,
}

/// A cable between two ports, of a kind (see [`cable`]). Labs saved before cable types have
/// automatic cables, which are always the right kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub a: End,
    pub b: End,
    #[serde(default, skip_serializing_if = "cable::Cable::is_auto")]
    pub cable: cable::Cable,
}

/// The lab.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Topology {
    pub devices: Vec<Device>,
    pub links: Vec<Link>,
    /// Console cables (a PC's RS-232 port to a device's Console port): not network links.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consoles: Vec<cable::ConsoleCable>,
    /// Octal cables (a line of a router's octal card to a device's Console port): not network links.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub octals: Vec<cable::OctalCable>,
    /// USB data cables (a host's USB port to a printer, a board, a stick…): not network links.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usbs: Vec<usb::UsbCable>,
    /// The next device id (ids are never reused).
    pub next_id: u32,
    /// Free text shown with the lab (instructions, notes).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Notes placed on the workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<Annotation>,
    /// Groups of devices shown as one icon (a view aid: the simulation ignores them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clusters: Vec<Cluster>,
    /// A graded activity: instructions and the results to reach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<activity::Activity>,
    /// Where the equipment stands (cities, buildings, wiring closets) and hand-set cable lengths.
    #[serde(default, skip_serializing_if = "physical::Physical::is_default")]
    pub physical: physical::Physical,
    /// Simulation scenarios and their PDU lists.
    #[serde(default, skip_serializing_if = "scenario::Scenarios::is_default")]
    pub scenarios: scenario::Scenarios,
    /// The smart things' shared room: its physics settings and starting values.
    #[serde(default, skip_serializing_if = "environment::Environment::is_default")]
    pub environment: environment::Environment,
    /// The environments of the places (the Environments window): the clock and what each place sets.
    #[serde(default, skip_serializing_if = "environments::Environments::is_default")]
    pub environments: environments::Environments,
    /// The pictures of the lab (backgrounds and place icons), each stored once under its hash.
    #[serde(default, skip_serializing_if = "backdrop::Images::is_default")]
    pub images: backdrop::Images,
    /// The background of the logical workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<backdrop::Background>,
    /// Worked out from the lab by [`Topology::cell_refresh`], never saved: each cellular
    /// device's link to its tower and what the central office made of its attach.
    #[serde(skip)]
    pub cell_links: BTreeMap<DeviceId, cellular::CellLink>,
    /// Why a cellular device has no link (data off, out of range, tower full).
    #[serde(skip)]
    pub cell_none: BTreeMap<DeviceId, cellular::NoLink>,
    /// Cables that only work one way: the frames a port sends are lost (a cut fibre strand), while
    /// what arrives at it still comes in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_way: Vec<End>,
}

/// A note or drawing placed on the workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Annotation {
    pub id: u32,
    pub x: f32,
    pub y: f32,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub shape: Shape,
    /// Size (rectangle, ellipse) or the offset to the far end (line).
    #[serde(default)]
    pub w: f32,
    #[serde(default)]
    pub h: f32,
    /// Fill colour (rectangle, ellipse, polygon) or the base colour of a line or stroke, `#rrggbb`.
    /// Files from before the separate outline settings only have this one, and draw as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Whether the outline is drawn (none: it is). Lines and strokes are all outline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outline: Option<bool>,
    /// Outline colour, `#rrggbb` (none: a darker shade of `color`, as before).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outline_color: Option<String>,
    /// Outline width, 1 to [`MAX_OUTLINE_WIDTH`] (none: 1 on a box or polygon, 3 on a line or stroke).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outline_width: Option<u8>,
    /// A rectangle, ellipse or polygon left unfilled.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_fill: bool,
    /// The corners of a polygon or the path of a freehand stroke, relative to `x`, `y`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub points: Vec<[f32; 2]>,
    /// The cluster whose view shows it (none: the top level).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<u32>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// Widest outline a drawing may have.
pub const MAX_OUTLINE_WIDTH: u8 = 8;

/// A change to a drawing's look; `None` leaves a setting as it is. `fill` is `Some(None)` for no fill.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StylePatch {
    pub outline: Option<bool>,
    pub outline_color: Option<String>,
    pub outline_width: Option<u8>,
    pub fill: Option<Option<String>>,
}

impl StylePatch {
    pub fn is_empty(&self) -> bool {
        *self == StylePatch::default()
    }
}

impl Annotation {
    /// Whether the outline is drawn.
    pub fn has_outline(&self) -> bool {
        self.outline.unwrap_or(true)
    }

    /// The outline width: what was set, else 1 on a box or polygon and 3 on a line or stroke.
    pub fn outline_px(&self) -> u8 {
        let default = if matches!(self.shape, Shape::Line | Shape::Freehand) { 3 } else { 1 };
        self.outline_width.map_or(default, |w| w.clamp(1, MAX_OUTLINE_WIDTH))
    }

    /// Applies a style after checking all of it, so a refused patch changes nothing.
    pub fn apply_style(&mut self, patch: &StylePatch) -> Result<()> {
        let check = |c: &str| parse_color(c).map(|_| ()).ok_or_else(|| ModelError::Invalid(format!("`{c}` is not a #rrggbb colour")));
        if self.shape == Shape::Text {
            return Err(ModelError::Invalid("a text note has no outline or fill".into()));
        }
        let line = matches!(self.shape, Shape::Line | Shape::Freehand);
        if let Some(c) = &patch.outline_color {
            check(c)?;
        }
        if let Some(Some(c)) = &patch.fill {
            check(c)?;
        }
        if let Some(w) = patch.outline_width
            && !(1..=MAX_OUTLINE_WIDTH).contains(&w)
        {
            return Err(ModelError::Invalid(format!("the outline width is 1 to {MAX_OUTLINE_WIDTH}")));
        }
        if line && matches!(patch.fill, Some(None)) {
            return Err(ModelError::Invalid("a line has no fill".into()));
        }
        if line && patch.outline == Some(false) {
            return Err(ModelError::Invalid("a line is all outline".into()));
        }
        if let Some(o) = patch.outline {
            self.outline = Some(o);
        }
        if let Some(c) = &patch.outline_color {
            self.outline_color = Some(c.clone());
        }
        if let Some(w) = patch.outline_width {
            self.outline_width = Some(w);
        }
        match &patch.fill {
            Some(None) => self.no_fill = true,
            Some(Some(c)) => {
                self.no_fill = false;
                self.color = Some(c.clone());
            }
            None => {}
        }
        Ok(())
    }
}

/// What an annotation draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Shape {
    #[default]
    Text,
    Rectangle,
    Ellipse,
    Line,
    /// A path drawn by hand (`points`).
    Freehand,
    /// A closed, filled shape through `points`.
    Polygon,
}

impl Shape {
    pub fn from_id(s: &str) -> Option<Shape> {
        Some(match s {
            "text" | "note" => Shape::Text,
            "rectangle" | "rect" => Shape::Rectangle,
            "ellipse" => Shape::Ellipse,
            "line" => Shape::Line,
            "freehand" | "pencil" => Shape::Freehand,
            "polygon" => Shape::Polygon,
            _ => return None,
        })
    }
}

/// Parses `#rrggbb`.
pub fn parse_color(s: &str) -> Option<[u8; 3]> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 {
        return None;
    }
    let v = |i: usize| u8::from_str_radix(h.get(i..i + 2)?, 16).ok();
    Some([v(0)?, v(2)?, v(4)?])
}

/// Most workspace notes, and the longest note.
pub const MAX_ANNOTATIONS: usize = 1_000;
pub const MAX_ANNOTATION_TEXT: usize = 4_000;
/// Smallest side of a resized rectangle or ellipse, and shortest reach of a resized line (workspace units).
pub const MIN_DRAWING_SIZE: f32 = 4.0;
/// Largest side of a resized drawing (workspace units).
pub const MAX_DRAWING_SIZE: f32 = 100_000.0;

impl Topology {
    pub fn new() -> Topology {
        Topology {
            devices: Vec::new(),
            links: Vec::new(),
            consoles: Vec::new(),
            octals: Vec::new(),
            usbs: Vec::new(),
            next_id: 1,
            notes: String::new(),
            annotations: Vec::new(),
            clusters: Vec::new(),
            activity: None,
            environment: environment::Environment::default(),
            environments: environments::Environments::default(),
            images: backdrop::Images::default(),
            background: None,
            physical: physical::Physical::default(),
            scenarios: scenario::Scenarios::default(),
            cell_links: BTreeMap::new(),
            cell_none: BTreeMap::new(),
            one_way: Vec::new(),
        }
    }

    /// Whether what this port sends is lost (see [`Topology::one_way`]).
    pub fn tx_cut(&self, end: End) -> bool {
        self.one_way.contains(&end) && self.peer(end).is_some()
    }

    /// Cuts (or restores) the strand a port sends on. Only a cabled port can be cut.
    pub fn set_tx_cut(&mut self, end: End, cut: bool) -> Result<()> {
        if self.peer(end).is_none() {
            return Err(ModelError::Invalid(format!("{} has no cable", self.end_label(end))));
        }
        self.one_way.retain(|e| *e != end);
        if cut {
            self.one_way.push(end);
        }
        Ok(())
    }

    pub fn device(&self, id: DeviceId) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == id)
    }

    pub fn device_mut(&mut self, id: DeviceId) -> Option<&mut Device> {
        self.devices.iter_mut().find(|d| d.id == id)
    }

    /// By hostname (case-insensitive) or `#id`.
    pub fn find(&self, name_or_id: &str) -> Option<&Device> {
        let s = name_or_id.trim();
        if let Some(n) = s.strip_prefix('#').and_then(|n| n.parse::<u32>().ok()) {
            return self.device(DeviceId(n));
        }
        self.devices.iter().find(|d| d.name.eq_ignore_ascii_case(s))
    }

    pub fn resolve(&self, name_or_id: &str) -> Result<DeviceId> {
        self.find(name_or_id).map(|d| d.id).ok_or_else(|| ModelError::NoDevice(name_or_id.to_string()))
    }

    /// Whether `name` is free for `except` (a device keeping its own name is fine).
    pub fn name_free(&self, name: &str, except: Option<DeviceId>) -> bool {
        !self.devices.iter().any(|d| Some(d.id) != except && d.name.eq_ignore_ascii_case(name))
    }

    fn next_name(&self, kind: DeviceKind) -> String {
        (1..).map(|n| format!("{}{n}", kind.name_prefix())).find(|n| self.name_free(n, None)).unwrap_or_default()
    }

    /// Adds a factory-fresh device; `name` defaults to the next free `R1`/`S1`/`PC1`.
    pub fn add_device(&mut self, kind: DeviceKind, name: Option<&str>, x: f32, y: f32) -> Result<DeviceId> {
        self.add_model(models::default_for(kind), name, x, y)
    }

    /// Adds a factory-fresh device of a catalogue model.
    pub fn add_model(&mut self, model: &models::Model, name: Option<&str>, x: f32, y: f32) -> Result<DeviceId> {
        let kind = model.kind;
        if self.devices.len() >= MAX_DEVICES {
            return Err(ModelError::TooManyDevices);
        }
        let name = match name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) => {
                validate_hostname(n)?;
                if !self.name_free(n, None) {
                    return Err(ModelError::NameTaken(n.to_string()));
                }
                n.to_string()
            }
            None => match model.name_prefix() {
                Some(prefix) => (1..).map(|n| format!("{prefix}{n}")).find(|n| self.name_free(n, None)).unwrap_or_default(),
                None => self.next_name(kind),
            },
        };
        let id = DeviceId(self.next_id.max(1));
        self.next_id = id.0.saturating_add(1);
        let (x, y) = (finite(x), finite(y));
        self.devices.push(Device::of_model(id, model, name, x, y));
        Ok(id)
    }

    /// Removes a device and its cables.
    pub fn remove_device(&mut self, id: DeviceId) -> Result<Device> {
        let i = self.devices.iter().position(|d| d.id == id).ok_or_else(|| ModelError::NoDevice(id.to_string()))?;
        self.links.retain(|l| l.a.device != id && l.b.device != id);
        self.one_way.retain(|e| e.device != id);
        self.consoles.retain(|c| c.pc != id && c.device != id);
        self.octals.retain(|o| o.router != id && o.device != id);
        self.usbs.retain(|c| c.host != id && c.device != id);
        for d in &mut self.devices {
            d.board.wires.retain(|w| w.thing != id);
        }
        for c in &mut self.clusters {
            c.devices.retain(|d| *d != id);
        }
        let d = self.devices.remove(i);
        self.prune_physical();
        Ok(d)
    }

    pub fn rename(&mut self, id: DeviceId, name: &str) -> Result<()> {
        let name = name.trim();
        validate_hostname(name)?;
        if !self.name_free(name, Some(id)) {
            return Err(ModelError::NameTaken(name.to_string()));
        }
        self.device_mut(id).ok_or_else(|| ModelError::NoDevice(id.to_string()))?.name = name.to_string();
        Ok(())
    }

    /// Adds a workspace note; returns its id.
    pub fn add_annotation(&mut self, x: f32, y: f32, text: &str) -> Result<u32> {
        if self.annotations.len() >= MAX_ANNOTATIONS {
            return Err(ModelError::Invalid(format!("at most {MAX_ANNOTATIONS} notes")));
        }
        let id = self.annotations.iter().map(|a| a.id).max().unwrap_or(0).saturating_add(1);
        self.annotations.push(Annotation {
            id,
            x: finite(x),
            y: finite(y),
            text: text.chars().take(MAX_ANNOTATION_TEXT).collect(),
            shape: Shape::Text,
            w: 0.0,
            h: 0.0,
            color: None,
            outline: None,
            outline_color: None,
            outline_width: None,
            no_fill: false,
            points: Vec::new(),
            cluster: None,
        });
        Ok(id)
    }

    /// Adds a drawing (rectangle, ellipse or line); returns its id.
    pub fn add_drawing(&mut self, shape: Shape, x: f32, y: f32, w: f32, h: f32, color: Option<&str>) -> Result<u32> {
        let id = self.add_annotation(x, y, "")?;
        let color = color.filter(|c| parse_color(c).is_some()).map(str::to_string);
        if let Ok(a) = self.annotation_mut(id) {
            a.shape = shape;
            a.w = finite(w);
            a.h = finite(h);
            a.color = color;
        }
        Ok(id)
    }

    /// Resizes a rectangle, ellipse or line. A box is normalised (positive width and height, corner at the
    /// top left) and kept between `MIN_DRAWING_SIZE` and `MAX_DRAWING_SIZE` on each side; a line keeps its
    /// direction and must reach at least `MIN_DRAWING_SIZE` (`w`, `h` are the offset to its far end).
    /// Text, freehand strokes and polygons are not resizable.
    pub fn resize_drawing(&mut self, id: u32, x: f32, y: f32, w: f32, h: f32) -> Result<()> {
        let a = self.annotation_mut(id)?;
        let (x, y, w, h) = (finite(x), finite(y), w.clamp(-MAX_DRAWING_SIZE, MAX_DRAWING_SIZE), h.clamp(-MAX_DRAWING_SIZE, MAX_DRAWING_SIZE));
        let (w, h) = (if w.is_finite() { w } else { 0.0 }, if h.is_finite() { h } else { 0.0 });
        match a.shape {
            Shape::Rectangle | Shape::Ellipse => {
                let (left, right) = (x.min(x + w), x.max(x + w));
                let (top, bottom) = (y.min(y + h), y.max(y + h));
                a.x = finite(left);
                a.y = finite(top);
                a.w = (right - left).clamp(MIN_DRAWING_SIZE, MAX_DRAWING_SIZE);
                a.h = (bottom - top).clamp(MIN_DRAWING_SIZE, MAX_DRAWING_SIZE);
            }
            Shape::Line => {
                if w.abs().max(h.abs()) < MIN_DRAWING_SIZE {
                    return Err(ModelError::Invalid(format!("a line must reach at least {MIN_DRAWING_SIZE} units")));
                }
                a.x = x;
                a.y = y;
                a.w = w;
                a.h = h;
            }
            _ => return Err(ModelError::Invalid("only rectangles, ellipses and lines can be resized".into())),
        }
        Ok(())
    }

    pub fn annotation_mut(&mut self, id: u32) -> Result<&mut Annotation> {
        self.annotations.iter_mut().find(|a| a.id == id).ok_or_else(|| ModelError::Invalid(format!("no note {id}")))
    }

    /// The cable plugged into a port.
    pub fn link_at(&self, end: End) -> Option<&Link> {
        self.links.iter().find(|l| l.a == end || l.b == end)
    }

    /// The far end of the cable plugged into a port.
    /// The port at the other end: of the cable, or for a Wi-Fi host the access point's radio.
    pub fn peer(&self, end: End) -> Option<End> {
        self.link_at(end).map(|l| if l.a == end { l.b } else { l.a }).or_else(|| self.wifi_ap_of(end)).or_else(|| self.cell_peer(end))
    }

    /// The first port of a device with no cable.
    pub fn free_port(&self, id: DeviceId) -> Option<usize> {
        let d = self.device(id)?;
        (0..d.ports.len()).find(|&p| self.link_at(End { device: id, port: p }).is_none())
    }

    /// The first free port of a device that a cable from a serial (or Ethernet) port fits.
    pub fn free_port_for(&self, id: DeviceId, serial: bool) -> Option<usize> {
        let d = self.device(id)?;
        (0..d.ports.len())
            .find(|&p| self.link_at(End { device: id, port: p }).is_none() && d.ports.get(p).is_some_and(|x| ifname::is_serial(&x.name) == serial))
    }

    /// Whether a switch port runs as a trunk: configured so, or negotiated with DTP (desirable
    /// agrees with trunk, desirable or auto; auto only with trunk or desirable; nothing
    /// negotiates with a port that sends no DTP).
    pub fn is_trunk(&self, end: End) -> bool {
        let port = |e: End| self.device(e.device).filter(|d| d.is_switchport(e.port)).and_then(|d| d.ports.get(e.port));
        let Some(p) = port(end) else { return false };
        let mine = p.switchport.mode;
        match mine {
            SwitchportMode::Trunk => true,
            SwitchportMode::Access => false,
            SwitchportMode::DynamicAuto | SwitchportMode::DynamicDesirable => {
                let Some(q) = self.peer(end).and_then(port) else { return false };
                if q.switchport.nonegotiate {
                    return false;
                }
                matches!(
                    (mine, q.switchport.mode),
                    (SwitchportMode::DynamicDesirable, SwitchportMode::Trunk | SwitchportMode::DynamicDesirable | SwitchportMode::DynamicAuto)
                        | (SwitchportMode::DynamicAuto, SwitchportMode::Trunk | SwitchportMode::DynamicDesirable)
                )
            }
        }
    }

    /// Whether a port is serial.
    pub fn is_serial(&self, end: End) -> bool {
        self.device(end.device).and_then(|d| d.ports.get(end.port)).is_some_and(|p| ifname::is_serial(&p.name))
    }

    /// On a serial cable, the DCE end, which provides the clock: the end cabled first, or the
    /// far one on a Serial DTE cable.
    pub fn dce_of(&self, end: End) -> Option<End> {
        let l = self.link_at(end)?;
        let dce = if l.cable == cable::Cable::SerialDte { l.b } else { l.a };
        self.is_serial(dce).then_some(dce)
    }

    pub(crate) fn check_end(&self, end: End) -> Result<()> {
        let d = self.device(end.device).ok_or_else(|| ModelError::NoDevice(end.device.to_string()))?;
        let p = d.ports.get(end.port).ok_or_else(|| ModelError::NoPort(d.name.clone(), format!("#{}", end.port)))?;
        if self.link_at(end).is_some() {
            return Err(ModelError::PortInUse(d.name.clone(), p.name.clone()));
        }
        Ok(())
    }

    /// Cables two free ports with an automatic cable (on a serial cable the first end is the
    /// DCE).
    pub fn connect(&mut self, a: End, b: End) -> Result<()> {
        self.connect_with(a, b, cable::Cable::Auto)
    }

    /// Unplugs the cable at a port; returns it.
    pub fn disconnect(&mut self, end: End) -> Option<Link> {
        let i = self.links.iter().position(|l| l.a == end || l.b == end)?;
        let l = self.links.remove(i);
        self.one_way.retain(|e| *e != l.a && *e != l.b);
        self.prune_physical();
        Some(l)
    }

    /// `Device Port` for messages.
    pub fn end_label(&self, end: End) -> String {
        match self.device(end.device) {
            Some(d) => format!("{} {}", d.name, d.ports.get(end.port).map_or("?", |p| p.name.as_str())),
            None => format!("{} ?", end.device),
        }
    }

    /// Repairs what a hand-edited or hostile file could break: dangling or duplicate cables,
    /// duplicate names and ids, non-finite positions, missing VLAN 1, oversized lists.
    pub fn sanitize(&mut self) {
        self.environment.sanitize();
        if let Some(a) = &mut self.activity {
            a.sanitize();
        }
        self.devices.truncate(MAX_DEVICES);
        let mut seen_ids = std::collections::BTreeSet::new();
        self.devices.retain(|d| seen_ids.insert(d.id));
        let max_id = self.devices.iter().map(|d| d.id.0).max().unwrap_or(0);
        self.next_id = self.next_id.max(max_id.saturating_add(1)).max(1);
        let mut names = std::collections::BTreeSet::new();
        for i in 0..self.devices.len() {
            let Some(d) = self.devices.get(i) else { continue };
            let mut name: String = d.name.trim().chars().take(MAX_NAME).collect();
            if name.is_empty() || validate_hostname(&name).is_err() || names.contains(&name.to_ascii_lowercase()) {
                let kind = d.kind;
                name = (1..)
                    .map(|n| format!("{}{n}", kind.name_prefix()))
                    .find(|n| !names.contains(&n.to_ascii_lowercase()) && self.name_free(n, Some(d.id)))
                    .unwrap_or_default();
            }
            names.insert(name.to_ascii_lowercase());
            if let Some(d) = self.devices.get_mut(i) {
                d.name = name;
                d.model = d.catalogue_model().id.to_string();
                d.x = finite(d.x);
                d.y = finite(d.y);
                d.routes.truncate(MAX_ROUTES);
                d.dhcp_pools.truncate(MAX_DHCP_POOLS);
                d.dhcp_excluded.truncate(MAX_DHCP_POOLS);
                d.tunnels.truncate(vpn::MAX_TUNNELS);
                d.tunnels.sort_by_key(|t| t.number);
                d.tunnels.dedup_by_key(|t| t.number);
                d.loopbacks.truncate(routing::MAX_LOOPBACKS);
                d.loopbacks.sort_by_key(|l| l.number);
                d.loopbacks.dedup_by_key(|l| l.number);
                d.crypto.sanitize();
                d.pki.sanitize();
                d.qos.sanitize();
                d.security.sanitize();
                d.firewall.sanitize();
                d.host_fw.sanitize();
                d.pppoe.sanitize();
                d.pppoe_router.sanitize();
                d.key_chains.sanitize();
                d.vpn_client.sanitize();
                d.netflow.sanitize();
                d.services.pppoe.sanitize();
                services::sanitize_host_files(&mut d.files);
                d.sanitize_modules();
                d.sanitize_bridges();
                d.sanitize_phone_numbers();
                d.voice.sanitize();
                d.iot.sanitize();
                d.sanitize_board();
                d.sanitize_psu();
                d.sanitize_cellular();
                d.nat.timeouts.sanitize();
                for p in &mut d.ports {
                    p.subifs.truncate(MAX_SUBIFS);
                    p.subifs.sort_by_key(|s| s.number);
                    p.subifs.dedup_by_key(|s| s.number);
                    p.bandwidth = p.bandwidth.filter(|b| *b > 0);
                }
                if let Some(e) = &mut d.eigrp {
                    e.networks.truncate(MAX_NETWORKS);
                    e.passive.truncate(MAX_NETWORKS);
                    redist::sanitize_redistribute(&mut e.redistribute);
                    redist::sanitize_dist_lists(&mut e.distribute);
                    if let Some(m) = &mut e.default_metric {
                        m.sanitize();
                    }
                }
                if let Some(o) = &mut d.ospf {
                    o.sanitize();
                }
                if let Some(r) = &mut d.rip {
                    redist::sanitize_redistribute(&mut r.redistribute);
                    redist::sanitize_dist_lists(&mut r.distribute);
                    r.default_metric = r.default_metric.map(|m| m.clamp(1, 16));
                }
                if let Some(e) = &mut d.eigrp6 {
                    e.passive.truncate(MAX_NETWORKS);
                }
                if let Some(b) = &mut d.bgp {
                    b.sanitize();
                }
                policy::sanitize_prefix_lists(&mut d.prefix_lists);
                policy6::sanitize_prefix_lists6(&mut d.prefix_lists6);
                policy::sanitize_route_maps(&mut d.route_maps);
                policy::sanitize_community_lists(&mut d.community_lists);
                policy::sanitize_ext_community_lists(&mut d.ext_community_lists);
                policy::sanitize_as_path_lists(&mut d.as_path_lists);
                d.fhrp.sanitize();
                d.default_networks.truncate(MAX_DEFAULT_NETWORKS);
                d.track.sanitize();
                d.sla.sanitize();
                d.pbr.sanitize();
                span::sanitize(&mut d.l2.span);
                d.ensure_default_vlan();
            }
        }
        self.annotations.truncate(MAX_ANNOTATIONS);
        let mut note_ids = std::collections::BTreeSet::new();
        self.annotations.retain(|a| note_ids.insert(a.id));
        for a in &mut self.annotations {
            a.x = finite(a.x);
            a.y = finite(a.y);
            a.w = finite(a.w);
            a.h = finite(a.h);
            if a.color.as_deref().is_some_and(|c| parse_color(c).is_none()) {
                a.color = None;
            }
            if a.outline_color.as_deref().is_some_and(|c| parse_color(c).is_none()) {
                a.outline_color = None;
            }
            a.outline_width = a.outline_width.map(|w| w.clamp(1, MAX_OUTLINE_WIDTH));
            a.text = a.text.chars().take(MAX_ANNOTATION_TEXT).collect();
        }
        self.sanitize_workspace();
        let mut used = std::collections::BTreeSet::new();
        let devices = &self.devices;
        let valid = |e: End| devices.iter().any(|d| d.id == e.device && e.port < d.ports.len());
        self.links.retain(|l| {
            l.a != l.b
                && valid(l.a)
                && valid(l.b)
                && used.insert((l.a.device, l.a.port))
                && used.insert((l.b.device, l.b.port))
                && !l.cable.is_off_network()
        });
        self.sanitize_consoles();
        self.sanitize_octals();
        self.sanitize_usb();
        self.sanitize_wires();
        self.sanitize_physical();
        self.sanitize_backdrops();
        self.sanitize_environments();
        self.cell_refresh();
        let ids: Vec<DeviceId> = self.devices.iter().map(|d| d.id).collect();
        self.scenarios.sanitize(&ids);
    }
}

pub(crate) fn finite(v: f32) -> f32 {
    if v.is_finite() { v.clamp(-1.0e6, 1.0e6) } else { 0.0 }
}

/// A hostname: 1–63 characters, letters, digits, `-` and `_`, starting with a letter or digit.
pub fn validate_hostname(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(ModelError::Invalid(format!("`{name}` is not a valid hostname (letters, digits, - and _, up to {MAX_NAME})"))) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_get_names_ports_and_stable_macs() {
        let mut t = Topology::new();
        let r = t.add_device(DeviceKind::Router, None, 0.0, 0.0).unwrap();
        let r2 = t.add_device(DeviceKind::Router, None, 0.0, 0.0).unwrap();
        let s = t.add_device(DeviceKind::Switch, Some("Core"), 0.0, 0.0).unwrap();
        assert_eq!(t.device(r).unwrap().name, "R1");
        assert_eq!(t.device(r2).unwrap().name, "R2");
        assert_eq!(t.find("core").unwrap().id, s);
        assert_eq!(t.find("#1").unwrap().id, r);
        let sw = t.device(s).unwrap();
        assert_eq!(sw.ports.len(), 26);
        assert!(!sw.ports[0].shutdown && t.device(r).unwrap().ports[0].shutdown);
        assert_eq!(sw.vlans.get(&VlanId::DEFAULT).map(String::as_str), Some("default"));
        assert_eq!(sw.port_index("g0/2"), Some(25));
        assert_eq!(sw.port_index("fa 0/3"), Some(2));
        assert_eq!(sw.port_index("Fa0/30"), None);
        assert!(t.add_device(DeviceKind::Pc, Some("core"), 0.0, 0.0).is_err());
        assert!(t.add_device(DeviceKind::Pc, Some("bad name"), 0.0, 0.0).is_err());
    }

    #[test]
    fn cables_take_free_ports_only() {
        let mut t = Topology::new();
        let a = t.add_device(DeviceKind::Pc, None, 0.0, 0.0).unwrap();
        let b = t.add_device(DeviceKind::Switch, None, 0.0, 0.0).unwrap();
        let c = t.add_device(DeviceKind::Pc, None, 0.0, 0.0).unwrap();
        t.connect(End { device: a, port: 0 }, End { device: b, port: 0 }).unwrap();
        assert!(matches!(t.connect(End { device: c, port: 0 }, End { device: b, port: 0 }), Err(ModelError::PortInUse(..))));
        assert!(t.connect(End { device: c, port: 0 }, End { device: c, port: 0 }).is_err());
        assert!(t.connect(End { device: c, port: 5 }, End { device: b, port: 1 }).is_err());
        assert_eq!(t.free_port(b), Some(1));
        assert_eq!(t.free_port(a), None);
        assert_eq!(t.peer(End { device: b, port: 0 }), Some(End { device: a, port: 0 }));
        t.remove_device(a).unwrap();
        assert!(t.links.is_empty());
    }

    #[test]
    fn secrets_hash_and_obscure() {
        assert_eq!(secret_hash("class"), secret_hash("class"));
        assert_ne!(secret_hash("class"), secret_hash("cisco"));
        assert!(secret_hash("x").starts_with("$pc$"));
        let o = obscure("cisco123");
        assert_ne!(o, "cisco123");
        assert_eq!(unobscure(&o).as_deref(), Some("cisco123"));
        assert_eq!(unobscure("zz"), None);
        assert_eq!(unobscure("ABC"), None);
    }

    #[test]
    fn reset_keeps_identity() {
        let mut t = Topology::new();
        let r = t.add_device(DeviceKind::Router, None, 5.0, 6.0).unwrap();
        let d = t.device_mut(r).unwrap();
        let mac = d.ports[1].mac;
        d.ports[1].shutdown = false;
        d.ports[1].ip = Some("10.0.0.1/24".parse().unwrap());
        d.ports[1].subif_mut(10).unwrap().vlan = VlanId::new(10);
        d.reset_config();
        assert!(d.ports[1].shutdown && d.ports[1].ip.is_none() && d.ports[1].subifs.is_empty());
        assert_eq!(d.ports[1].mac, mac);
        assert_eq!((d.x, d.y, d.name.as_str()), (5.0, 6.0, "R1"));
    }

    #[test]
    fn sanitize_repairs_hostile_documents() {
        let mut t = Topology::new();
        let a = t.add_device(DeviceKind::Pc, None, 0.0, 0.0).unwrap();
        let b = t.add_device(DeviceKind::Pc, None, 0.0, 0.0).unwrap();
        t.devices[1].name = "pc1".into();
        t.devices[0].x = f32::NAN;
        t.devices.push(t.devices[0].clone());
        t.links.push(Link { a: End { device: a, port: 0 }, b: End { device: b, port: 0 }, cable: cable::Cable::Auto });
        t.links.push(Link { a: End { device: a, port: 0 }, b: End { device: b, port: 0 }, cable: cable::Cable::Auto });
        t.links.push(Link { a: End { device: a, port: 9 }, b: End { device: DeviceId(77), port: 0 }, cable: cable::Cable::Auto });
        t.next_id = 0;
        t.sanitize();
        assert_eq!(t.devices.len(), 2);
        assert_eq!(t.links.len(), 1);
        assert_ne!(t.devices[0].name.to_lowercase(), t.devices[1].name.to_lowercase());
        assert_eq!(t.devices[0].x, 0.0);
        assert_eq!(t.next_id, 3);
    }
}
