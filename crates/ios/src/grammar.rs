//! The command grammar: every command is a path of tokens, matched with unambiguous prefixes
//! (`sh ip int br`). The same table answers `?` help and Tab completion.

/// One position in a command path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tok {
    /// A keyword, matched by unambiguous prefix.
    K(&'static str),
    /// One argument word; the text is its help placeholder (`A.B.C.D`).
    Arg(&'static str),
    /// The rest of the line (one or more words).
    Rest(&'static str),
}

/// Where a command is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Modes(pub u128);

impl Modes {
    pub const USER: Modes = Modes(1);
    pub const EXEC: Modes = Modes(2);
    pub const CONFIG: Modes = Modes(4);
    pub const IF: Modes = Modes(8);
    pub const SUBIF: Modes = Modes(16);
    pub const VLAN: Modes = Modes(32);
    pub const ROUTER: Modes = Modes(64);
    pub const SWITCH: Modes = Modes(128);
    pub const LINE: Modes = Modes(256);
    pub const DHCP: Modes = Modes(512);
    /// A switch's VLAN interface.
    pub const SVI: Modes = Modes(1024);
    /// `router ospf`.
    pub const OSPF: Modes = Modes(2048);
    /// `ip access-list`.
    pub const ACL: Modes = Modes(4096);
    /// `router rip`.
    pub const RIP: Modes = Modes(8192);
    /// `ipv6 access-list`.
    pub const ACL6: Modes = Modes(16384);
    /// `ipv6 dhcp pool`.
    pub const DHCP6: Modes = Modes(32768);
    /// `ipv6 router ospf`.
    pub const OSPF6: Modes = Modes(65536);
    /// `router eigrp`.
    pub const EIGRP: Modes = Modes(131072);
    /// `telephony-service` (bits 18 and 19 were free; `Modes` is a u32).
    pub const TELEPHONY: Modes = Modes(1 << 18);
    /// `ephone-dn N` and `ephone N` (one bit for both; the command checks which).
    pub const EPHONE: Modes = Modes(1 << 19);
    /// `interface Tunnel N`.
    pub const TUNNEL: Modes = Modes(1 << 20);
    /// `crypto isakmp policy N`.
    pub const ISAKMP: Modes = Modes(1 << 21);
    /// `crypto map NAME N ipsec-isakmp`.
    pub const CRYPTO_MAP: Modes = Modes(1 << 22);
    /// `crypto ipsec transform-set NAME …`.
    pub const TRANSFORM: Modes = Modes(1 << 23);
    /// `crypto ipsec profile NAME`.
    pub const IPSEC_PROFILE: Modes = Modes(1 << 90);
    /// `crypto isakmp profile NAME`.
    pub const ISAKMP_PROFILE: Modes = Modes(1 << 91);
    /// `crypto keyring NAME`.
    pub const KEYRING: Modes = Modes(1 << 92);
    /// `interface Loopback N`.
    pub const LOOPBACK: Modes = Modes(1 << 24);
    /// `class-map [match-all|match-any] NAME`.
    pub const CLASS_MAP: Modes = Modes(1 << 26);
    /// `policy-map NAME`.
    pub const POLICY_MAP: Modes = Modes(1 << 27);
    /// `class NAME` inside a policy map.
    pub const POLICY_CLASS: Modes = Modes(1 << 28);
    /// The firewall appliance (a device flag, like `ROUTER` and `SWITCH`).
    pub const FIREWALL: Modes = Modes(1 << 29);
    /// `object network NAME` on the firewall.
    pub const OBJECT: Modes = Modes(1 << 30);
    /// `zone security NAME` (bits 31-39 are left for others; `Modes` is a u128).
    pub const ZONE: Modes = Modes(1 << 40);
    /// `class-map type inspect NAME`.
    pub const INSPECT_CLASS: Modes = Modes(1 << 41);
    /// `policy-map type inspect NAME`.
    pub const INSPECT_POLICY: Modes = Modes(1 << 42);
    /// `class type inspect NAME` inside an inspect policy map.
    pub const INSPECT_PCLASS: Modes = Modes(1 << 43);
    /// `zone-pair security NAME …`.
    pub const ZONE_PAIR: Modes = Modes(1 << 44);
    /// `crypto ikev2 proposal NAME`.
    pub const IKEV2_PROPOSAL: Modes = Modes(1 << 45);
    /// `crypto ikev2 policy NAME`.
    pub const IKEV2_POLICY: Modes = Modes(1 << 46);
    /// `crypto ikev2 keyring NAME`.
    pub const IKEV2_KEYRING: Modes = Modes(1 << 47);
    /// `peer NAME` in a keyring.
    pub const IKEV2_PEER: Modes = Modes(1 << 48);
    /// `crypto ikev2 profile NAME`.
    pub const IKEV2_PROFILE: Modes = Modes(1 << 49);
    /// `crypto pki trustpoint NAME`.
    pub const PKI_TRUSTPOINT: Modes = Modes(1 << 50);
    /// `crypto pki server NAME`.
    pub const PKI_SERVER: Modes = Modes(1 << 51);
    /// `router bgp N`.
    pub const BGP: Modes = Modes(1 << 52);
    /// `route-map NAME [permit|deny] [N]`.
    pub const ROUTE_MAP: Modes = Modes(1 << 53);
    /// `track N …`, and `ip sla N`: the modes of tracked objects and IP SLA operations share this bit.
    pub const TRACK: Modes = Modes(1 << 63);
    /// `crypto isakmp client configuration group NAME`.
    pub const CLIENT_GROUP: Modes = Modes(1 << 55);
    /// `bba-group pppoe NAME`.
    pub const BBA_GROUP: Modes = Modes(1 << 56);
    /// `interface Virtual-Template N`.
    pub const VTEMPLATE: Modes = Modes(1 << 57);
    /// `interface Dialer N`.
    pub const DIALER: Modes = Modes(1 << 58);
    /// `key chain NAME`.
    pub const KEYCHAIN: Modes = Modes(1 << 59);
    /// `key N` inside a key chain.
    pub const KEYCHAIN_KEY: Modes = Modes(1 << 60);
    /// `archive`.
    pub const ARCHIVE: Modes = Modes(1 << 62);
    /// `spanning-tree mst configuration`.
    pub const MST: Modes = Modes(1 << 61);
    /// `ip vrf NAME`.
    pub const VRF: Modes = Modes(1 << 36);
    /// Every command mode, either device.
    pub const ANY_MODE: Modes = Modes(
        (1 << 63)
            | 63
            | 256
            | 512
            | 1024
            | 2048
            | 4096
            | 8192
            | 16384
            | 32768
            | 65536
            | 131072
            | (1 << 18)
            | (1 << 19)
            | (1 << 20)
            | (1 << 21)
            | (1 << 22)
            | (1 << 23)
            | (1 << 24)
            | (1 << 26)
            | (1 << 27)
            | (1 << 28)
            | (1 << 30)
            | (1 << 40)
            | (1 << 41)
            | (1 << 42)
            | (1 << 43)
            | (1 << 44)
            | (1 << 45)
            | (1 << 46)
            | (1 << 47)
            | (1 << 48)
            | (1 << 49)
            | (1 << 50)
            | (1 << 51)
            | (1 << 52)
            | (1 << 53)
            | (1 << 55)
            | (1 << 56)
            | (1 << 57)
            | (1 << 58)
            | (1 << 59)
            | (1 << 60)
            | (1 << 61)
            | (1 << 62)
            | (1 << 90)
            | (1 << 91)
            | (1 << 92)
            | (1 << 36),
    );
    pub const BOTH: Modes = Modes(192);
    /// A router with a switch card (a device flag): the VLAN database and the switching
    /// views, on top of the router's commands.
    pub const CARD: Modes = Modes(1 << 31);

    pub const fn or(self, o: Modes) -> Modes {
        Modes(self.0 | o.0)
    }

    pub fn has(self, o: Modes) -> bool {
        self.0 & o.0 != 0
    }
}

/// A command.
#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub id: Id,
    pub modes: Modes,
    pub devices: Modes,
    pub path: &'static [Tok],
    pub help: &'static str,
}

/// What a command does (dispatched in `exec.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Id {
    Enable,
    Disable,
    Exit,
    End,
    Logout,
    ConfigureTerminal,
    Ping,
    PingRepeat,
    Traceroute,
    ShowRun,
    ShowStartup,
    ShowIpIntBrief,
    ShowIpRoute,
    ShowIpRouteTag,
    // Forwarding table and candidate defaults (exec/cef.rs).
    ShowIpCef,
    ShowIpCefDetail,
    ShowIpCefSummary,
    ShowIpCefAddress,
    ShowIpCefAddressDetail,
    IpDefaultNetwork,
    NoIpDefaultNetwork,
    ShowInterfaces,
    ShowInterface,
    ShowIntTrunk,
    ShowIntSwitchport,
    ShowVlan,
    ShowVlanBrief,
    ShowMac,
    ShowArp,
    ShowVersion,
    ShowHistory,
    CopyRunStart,
    WriteMemory,
    EraseStartup,
    Reload,
    Archive,
    NoArchive,
    ArchivePath,
    NoArchivePath,
    ArchiveMaximum,
    NoArchiveMaximum,
    ArchiveTimePeriod,
    NoArchiveTimePeriod,
    ArchiveWriteMemory,
    NoArchiveWriteMemory,
    ArchiveConfig,
    ShowArchive,
    ConfigureReplace,
    ConfigureRevert,
    ClearMac,
    ClearArp,
    Hostname,
    Interface,
    InterfaceRange,
    NoInterface,
    IpRoute,
    NoIpRoute,
    Vlan,
    NoVlan,
    Do,
    IpAddress,
    NoIpAddress,
    Shutdown,
    NoShutdown,
    Description,
    NoDescription,
    SwModeAccess,
    SwModeTrunk,
    SwAccessVlan,
    NoSwAccessVlan,
    SwNativeVlan,
    NoSwNativeVlan,
    SwAllowed,
    NoSwAllowed,
    Encapsulation,
    VlanName,
    NoVlanName,
    EnableSecret,
    EnablePassword,
    NoEnableSecret,
    NoEnablePassword,
    LineConsole,
    LineVty,
    LinePassword,
    NoLinePassword,
    Login,
    NoLogin,
    Accepted,
    // ---- settings kept and shown, not simulated (exec/knobs.rs) ----
    Knob,
    NoKnob,
    // ---- small commands found missing by the sweep (exec/sweep.rs) ----
    More,
    PingDialog,
    TracerouteDialog,
    ReloadIn,
    ReloadAt,
    ReloadCancel,
    ShowReload,
    ShowAliases,
    Pwd,
    ShowCdpInterface,
    ShowLine,
    ShowMacAging,
    ShowSnmpCommunity,
    ShowSnmpGroup,
    ShowSnmpHost,
    ShowSnmpUser,
    ShowTerminal,
    BannerMotd,
    NoBannerMotd,
    ServicePasswordEncryption,
    NoServicePasswordEncryption,
    DomainLookup,
    IpHost,
    NoIpHost,
    IpNameServer,
    NoIpNameServer,
    NoDomainLookup,
    DhcpPool,
    NoDhcpPool,
    DhcpExcluded,
    NoDhcpExcluded,
    DhcpNetwork,
    DhcpDefaultRouter,
    DhcpDns,
    ShowDhcpBinding,
    ShowDhcpPool,
    ClearDhcpBinding,
    ServiceTimestamps,
    NoServiceTimestamps,
    LoggingTrap,
    NoLoggingTrap,
    LoggingConsole,
    NoLoggingConsole,
    NtpMaster,
    NoNtpMaster,
    NtpAuthenticate,
    NoNtpAuthenticate,
    NtpAuthKey,
    NoNtpAuthKey,
    NtpTrustedKey,
    NoNtpTrustedKey,
    NtpServerKey,
    NtpUpdateCalendar,
    NoNtpUpdateCalendar,
    ShowIpNatStatistics,
    ShowFileSystems,
    BootSystem,
    NoBootSystem,
    ConfigRegister,
    CopyStartRun,
    CopyFlashTftp,
    CopyTftpFlash,
    CopyRunFlash,
    CopyStartFlash,
    CopyFlashRun,
    CopyFlashStart,
    CopyFlashFtp,
    CopyFtpFlash,
    CopyHttpRun,
    CopyHttpStart,
    CopyHttpFlash,
    ShowUsb,
    DirUsb,
    CopyFlashUsb,
    CopyUsbFlash,
    DhcpLease,
    NoDhcpLease,
    DhcpDomain,
    NoDhcpDomain,
    ShowDhcpConflict,
    ShowDhcpStats,
    ClearDhcpConflict,
    ClearDhcpStats,
    DebugDhcpPacket,
    NoDebugDhcpPacket,
    StpPriority,
    NoStpPriority,
    StpRoot,
    Portfast,
    NoPortfast,
    IgmpSnooping,
    NoIgmpSnooping,
    IgmpSnoopingVlan,
    NoIgmpSnoopingVlan,
    IgmpQuerier,
    NoIgmpQuerier,
    IgmpQuerierAddress,
    NoIgmpQuerierAddress,
    ShowIgmpSnooping,
    ShowIgmpGroups,
    ShowIgmpMrouter,
    ShowIgmpQuerier,
    ClearIgmpSnooping,
    IpSgOn,
    IpSgPortSecurity,
    IpSgOff,
    IpSgBinding,
    IpSgNoBinding,
    IpSgShowVerify,
    IpSgShowBinding,
    // ---- switch edge protection and tuning (exec/l2sec.rs) ----
    L2Snooping,
    L2NoSnooping,
    L2SnoopingVlan,
    L2NoSnoopingVlan,
    L2SnoopingOpt82,
    L2NoSnoopingOpt82,
    L2SnoopingTrust,
    L2NoSnoopingTrust,
    L2SnoopingRate,
    L2NoSnoopingRate,
    L2ShowSnooping,
    L2ShowSnoopingBinding,
    L2ClearSnoopingBinding,
    L2DaiVlan,
    L2NoDaiVlan,
    L2DaiValidate,
    L2NoDaiValidate,
    L2DaiTrust,
    L2NoDaiTrust,
    L2DaiRate,
    L2NoDaiRate,
    L2ShowDai,
    L2PortfastDefault,
    L2NoPortfastDefault,
    L2BpduguardDefault,
    L2NoBpduguardDefault,
    L2Bpduguard,
    L2NoBpduguard,
    L2Guard,
    L2NoGuard,
    L2LinkType,
    L2NoLinkType,
    L2RecoveryCause,
    L2NoRecoveryCause,
    L2RecoveryInterval,
    L2NoRecoveryInterval,
    StormLevel,
    NoStormLevel,
    StormAction,
    NoStormAction,
    ShowStormControl,
    UdldGlobal,
    NoUdldGlobal,
    UdldMessageTime,
    UdldReset,
    UdldPort,
    UdldPortAggressive,
    NoUdldPort,
    ShowUdld,
    L2ShowErrDisabled,
    L2ShowRecovery,
    L2DetectCause,
    L2NoDetectCause,
    L2ShowErrDetect,
    MonitorSource,
    MonitorSourceVlan,
    MonitorDestination,
    NoMonitorSession,
    NoMonitorSource,
    NoMonitorSourceVlan,
    NoMonitorDestination,
    ShowMonitor,
    ShowMonitorSession,
    L2PsecAgingTime,
    L2NoPsecAgingTime,
    L2PsecAgingType,
    L2NoPsecAgingType,
    L2StpCost,
    L2NoStpCost,
    L2StpVlanCost,
    L2NoStpVlanCost,
    L2StpPortPriority,
    L2NoStpPortPriority,
    L2StpVlanPortPriority,
    L2NoStpVlanPortPriority,
    L2ShowStpSummary,
    L2ShowStpDetail,
    L2ShowStpBrief,
    L2ShowStpDetailAll,
    L2ShowStpInterface,
    L2ShowStpSummaryTotals,
    L2ShowStpVlanBrief,
    L2LoadBalance,
    L2NoLoadBalance,
    L2ShowLoadBalance,
    L2ShowPortChannel,
    L2LacpPriority,
    L2NoLacpPriority,
    L2ShowLacpNeighbor,
    L2ShowVlanId,
    L2ShowVlanSummary,
    L2ShowDtp,
    L2ShowCounters,
    L2ShowCountersErrors,
    L2ClearStpCounters,
    L2TrunkEncap,
    L2NoTrunkEncap,
    L2SdmPrefer,
    L2NoSdmPrefer,
    L2ShowSdm,
    L2MlsQos,
    L2NoMlsQos,
    L2MlsTrust,
    L2NoMlsTrust,
    L2ShowMlsQos,
    L2ShowMlsQosIf,
    L2LoopguardDefault,
    L2NoLoopguardDefault,
    L2Bpdufilter,
    L2NoBpdufilter,
    L2ShowStpInconsistent,
    L2RelayTrustAll,
    L2NoRelayTrustAll,
    L2RelayTrusted,
    L2NoRelayTrusted,
    // ---- EIGRP for IPv6 (exec/eigrp6.rs) ----
    Ipv6RouterEigrp,
    NoIpv6RouterEigrp,
    Ipv6EigrpIf,
    NoIpv6EigrpIf,
    EigrpShutdown,
    NoEigrpShutdown,
    ShowIpv6EigrpNeighbors,
    ShowIpv6EigrpTopology,
    ShowIpv6EigrpInterfaces,
    // ---- VRRP and GLBP (exec/fhrp.rs) ----
    FhrpVrrpV3,
    NoFhrpVrrpV3,
    VrrpIp,
    VrrpPriority,
    NoVrrpPriority,
    VrrpPreempt,
    NoVrrpPreempt,
    NoVrrp,
    ShowVrrp,
    GlbpIp,
    GlbpPriority,
    NoGlbpPriority,
    GlbpPreempt,
    NoGlbpPreempt,
    GlbpBalancing,
    NoGlbp,
    ShowGlbp,
    ShowStp,
    ShowStpVlan,
    ShowStpRoot,
    ShowStpBridge,
    ShowStpBlocked,
    NoInterfaceVlan,
    DefaultGateway,
    NoDefaultGateway,
    HelperAddress,
    NoHelperAddress,
    RouterOspf,
    NoRouterOspf,
    OspfNetwork,
    NoOspfNetwork,
    OspfRouterId,
    NoOspfRouterId,
    OspfPassive,
    NoOspfPassive,
    OspfDefaultOriginate,
    NoOspfDefaultOriginate,
    ShowOspfNeighbor,
    ShowOspfNeighborDetail,
    Ipv6AddressAutoconfig,
    NoIpv6AddressAutoconfig,
    Ipv6AddressDhcp,
    NoIpv6AddressDhcp,
    ShowIpOspfDatabase,
    ClearIpOspf,
    IpOspfArea,
    NoIpOspfArea,
    IpOspfHello,
    NoIpOspfHello,
    IpOspfDead,
    NoIpOspfDead,
    IpOspfRetransmit,
    NoIpOspfRetransmit,
    IpOspfTransmitDelay,
    NoIpOspfTransmitDelay,
    IpOspfNetwork,
    NoIpOspfNetwork,
    IpOspfAuth,
    NoIpOspfAuth,
    IpOspfAuthKey,
    NoIpOspfAuthKey,
    IpOspfMd5Key,
    NoIpOspfMd5Key,
    IpOspfKeyChain,
    NoIpOspfKeyChain,
    KeyChain,
    NoKeyChain,
    KeyChainKey,
    NoKeyChainKey,
    KeyString,
    NoKeyString,
    AcceptLifetime,
    SendLifetime,
    NoAcceptLifetime,
    NoSendLifetime,
    ShowKeyChain,
    AreaAuth,
    NoAreaAuth,
    OspfRedistribute,
    NoOspfRedistribute,
    OspfTimersThrottleSpf,
    NoOspfTimersThrottleSpf,
    ShowIpOspfMaxage,
    RipRedistribute,
    NoRipRedistribute,
    EigrpRedistribute,
    NoEigrpRedistribute,
    RipDefaultMetric,
    NoRipDefaultMetric,
    OspfDefaultMetric,
    NoOspfDefaultMetric,
    EigrpDefaultMetric,
    NoEigrpDefaultMetric,
    DistList,
    NoDistList,
    Ipv6RouterOspf,
    NoIpv6RouterOspf,
    Ipv6OspfArea,
    NoIpv6OspfArea,
    Ospfv3AuthIpsec,
    Ospfv3AuthNull,
    NoOspfv3Auth,
    Ospf6AreaAuthIpsec,
    Ospf6AreaAuthNull,
    NoOspf6AreaAuth,
    ShowIpv6OspfNeighbor,
    ShowIpv6Ospf,
    ShowIpProtocols,
    AccessList,
    NoAccessList,
    IpAccessListStandard,
    IpAccessListExtended,
    NoIpAccessList,
    AclEntryLine,
    NoAclEntryLine,
    AclSeqLine,
    AclResequence,
    AclRemark,
    NoAclRemark,
    NoAccessListRemark,
    AccessGroup,
    NoAccessGroup,
    ShowAccessLists,
    ClearAclCounters,
    NatSideCmd,
    NoNatSide,
    NatSource,
    NoNatSource,
    NatPool,
    NoNatPool,
    NatTimeout,
    NoNatTimeout,
    ShowNat,
    ClearNat,
    ClearNatStats,
    // ---- site-to-site VPN: GRE tunnels and IPsec ----
    TunnelSource,
    NoTunnelSource,
    TunnelDestination,
    NoTunnelDestination,
    TunnelMode,
    IsakmpPolicy,
    NoIsakmpPolicy,
    IsakmpEncryption,
    IsakmpHash,
    IsakmpAuthentication,
    IsakmpGroup,
    IsakmpLifetime,
    IsakmpKey,
    NoIsakmpKey,
    TransformSet,
    NoTransformSet,
    TransformMode,
    CryptoMap,
    NoCryptoMap,
    CryptoSetPeer,
    NoCryptoSetPeer,
    CryptoSetTransformSet,
    NoCryptoSetTransformSet,
    IpsecSaLifetime,
    NoIpsecSaLifetime,
    CryptoSetSaLifetime,
    NoCryptoSetSaLifetime,
    CryptoSetPfs,
    NoCryptoSetPfs,
    CryptoMatchAddress,
    NoCryptoMatchAddress,
    CryptoMapIf,
    NoCryptoMapIf,
    ShowCryptoIsakmpSa,
    ShowCryptoIpsecSa,
    IpsecProfile,
    NoIpsecProfile,
    TunnelProtection,
    NoTunnelProtection,
    ShowCryptoIpsecProfile,
    ShowCryptoIsakmpPolicy,
    ShowCryptoMap,
    ShowCryptoSession,
    ClearCryptoSa,
    // ---- remote-access VPN server ----
    IpLocalPool,
    NoIpLocalPool,
    ClientGroup,
    NoClientGroup,
    ClientGroupKey,
    ClientGroupPool,
    ClientGroupAcl,
    ClientGroupDns,
    ClientGroupDomain,
    NoClientGroupAcl,
    NoClientGroupDns,
    NoClientGroupDomain,
    BbaGroup,
    NoBbaGroup,
    BbaTemplate,
    NoBbaTemplate,
    VtIpAddress,
    VtNoIpAddress,
    VtIpUnnumbered,
    VtNoIpUnnumbered,
    VtPeerPool,
    VtNoPeerPool,
    VtPppAuth,
    VtNoPppAuth,
    VtMtu,
    VtNoMtu,
    VtDescription,
    VtNoDescription,
    DlEncapsulation,
    DlNoEncapsulation,
    DlIpNegotiated,
    DlNoIpAddress,
    DlChapHostname,
    DlNoChapHostname,
    DlChapPassword,
    DlNoChapPassword,
    DlPapSent,
    DlNoPapSent,
    DlPool,
    DlNoPool,
    DlMtu,
    DlNoMtu,
    DlDescription,
    DlNoDescription,
    DlShutdown,
    DlNoShutdown,
    PppoeEnable,
    NoPppoeEnable,
    ModemInout,
    NoModemInout,
    PppoeClientDial,
    NoPppoeClientDial,
    ShowPppoeSession,
    ShowPppoeSummary,
    ClearPppoeAll,
    CryptoDynamicMap,
    NoCryptoDynamicMap,
    CryptoReverseRoute,
    NoCryptoReverseRoute,
    CryptoMapDynamic,
    CryptoMapClientAuth,
    CryptoMapIsakmpAuthz,
    CryptoMapClientAddress,
    AaaLoginList,
    AaaAuthzNetwork,
    ShowIpLocalPool,
    // ---- QoS: class maps, policy maps, service policies ----
    ClassMap,
    NoClassMap,
    PolicyMap,
    NoPolicyMap,
    QosMatchDscp,
    QosMatchPrecedence,
    QosMatchAccessGroup,
    QosMatchAccessGroupName,
    QosMatchProtocol,
    QosMatchAny,
    NoQosMatch,
    PolicyClass,
    NoPolicyClass,
    QosSetDscp,
    QosSetPrecedence,
    NoQosSet,
    QosPriority,
    QosPriorityPercent,
    NoQosPriority,
    QosBandwidth,
    QosBandwidthPercent,
    NoQosBandwidth,
    QosPolice,
    NoQosPolice,
    QosShape,
    NoQosShape,
    ServicePolicy,
    NoServicePolicy,
    ShowClassMap,
    ShowPolicyMap,
    ShowPolicyMapInterface,
    WlanAdd,
    NoWlan,
    CapwapController,
    NoCapwapController,
    ShowWlan,
    ShowCapwap,
    CellularPool,
    NoCellularPool,
    CellularApn,
    NoCellularApn,
    CellularPlan,
    ShowCellular,
    FwNameif,
    FwNoNameif,
    FwSecurityLevel,
    FwNoSecurityLevel,
    FwRoute,
    FwNoRoute,
    FwAccessList,
    FwNoAccessList,
    FwNoAccessListEntry,
    FwAccessGroup,
    FwNoAccessGroup,
    FwObjectNetwork,
    FwNoObjectNetwork,
    FwObjHost,
    FwObjSubnet,
    FwObjNat,
    FwObjNoNat,
    FwSameSecurity,
    FwNoSameSecurity,
    FwDhcpdAddress,
    FwNoDhcpdAddress,
    FwDhcpdEnable,
    FwNoDhcpdEnable,
    FwDhcpdDns,
    FwNoDhcpdDns,
    FwTimeout,
    FwShowNat,
    FwShowXlate,
    FwShowConn,
    FwShowAccessList,
    FwShowIntIpBrief,
    FwShowRoute,
    FwShowNameif,
    FwShowDhcpdBinding,
    FwShowObjects,
    FwClearConn,
    FwClearXlate,
    FwClearAclCounters,
    FwObjectGroup,
    FwNoObjectGroup,
    FwGrpMember,
    FwGrpNoMember,
    FwAclRemark,
    FwNoAclRemark,
    FwIcmp,
    FwNoIcmp,
    FwTwiceNat,
    FwNoTwiceNat,
    FwShowNatDetail,
    FwShowObjectGroup,
    FwClassMap,
    FwNoClassMap,
    FwClassMatch,
    FwNoClassMatch,
    FwPolicyMap,
    FwNoPolicyMap,
    FwPolicyClass,
    FwNoPolicyClass,
    FwPolicyAction,
    FwNoPolicyAction,
    FwServicePolicy,
    FwNoServicePolicy,
    FwShowServicePolicy,
    Username,
    NoUsername,
    DomainName,
    NoDomainName,
    CryptoKey,
    CryptoKeyZeroize,
    SshVersion,
    LoginLocal,
    AaaNewModel,
    NoAaaNewModel,
    AaaLogin,
    NoAaaLogin,
    RadiusHost,
    NoRadiusHost,
    TacacsHost,
    NoTacacsHost,
    SnmpCommunity,
    NoSnmpCommunity,
    SnmpLocation,
    SnmpContact,
    ShowSnmp,
    SnmpHost,
    NoSnmpHost,
    SnmpTraps,
    NoSnmpTraps,
    SnmpGroup,
    NoSnmpGroup,
    SnmpUser,
    NoSnmpUser,
    LoginAuthentication,
    TransportInput,
    Telnet,
    TelnetPort,
    LineAsync,
    ClearLine,
    Ssh,
    ShowIpSsh,
    IpAddressDhcp,
    SecurityMinLength,
    NoSecurityMinLength,
    LoginBlockFor,
    NoLoginBlockFor,
    IfSpeed,
    IfDuplex,
    IfMdix,
    IfTransceiver,
    ShowIntTransceiver,
    IfProxyArp,
    NoIfProxyArp,
    NoIfMdix,
    IfKeepalive,
    NoIfKeepalive,
    SshTimeout,
    SshRetries,
    ShowSsh,
    ShowProtocols,
    ShowIntDescription,
    ShowLogin,
    ShowPrivilege,
    ShowTechSupport,
    ShowBoot,
    ShowEnv,
    ShowInventory,
    DeleteVlanDat,
    ShowIpv6Interface,
    ClearCounters,
    ShowIpTraffic,
    ShowTcpBrief,
    HistorySize,
    NoHistorySize,
    ShowSessions,
    ShowHosts,
    PortSecurity,
    NoPortSecurity,
    PortSecMax,
    PortSecViolation,
    PortSecSticky,
    PortSecMac,
    ShowPortSecurity,
    ChannelGroup,
    NoChannelGroup,
    ShowEtherchannel,
    VtpModeCmd,
    VtpDomain,
    VtpPassword,
    NoVtpPassword,
    VtpVersion,
    ShowVtpStatus,
    ShowVtpPassword,
    Ipv6UnicastRouting,
    NoIpv6UnicastRouting,
    Ipv6Route,
    NoIpv6Route,
    Ipv6Address,
    Ipv6AddressEui,
    Ipv6AddressLinkLocal,
    NoIpv6Address,
    Ipv6Enable,
    NoIpv6Enable,
    ShowIpv6IntBrief,
    ShowIpv6Route,
    ShowIpv6Neighbors,
    IpRouting,
    NoIpRouting,
    NoSwitchport,
    SwitchportOn,
    EncapSerial,
    ClockRate,
    NoClockRate,
    ShowControllers,
    RouterRip,
    NoRouterRip,
    RipVersion,
    RipNetwork,
    NoRipNetwork,
    RipPassive,
    NoRipPassive,
    RipDefaultOriginate,
    NoRipDefaultOriginate,
    RipAutoSummary,
    NoRipAutoSummary,
    ShowIpRipDatabase,
    RouterEigrp,
    NoRouterEigrp,
    EigrpNetwork,
    NoEigrpNetwork,
    EigrpPassive,
    NoEigrpPassive,
    EigrpRouterId,
    NoEigrpRouterId,
    EigrpAutoSummary,
    NoEigrpAutoSummary,
    EigrpMaximumPaths,
    NoEigrpMaximumPaths,
    EigrpVariance,
    NoEigrpVariance,
    OspfMaximumPaths,
    NoOspfMaximumPaths,
    IpHelloEigrp,
    NoIpHelloEigrp,
    IpHoldEigrp,
    NoIpHoldEigrp,
    Ipv6HelloEigrp,
    NoIpv6HelloEigrp,
    Ipv6HoldEigrp,
    NoIpv6HoldEigrp,
    ShowIpEigrpNeighbors,
    ShowIpEigrpTopology,
    ShowIpEigrpInterfaces,
    // ---- BGP (exec/bgp.rs) ----
    BgpRouter,
    NoBgpRouter,
    BgpRouterId,
    NoBgpRouterId,
    BgpLogChanges,
    NoBgpLogChanges,
    BgpDefaultLocalPref,
    NoBgpDefaultLocalPref,
    BgpNeighborRemoteAs,
    NoBgpNeighbor,
    BgpNeighborUpdateSource,
    NoBgpNeighborUpdateSource,
    BgpNeighborNextHopSelf,
    NoBgpNeighborNextHopSelf,
    BgpNeighborShutdown,
    NoBgpNeighborShutdown,
    BgpNeighborDescription,
    NoBgpNeighborDescription,
    BgpNeighborMultihop,
    NoBgpNeighborMultihop,
    BgpNeighborWeight,
    NoBgpNeighborWeight,
    BgpNetwork,
    NoBgpNetwork,
    BgpRedistribute,
    NoBgpRedistribute,
    ShowIpBgp,
    ShowIpBgpPrefix,
    ShowIpBgpSummary,
    ShowIpBgpNeighbors,
    ClearIpBgp,
    DebugIpBgp,
    NoDebugIpBgp,
    ClearIpBgpSoft,
    BgpNeighborPrefixList,
    NoBgpNeighborPrefixList,
    BgpNeighborRouteMap,
    NoBgpNeighborRouteMap,
    // ---- prefix lists and route maps (exec/policy.rs) ----
    PrefixListLine,
    NoPrefixList,
    NoPrefixListLine,
    ShowIpPrefixList,
    ShowRouteMap,
    RouteMapEnter,
    Prefix6ListLine,
    NoPrefix6List,
    NoPrefix6ListLine,
    ShowIpv6PrefixList,
    RmMatchAddress6,
    NoRmMatchAddress6,
    RmSetNextHop6,
    NoRmSetNextHop6,
    // Policy-based routing (exec/pbr.rs).
    IpPolicyRouteMap,
    NoIpPolicyRouteMap,
    IpLocalPolicy,
    NoIpLocalPolicy,
    ShowIpPolicy,
    RmMatchLength,
    NoRmMatchLength,
    RmSetDefaultNextHop,
    NoRmSetDefaultNextHop,
    RmSetInterface,
    NoRmSetInterface,
    RmSetPrecedence,
    NoRmSetPrecedence,
    RmSetDscp,
    NoRmSetDscp,
    RmSetNextHopVerify,
    // IP SLA (exec/sla.rs).
    IpSla,
    NoIpSla,
    IpSlaSchedule,
    NoIpSlaSchedule,
    IpSlaResponder,
    NoIpSlaResponder,
    IpSlaReaction,
    NoIpSlaReaction,
    SlaIcmpEcho,
    SlaIcmpEchoSource,
    SlaTcpConnect,
    SlaUdpEcho,
    SlaUdpJitter,
    SlaHttpGet,
    SlaFrequency,
    NoSlaFrequency,
    SlaTimeout,
    NoSlaTimeout,
    SlaThreshold,
    NoSlaThreshold,
    SlaTag,
    NoSlaTag,
    ShowIpSlaStatistics,
    ShowIpSlaConfiguration,
    ShowIpSlaSummary,
    // Object tracking (exec/track.rs).
    TrackInterface,
    TrackIpRoute,
    TrackSla,
    TrackList,
    TrackEnter,
    NoTrack,
    TrackDelay,
    NoTrackDelay,
    TrackObject,
    TrackObjectNot,
    NoTrackObject,
    ShowTrack,
    NoRouteMap,
    RmMatchAddress,
    NoRmMatchAddress,
    RmMatchMetric,
    NoRmMatchMetric,
    RmMatchTag,
    NoRmMatchTag,
    RmSetTag,
    NoRmSetTag,
    RmSetLocalPref,
    NoRmSetLocalPref,
    RmSetMetric,
    NoRmSetMetric,
    RmSetMetricType,
    NoRmSetMetricType,
    RmSetWeight,
    NoRmSetWeight,
    RmSetPrepend,
    NoRmSetPrepend,
    RmSetNextHop,
    NoRmSetNextHop,
    RmSetOrigin,
    NoRmSetOrigin,
    // ---- BGP communities, AS-path lists, aggregation and timers (exec/bgp.rs, exec/policy.rs) ----
    CommunityListLine,
    NoCommunityList,
    ExtCommunityListLine,
    NoExtCommunityList,
    ShowIpExtCommunityList,
    RmMatchExtCommunity,
    NoRmMatchExtCommunity,
    RmSetExtCommunity,
    NoRmSetExtCommunity,
    AsPathListLine,
    NoAsPathList,
    BgpCommunityNewFormat,
    NoBgpCommunityNewFormat,
    ShowIpCommunityList,
    ShowIpAsPathList,
    RmMatchCommunity,
    NoRmMatchCommunity,
    RmMatchAsPath,
    NoRmMatchAsPath,
    RmSetCommunity,
    NoRmSetCommunity,
    BgpNeighborSendCommunity,
    NoBgpNeighborSendCommunity,
    BgpNeighborTimers,
    NoBgpNeighborTimers,
    BgpNeighborFilterList,
    NoBgpNeighborFilterList,
    BgpAggregate,
    NoBgpAggregate,
    BgpMaximumPaths,
    NoBgpMaximumPaths,
    ShowIpBgpCommunity,
    ShowIpBgpCommunityList,
    BgpNeighborRrClient,
    NoBgpNeighborRrClient,
    BgpClusterId,
    NoBgpClusterId,
    BgpConfedId,
    NoBgpConfedId,
    BgpConfedPeers,
    NoBgpConfedPeers,
    BgpNeighborDefaultOriginate,
    NoBgpNeighborDefaultOriginate,
    BgpNeighborPassword,
    NoBgpNeighborPassword,
    BgpNeighborRemovePrivate,
    NoBgpNeighborRemovePrivate,
    BgpNeighborLocalAs,
    NoBgpNeighborLocalAs,
    BgpNeighborSoftReconf,
    NoBgpNeighborSoftReconf,
    BgpAlwaysCompareMed,
    NoBgpAlwaysCompareMed,
    BgpAsPathIgnore,
    NoBgpAsPathIgnore,
    BgpMaximumPathsIbgp,
    NoBgpMaximumPathsIbgp,
    ShowIpBgpReceived,
    BgpTimers,
    NoBgpTimers,
    BgpDampening,
    NoBgpDampening,
    RmSetDampening,
    NoRmSetDampening,
    ShowIpBgpDampened,
    ShowIpBgpFlapStatistics,
    ClearIpBgpDampening,
    ShowIpBgpAdvertised,
    ShowIpBgpNeighborRoutes,
    ShowIpBgpRegexp,
    ShowIpBgpFilterList,
    BgpOption,
    NoBgpOption,
    BgpNeighborOption,
    NoBgpNeighborOption,
    BgpNeighborActivate,
    NoBgpNeighborActivate,
    BgpAddressFamily,
    BgpExitAddressFamily,
    BgpAddressFamilyOther,
    BgpAddressFamily6,
    ShowBgpIpv6Summary,
    ShowBgpIpv6Table,
    ShowBgpIpv6Prefix,
    ShowBgpIpv6Neighbors,
    ShowBgpIpv6Advertised,
    BgpNeighborDistribute,
    NoBgpNeighborDistribute,
    BgpPeerGroup,
    NoBgpPeerGroup,
    BgpNeighborPeerGroup,
    NoBgpNeighborPeerGroup,
    ShowIpBgpPeerGroup,
    Bandwidth,
    NoBandwidth,
    Delay,
    NoDelay,
    ShowClock,
    ClockSet,
    ShowFlash,
    ShowUsers,
    TerminalLength,
    CdpRun,
    NoCdpRun,
    CdpEnable,
    NoCdpEnable,
    ShowCdp,
    ShowCdpNeighbors,
    ShowCdpNeighborsDetail,
    LldpRun,
    NoLldpRun,
    LldpTransmit,
    NoLldpTransmit,
    LldpReceive,
    NoLldpReceive,
    ShowLldp,
    ShowLldpNeighbors,
    ShowLldpNeighborsDetail,
    ShowProcesses,
    ShowMemory,
    ShowIpInterface,
    ShowIntStatus,
    ShowRunInterface,
    ShowLogging,
    ClearLogging,
    LoggingBuffered,
    DebugIpOspf,
    NoDebugIpOspf,
    UndebugAll,
    DebugTopic,
    NoDebugTopic,
    NoTerminalMonitor,
    LoggingMonitor,
    NoLoggingMonitor,
    NoLoggingBuffered,
    ShowDebugging,
    StandbyIp,
    StandbyIpGroup0,
    StandbyPriority,
    StandbyPreempt,
    NoStandby,
    StandbyVersion,
    NoStandbyVersion,
    StandbyTrack,
    NoStandbyTrack,
    ShowStandby,
    SwModeDynAuto,
    SwModeDynDesirable,
    SwNonegotiate,
    NoSwNonegotiate,
    PppAuthentication,
    NoPppAuthentication,
    PppPapSent,
    AccessClass,
    NoAccessClass,
    Ipv6AccessList,
    NoIpv6AccessList,
    Acl6EntryLine,
    NoAcl6EntryLine,
    TrafficFilter,
    NoTrafficFilter,
    Ipv6DhcpRelay,
    NoIpv6DhcpRelay,
    ShowIpv6AccessList,
    IpOspfCost,
    NoIpOspfCost,
    IpOspfPriority,
    NoIpOspfPriority,
    AutoCost,
    AreaStub,
    NoAreaStub,
    AreaNssa,
    NoAreaNssa,
    AreaDefaultCost,
    NoAreaDefaultCost,
    AreaVirtualLink,
    NoAreaVirtualLink,
    ShowIpOspfVirtualLinks,
    AreaRange,
    NoAreaRange,
    ShowIpOspf,
    ShowIpOspfInterface,
    ShowIpOspfInterfaceOne,
    Ipv6DhcpPool,
    NoIpv6DhcpPool,
    Dhcp6AddressPrefix,
    Dhcp6DnsServer,
    Dhcp6DomainName,
    Ipv6DhcpServer,
    NoIpv6DhcpServer,
    NdManaged,
    NoNdManaged,
    NdOther,
    NoNdOther,
    NdSuppress,
    NoNdSuppress,
    NdRaLifetime,
    NoNdRaLifetime,
    ShowIpv6DhcpPool,
    ShowIpv6DhcpBinding,
    NtpServer,
    NoNtpServer,
    ShowNtp,
    LoggingHost,
    NoLoggingHost,
    FlowExportDestination,
    NoFlowExportDestination,
    FlowExportVersion,
    NoFlowExportVersion,
    FlowIngress,
    NoFlowIngress,
    ShowIpFlowExport,
    ShowIpCacheFlow,
    ClearIpFlowStats,
    CopyToTftp,
    CopyFromTftp,
    CopyToFtp,
    CopyFromFtp,
    IpFtpUsername,
    IpFtpPassword,
    NoIpFtpLogin,
    StpMode,
    IpVrf,
    NoIpVrf,
    VrfRd,
    NoVrfRd,
    VrfRouteTarget,
    NoVrfRouteTarget,
    VrfDescription,
    IpVrfForwarding,
    NoIpVrfForwarding,
    IpRouteVrf,
    NoIpRouteVrf,
    ShowIpRouteVrf,
    ShowIpVrf,
    ShowIpVrfDetail,
    ShowIpVrfInterfaces,
    ShowIpArpVrf,
    PingVrf,
    PingVrfRepeat,
    RouterOspfVrf,
    NoRouterOspfVrf,
    BgpAddressFamilyVrf,
    DhcpVrf,
    NoDhcpVrf,
    RipAddressFamilyVrf,
    EigrpAddressFamilyVrf,
    EigrpAddressFamilyVrfAs,
    ShowIpBgpVrf,
    ShowIpBgpVrfSummary,
    ShowOspfNeighborVrf,
    MstConfiguration,
    NoMstConfiguration,
    MstName,
    MstRevision,
    MstInstanceVlan,
    NoMstInstance,
    MstPriority,
    NoMstPriority,
    MstRoot,
    MstCost,
    NoMstCost,
    MstPortPriority,
    NoMstPortPriority,
    ShowMst,
    ShowMstConfig,
    ShowMstInstance,
    VoiceTelephonyService,
    VoiceNoTelephonyService,
    VoiceMaxEphones,
    VoiceMaxDn,
    VoiceSourceAddress,
    VoiceNoSourceAddress,
    VoiceAutoAssign,
    VoiceNoAutoAssign,
    VoiceEphoneDn,
    VoiceNoEphoneDn,
    VoiceNumber,
    VoiceNoNumber,
    VoiceEphone,
    VoiceNoEphone,
    VoiceMacAddress,
    VoiceButton,
    VoiceNoButton,
    VoiceDhcpOption150,
    VoiceNoDhcpOption150,
    SwVoiceVlan,
    NoSwVoiceVlan,
    ShowEphone,
    ShowEphoneDn,
    ShowTelephony,
    // Automation (RESTCONF, NETCONF).
    IpHttpServer,
    NoIpHttpServer,
    IpHttpSecureServer,
    NoIpHttpSecureServer,
    IpHttpSecureTrustpoint,
    NoIpHttpSecureTrustpoint,
    IpHttpAuthLocal,
    NoIpHttpAuthLocal,
    Restconf,
    NoRestconf,
    NetconfYang,
    NoNetconfYang,
    ShowIpHttpServerStatus,
    ShowNetconfYang,
    // Zone-based firewall and classic inspection.
    ZoneSecurity,
    NoZoneSecurity,
    ZoneDescription,
    NoZoneDescription,
    InspectClassMap,
    NoInspectClassMap,
    InspectMatchProtocol,
    InspectMatchAcl,
    InspectMatchClass,
    NoInspectMatch,
    InspectPolicyMap,
    NoInspectPolicyMap,
    InspectPolicyClass,
    NoInspectPolicyClass,
    InspectActionInspect,
    InspectActionPass,
    InspectActionPassLog,
    InspectActionDrop,
    InspectActionDropLog,
    NoInspectAction,
    ZonePairSecurity,
    NoZonePairSecurity,
    ZonePairServicePolicy,
    NoZonePairServicePolicy,
    ZoneMember,
    NoZoneMember,
    ShowZoneSecurity,
    ShowZonePairSecurity,
    ShowInspectSessions,
    ShowInspectZonePair,
    ShowInspectClassMaps,
    ShowInspectPolicyMaps,
    ClearInspectSessions,
    IpInspectName,
    NoIpInspectName,
    IpInspectIf,
    NoIpInspectIf,
    ShowIpInspectSessions,
    ShowIpInspectAll,
    // IP MTU and TCP MSS clamping.
    IpMtu,
    NoIpMtu,
    TcpAdjustMss,
    NoTcpAdjustMss,
    // IKEv2.
    Ikev2Proposal,
    NoIkev2Proposal,
    Ikev2Policy,
    NoIkev2Policy,
    Ikev2Keyring,
    NoIkev2Keyring,
    Ikev2Profile,
    NoIkev2Profile,
    Ikev2Encryption,
    Ikev2Integrity,
    Ikev2Group,
    Ikev2PolicyProposal,
    Ikev2PolicyMatchLocal,
    Ikev2Peer,
    NoIkev2Peer,
    Ikev2PeerAddress,
    Ikev2PeerKey,
    Ikev2MatchRemote,
    Ikev2IdentityLocal,
    Ikev2AuthLocal,
    Ikev2AuthRemote,
    Ikev2ProfilePki,
    Ikev2ProfileKeyring,
    Ikev2ProfileLifetime,
    NoIkev2ProfileLifetime,
    CryptoSetIkev2Profile,
    NoCryptoSetIkev2Profile,
    ShowCryptoIkev2Sa,
    ShowCryptoIkev2Proposal,
    ShowCryptoIkev2Profile,
    ShowCryptoKeyMypubkey,
    CryptoPkiTrustpoint,
    NoCryptoPkiTrustpoint,
    CryptoPkiEnroll,
    CryptoPkiAuthenticate,
    CryptoPkiServer,
    NoCryptoPkiServer,
    CryptoPkiImportCertificate,
    CryptoPkiImportCrl,
    CryptoPkiCrlRequest,
    CryptoPkiServerRequest,
    CryptoPkiServerGrantRequest,
    CryptoPkiServerReject,
    CryptoPkiServerRevoke,
    PkiEnrollment,
    PkiSubjectName,
    PkiRsakeypair,
    PkiRevocationCheck,
    PkiFqdn,
    PkiIpAddress,
    PkiServerIssuer,
    PkiServerGrant,
    PkiServerNoGrant,
    PkiServerLifetime,
    PkiServerLifetimeCrl,
    PkiServerShutdown,
    NoPkiServerShutdown,
    ShowCryptoPkiTrustpoints,
    ShowCryptoPkiCertificates,
    ShowCryptoPkiServer,
    ShowCryptoPkiCrls,
    PowerInline,
    ShowPowerInline,
    VoiceRegGlobal,
    VoiceNoRegGlobal,
    VoiceRegDn,
    VoiceNoRegDn,
    VoiceRegPool,
    VoiceNoRegPool,
    VoiceRegMode,
    VoiceRegSource,
    VoiceRegMaxPool,
    VoiceRegIdMac,
    VoiceRegNumberDn,
    ShowVoiceRegister,
    // Switching and routing leftovers: CoS.
    SrCosDscpMap,
    SrNoCosDscpMap,
    SrMlsQosCos,
    SrNoMlsQosCos,
    SrPriorityExtend,
    SrNoPriorityExtend,
    SrShowMlsQosMaps,
    // VRRP timers, tracking and IPv6.
    SrVrrpTimers,
    SrVrrpTimersMsec,
    SrNoVrrpTimers,
    SrVrrpTrack,
    SrNoVrrpTrack,
    SrVrrpIpv6,
    SrNoVrrpIpv6,
    // EIGRP summaries.
    SrIpSummaryEigrp,
    SrNoIpSummaryEigrp,
    SrIpv6SummaryEigrp,
    SrNoIpv6SummaryEigrp,
    // RIP timers and RIPng.
    SrRipTimers,
    SrNoRipTimers,
    SrIpv6RouterRip,
    SrNoIpv6RouterRip,
    SrIpv6RipEnable,
    SrNoIpv6RipEnable,
    SrShowIpv6Rip,
    SrShowIpv6RipDatabase,
    // VTP pruning.
    SrVtpPruning,
    SrNoVtpPruning,
    SrTrunkPruning,
    SrNoTrunkPruning,
    // Multicast routing and PIM.
    McRouting,
    NoMcRouting,
    McRpAddress,
    NoMcRpAddress,
    McPimSparse,
    McPimDense,
    McPimSparseDense,
    NoMcPim,
    McDrPriority,
    NoMcDrPriority,
    McJoinGroup,
    NoMcJoinGroup,
    ClearMroute,
    ShowMroute,
    ShowMrouteCount,
    ShowMrouteSummary,
    ShowMrouteGroup,
    ShowPimNeighbor,
    ShowPimInterface,
    ShowPimRp,
    ShowRouterIgmpGroups,
    ShowRouterIgmpInterface,
    ShowDot1x,
    ShowDot1xAll,
    ShowDot1xInterface,
    Dot1xReauth,
    AaaAuthzExec,
    NoAaaAuthzExec,
    AaaAuthzCommands,
    NoAaaAuthzCommands,
    AaaAcctExec,
    NoAaaAcctExec,
    AaaAcctCommands,
    NoAaaAcctCommands,
    AaaAcctConnection,
    NoAaaAcctConnection,
    Privilege,
    NoPrivilege,
    EnableLevel,
    EnableSecretLevel,
    NoEnableSecretLevel,
    ShowAaa,
    ShowAaaAuthorization,
    ShowAaaAccounting,
    McTtlThreshold,
    NoMcTtlThreshold,
    ShowRpf,
    ShowAuthSessions,
    ShowAuthSessionsInterface,
    // MPLS and layer-3 VPNs.
    MplsIp,
    NoMplsIp,
    MplsLdpRouterId,
    NoMplsLdpRouterId,
    BgpAddressFamilyVpnv4,
    ShowIpBgpVpnv4All,
    ShowIpBgpVpnv4Vrf,
    ShowMplsInterfaces,
    ShowMplsLdpNeighbor,
    ShowMplsLdpBindings,
    ShowMplsForwarding,
    McRpAddressOverride,
    McBsrCandidate,
    NoMcBsrCandidate,
    McRpCandidate,
    NoMcRpCandidate,
    McSsmDefault,
    McSsmRange,
    NoMcSsm,
    McSptThreshold,
    NoMcSptThreshold,
    ShowPimBsr,
    TunnelProtectionShared,
    CryptoKeyring,
    NoCryptoKeyring,
    KeyringKey,
    NoKeyringKey,
    IsakmpProfileEnter,
    NoIsakmpProfile,
    IsakmpProfileKeyring,
    NoIsakmpProfileKeyring,
    IsakmpProfileMatch,
    NoIsakmpProfileMatch,
    CryptoSetIsakmpProfile,
    NoCryptoSetIsakmpProfile,
    ShowCryptoIsakmpProfile,
}

use Tok::{Arg, K, Rest};

const EXECS: Modes = Modes::USER.or(Modes::EXEC);
const SUBMODES: Modes = Modes::IF
    .or(Modes::SUBIF)
    .or(Modes::VLAN)
    .or(Modes::LINE)
    .or(Modes::DHCP)
    .or(Modes::SVI)
    .or(Modes::OSPF)
    .or(Modes::ACL)
    .or(Modes::RIP)
    .or(Modes::ACL6)
    .or(Modes::DHCP6)
    .or(Modes::OSPF6)
    .or(Modes::EIGRP)
    .or(Modes::BGP)
    .or(Modes::ROUTE_MAP)
    .or(Modes::TRACK)
    .or(Modes::KEYCHAIN)
    .or(Modes::KEYCHAIN_KEY)
    .or(Modes::ARCHIVE)
    .or(Modes::MST)
    .or(Modes::VRF)
    .or(VPN_MODES)
    .or(QOS_MODES)
    .or(Modes::OBJECT)
    .or(Modes::TELEPHONY)
    .or(Modes::EPHONE)
    .or(Modes::LOOPBACK)
    .or(PPPOE_MODES)
    .or(SEC_MODES);
/// The PPPoE sub-modes of a router.
const PPPOE_MODES: Modes = Modes::BBA_GROUP.or(Modes::VTEMPLATE).or(Modes::DIALER);
/// The zone firewall's sub-modes.
const SEC_MODES: Modes =
    Modes::ZONE.or(Modes::INSPECT_CLASS).or(Modes::INSPECT_POLICY).or(Modes::INSPECT_PCLASS).or(Modes::ZONE_PAIR).or(IKEV2_MODES);
/// The IKEv2 sub-modes.
const IKEV2_MODES: Modes =
    Modes::IKEV2_PROPOSAL.or(Modes::IKEV2_POLICY).or(Modes::IKEV2_KEYRING).or(Modes::IKEV2_PEER).or(Modes::IKEV2_PROFILE).or(PKI_MODES);
/// The certificate sub-modes.
const PKI_MODES: Modes = Modes::PKI_TRUSTPOINT.or(Modes::PKI_SERVER);
/// Where zones, inspection, IP MTU and MSS clamping are set: routed ports, subinterfaces, tunnels.
const SEC_IFS: Modes = IFS.or(Modes::TUNNEL);
/// Routers, switches and the firewall.
const BOTH_FW: Modes = Modes::BOTH.or(Modes::FIREWALL);
const FW: Modes = Modes::FIREWALL;
/// The site-to-site VPN sub-modes.
const VRF_IFACES: Modes = Modes::IF.or(Modes::SUBIF).or(Modes::SVI).or(Modes::LOOPBACK);
const VPN_MODES: Modes = Modes::TUNNEL
    .or(Modes::ISAKMP)
    .or(Modes::CRYPTO_MAP)
    .or(Modes::TRANSFORM)
    .or(Modes::CLIENT_GROUP)
    .or(Modes::IPSEC_PROFILE)
    .or(Modes::ISAKMP_PROFILE)
    .or(Modes::KEYRING);
/// The commands a crypto map entry and an IPsec profile share.
const MAP_OR_PROFILE: Modes = Modes::CRYPTO_MAP.or(Modes::IPSEC_PROFILE);
/// The QoS sub-modes.
const QOS_MODES: Modes = Modes::CLASS_MAP.or(Modes::POLICY_MAP).or(Modes::POLICY_CLASS);
/// Where a service policy can be applied: routed interfaces, VLAN interfaces and tunnels.
const QOS_IFS: Modes = IFS.or(Modes::SVI).or(Modes::TUNNEL);
const IFS: Modes = Modes::IF.or(Modes::SUBIF);
const ANY_IF: Modes = IFS.or(Modes::SVI);
/// Interfaces a setting that is only kept and shown can be typed on.
const KNOB_IF: Modes = ANY_IF.or(Modes::LOOPBACK);
/// Every interface OSPF can run on: ports, subinterfaces, VLAN interfaces, tunnels, loopbacks.
const OSPF_IFS: Modes = ANY_IF.or(Modes::TUNNEL).or(Modes::LOOPBACK);

macro_rules! spec {
    ($id:ident, $modes:expr, $dev:expr, [$($t:expr),*], $help:literal) => {
        Spec { id: Id::$id, modes: $modes, devices: $dev, path: &[$($t),*], help: $help }
    };
}

/// Every command. Order matters only for help listings.
pub static SPECS: &[Spec] = &[
    spec!(Enable, EXECS, BOTH_FW, [K("enable")], "Turn on privileged commands"),
    spec!(Disable, Modes::EXEC, BOTH_FW, [K("disable")], "Turn off privileged commands"),
    spec!(Exit, Modes::ANY_MODE, BOTH_FW, [K("exit")], "Leave the current mode"),
    spec!(Logout, EXECS, BOTH_FW, [K("logout")], "End the session"),
    spec!(End, Modes::CONFIG.or(SUBMODES), BOTH_FW, [K("end")], "Return to privileged mode"),
    spec!(ConfigureTerminal, Modes::EXEC, BOTH_FW, [K("configure"), K("terminal")], "Configure from the terminal"),
    spec!(Ping, EXECS, BOTH_FW, [K("ping"), Arg("A.B.C.D|X:X::X")], "Send echo requests"),
    spec!(PingDialog, EXECS, BOTH_FW, [K("ping")], "Send echo requests, asking for the options one question at a time"),
    spec!(
        PingRepeat,
        EXECS,
        BOTH_FW,
        [K("ping"), Arg("A.B.C.D|X:X::X"), Rest("[repeat <1-1000>] [size <36-18024>] [source A.B.C.D|INTERFACE] [timeout <0-3600>]")],
        "Send echo requests with options"
    ),
    spec!(ShowIpTraffic, EXECS, Modes::BOTH, [K("show"), K("ip"), K("traffic")], "IPv4 packets counted by what happened to them"),
    spec!(ShowTcpBrief, EXECS, Modes::BOTH, [K("show"), K("tcp"), K("brief")], "TCP connections to and from this device"),
    spec!(ShowTcpBrief, EXECS, Modes::BOTH, [K("show"), K("tcp")], "TCP connections to and from this device"),
    spec!(HistorySize, Modes::LINE, Modes::BOTH, [K("history"), K("size"), Arg("<0-256>")], "How many commands a session remembers"),
    spec!(NoHistorySize, Modes::LINE, Modes::BOTH, [K("no"), K("history"), K("size")], "Remember the default number of commands"),
    spec!(Traceroute, EXECS, BOTH_FW, [K("traceroute"), Arg("A.B.C.D|X:X::X")], "Trace the route to a destination"),
    spec!(TracerouteDialog, EXECS, BOTH_FW, [K("traceroute")], "Trace the route to a destination, asking for the options one question at a time"),
    spec!(ShowRun, Modes::EXEC, BOTH_FW, [K("show"), K("running-config")], "Current configuration"),
    spec!(ShowStartup, Modes::EXEC, BOTH_FW, [K("show"), K("startup-config")], "Saved configuration"),
    spec!(ShowIpIntBrief, EXECS, Modes::BOTH, [K("show"), K("ip"), K("interface"), K("brief")], "Interface addresses and status"),
    spec!(ShowIpRoute, EXECS, Modes::BOTH, [K("show"), K("ip"), K("route")], "Routing table"),
    spec!(
        ShowIpRoute,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("route"), Arg("{connected|static|eigrp|ospf|rip|bgp|summary}")],
        "Only the routes one source gave"
    ),
    spec!(
        ShowIpRoute,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("route"), Arg("A.B.C.D"), Arg("A.B.C.D")],
        "The route for exactly this network and mask"
    ),
    spec!(ShowIpRouteTag, EXECS, Modes::BOTH, [K("show"), K("ip"), K("route"), K("tag"), Arg("<0-4294967295>")], "The routes that carry this tag"),
    spec!(ShowIpCef, EXECS, Modes::BOTH, [K("show"), K("ip"), K("cef")], "The forwarding table: each prefix, its next hop and interface"),
    spec!(ShowIpCefDetail, EXECS, Modes::BOTH, [K("show"), K("ip"), K("cef"), K("detail")], "The forwarding table with each next hop's adjacency"),
    spec!(
        ShowIpCefSummary,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("cef"), K("summary")],
        "How many prefixes the forwarding table holds and of what kind"
    ),
    spec!(
        ShowIpCefAddress,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("cef"), Arg("A.B.C.D")],
        "The forwarding entry that carries traffic to an address"
    ),
    spec!(
        ShowIpCefAddressDetail,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("cef"), Arg("A.B.C.D"), K("detail")],
        "The forwarding entry for an address with its adjacency"
    ),
    spec!(
        IpDefaultNetwork,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("default-network"), Arg("A.B.C.D")],
        "Use the route to this network as the default route when there is none"
    ),
    spec!(
        NoIpDefaultNetwork,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("default-network"), Arg("A.B.C.D")],
        "Stop using this network as a candidate default"
    ),
    spec!(ShowArp, EXECS, Modes::BOTH, [K("show"), K("ip"), K("arp")], "ARP cache"),
    spec!(ShowArp, EXECS, BOTH_FW, [K("show"), K("arp")], "ARP cache"),
    spec!(ShowInterfaces, EXECS, BOTH_FW, [K("show"), K("interfaces")], "Interface details"),
    spec!(ShowIntTrunk, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("interfaces"), K("trunk")], "Trunk ports"),
    spec!(
        ShowIntSwitchport,
        EXECS,
        Modes::SWITCH.or(Modes::CARD),
        [K("show"), K("interfaces"), K("switchport")],
        "Switchport settings of every port"
    ),
    spec!(ShowInterface, EXECS, BOTH_FW, [K("show"), K("interfaces"), Rest("<interface>")], "One interface's details"),
    spec!(ShowVlan, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("vlan")], "VLAN database"),
    spec!(ShowVlanBrief, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("vlan"), K("brief")], "VLAN database"),
    spec!(ShowMac, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("mac"), K("address-table")], "Learned MAC addresses"),
    spec!(ShowVersion, EXECS, BOTH_FW, [K("show"), K("version")], "Software and hardware"),
    spec!(ShowHistory, EXECS, BOTH_FW, [K("show"), K("history")], "Commands typed in this session"),
    spec!(CopyRunStart, Modes::EXEC, BOTH_FW, [K("copy"), K("running-config"), K("startup-config")], "Save the configuration"),
    spec!(WriteMemory, Modes::EXEC, BOTH_FW, [K("write"), K("memory")], "Save the configuration"),
    spec!(WriteMemory, Modes::EXEC, BOTH_FW, [K("write")], "Save the configuration"),
    spec!(EraseStartup, Modes::EXEC, BOTH_FW, [K("erase"), K("startup-config")], "Delete the saved configuration"),
    spec!(Reload, Modes::EXEC, BOTH_FW, [K("reload")], "Restart with the saved configuration"),
    spec!(Archive, Modes::CONFIG, Modes::BOTH, [K("archive")], "Keep copies of the running configuration"),
    spec!(NoArchive, Modes::CONFIG, Modes::BOTH, [K("no"), K("archive")], "Stop archiving and forget the settings (the copies stay)"),
    spec!(ArchivePath, Modes::ARCHIVE, Modes::BOTH, [K("path"), Arg("URL")], "Where the copies are named (for example flash:archive)"),
    spec!(NoArchivePath, Modes::ARCHIVE, Modes::BOTH, [K("no"), K("path")], "No archive path: no copy can be made"),
    spec!(ArchiveMaximum, Modes::ARCHIVE, Modes::BOTH, [K("maximum"), Arg("<1-14>")], "Most copies kept (the oldest goes first)"),
    spec!(NoArchiveMaximum, Modes::ARCHIVE, Modes::BOTH, [K("no"), K("maximum")], "Keep 10 copies"),
    spec!(
        ArchiveTimePeriod,
        Modes::ARCHIVE,
        Modes::BOTH,
        [K("time-period"), Arg("<1-525600>")],
        "Make a copy when this many minutes have passed since the last"
    ),
    spec!(NoArchiveTimePeriod, Modes::ARCHIVE, Modes::BOTH, [K("no"), K("time-period")], "No periodic copy"),
    spec!(ArchiveWriteMemory, Modes::ARCHIVE, Modes::BOTH, [K("write-memory")], "Make a copy whenever the startup configuration is saved"),
    spec!(NoArchiveWriteMemory, Modes::ARCHIVE, Modes::BOTH, [K("no"), K("write-memory")], "Saving the startup configuration makes no copy"),
    spec!(ArchiveConfig, Modes::EXEC, Modes::BOTH, [K("archive"), K("config")], "Make a copy of the running configuration now"),
    spec!(ShowArchive, EXECS, Modes::BOTH, [K("show"), K("archive")], "The archive's settings and copies"),
    spec!(
        ConfigureReplace,
        Modes::EXEC,
        Modes::BOTH,
        [K("configure"), K("replace"), Arg("NAME")],
        "Replace the running configuration with a copy (startup-config, or a copy's name or number)"
    ),
    spec!(
        ConfigureRevert,
        Modes::EXEC,
        Modes::BOTH,
        [K("configure"), K("revert"), K("now")],
        "Replace the running configuration with the newest copy"
    ),
    spec!(ReloadIn, Modes::EXEC, Modes::BOTH, [K("reload"), K("in"), Arg("<minutes|hh:mm>")], "Restart after a delay of simulated time"),
    spec!(
        ReloadIn,
        Modes::EXEC,
        Modes::BOTH,
        [K("reload"), K("in"), Arg("<minutes|hh:mm>"), Rest("<reason>")],
        "Restart after a delay, with a reason"
    ),
    spec!(ReloadAt, Modes::EXEC, Modes::BOTH, [K("reload"), K("at"), Arg("<hh:mm>")], "Restart at the next time the device clock shows this"),
    spec!(ReloadAt, Modes::EXEC, Modes::BOTH, [K("reload"), K("at"), Arg("<hh:mm>"), Rest("<reason>")], "Restart at a time of day, with a reason"),
    spec!(ReloadCancel, Modes::EXEC, Modes::BOTH, [K("reload"), K("cancel")], "Cancel a scheduled restart"),
    spec!(ShowReload, EXECS, Modes::BOTH, [K("show"), K("reload")], "When the device restarts, if a restart is scheduled"),
    spec!(ShowAliases, EXECS, Modes::BOTH, [K("show"), K("aliases")], "The command aliases"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("alias"), Arg("{exec|configure|interface}"), Arg("NAME"), Rest("<command text>")],
        "Give a command another name in one mode"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("alias"), Arg("{exec|configure|interface}"), Arg("NAME")], "Remove a command alias"),
    spec!(ClearMac, Modes::EXEC, Modes::SWITCH.or(Modes::CARD), [K("clear"), K("mac"), K("address-table")], "Forget learned MAC addresses"),
    spec!(ClearArp, Modes::EXEC, Modes::ROUTER, [K("clear"), K("arp-cache")], "Forget ARP entries"),
    spec!(ShowMac, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("mac-address-table")], "Learned MAC addresses"),
    spec!(ShowMac, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("mac-address-table"), K("dynamic")], "Learned MAC addresses"),
    spec!(ClearMac, Modes::EXEC, Modes::SWITCH.or(Modes::CARD), [K("clear"), K("mac-address-table"), K("dynamic")], "Forget learned MAC addresses"),
    spec!(ClearArp, Modes::EXEC, Modes::ROUTER, [K("clear"), K("arp")], "Forget ARP entries"),
    spec!(ShowRun, Modes::EXEC, BOTH_FW, [K("show"), K("derived-config")], "Current configuration (the same text as running-config)"),
    spec!(ShowRun, Modes::EXEC, BOTH_FW, [K("write"), K("terminal")], "Show the current configuration"),
    spec!(EraseStartup, Modes::EXEC, BOTH_FW, [K("write"), K("erase")], "Delete the saved configuration"),
    spec!(EraseStartup, Modes::EXEC, BOTH_FW, [K("erase"), K("nvram:")], "Delete the saved configuration"),
    spec!(CopyStartRun, Modes::EXEC, Modes::BOTH, [K("configure"), K("memory")], "Merge the saved configuration into the running one"),
    spec!(ShowTerminal, EXECS, Modes::BOTH, [K("show"), K("terminal")], "Terminal length, width and history of this session"),
    spec!(ShowLine, EXECS, Modes::BOTH, [K("show"), K("line")], "How the console and the remote login lines are set up"),
    spec!(ShowCdpInterface, EXECS, Modes::BOTH, [K("show"), K("cdp"), K("interface")], "CDP timers on each interface that sends them"),
    spec!(
        ShowMacAging,
        EXECS,
        Modes::SWITCH.or(Modes::CARD),
        [K("show"), K("mac"), K("address-table"), K("aging-time")],
        "How long a learned address is kept"
    ),
    spec!(
        ShowMacAging,
        EXECS,
        Modes::SWITCH.or(Modes::CARD),
        [K("show"), K("mac-address-table"), K("aging-time")],
        "How long a learned address is kept"
    ),
    spec!(
        More,
        Modes::EXEC,
        Modes::BOTH,
        [K("more"), Arg("system:running-config|nvram:startup-config")],
        "Show the running or the saved configuration"
    ),
    spec!(Pwd, Modes::EXEC, Modes::BOTH, [K("pwd")], "The file system commands work in"),
    spec!(ShowSnmpCommunity, EXECS, Modes::BOTH, [K("show"), K("snmp"), K("community")], "SNMP communities and what they may do"),
    spec!(ShowSnmpHost, EXECS, Modes::BOTH, [K("show"), K("snmp"), K("host")], "The managers that get SNMP notifications"),
    spec!(ShowSnmpGroup, EXECS, Modes::BOTH, [K("show"), K("snmp"), K("group")], "SNMPv3 groups"),
    spec!(ShowSnmpUser, EXECS, Modes::BOTH, [K("show"), K("snmp"), K("user")], "SNMPv3 users"),
    spec!(Hostname, Modes::CONFIG, BOTH_FW, [K("hostname"), Arg("WORD")], "Set the device name"),
    spec!(InterfaceRange, Modes::CONFIG, Modes::BOTH, [K("interface"), K("range"), Rest("<interfaces>")], "Configure several interfaces"),
    spec!(Interface, Modes::CONFIG, BOTH_FW, [K("interface"), Rest("<interface>")], "Configure an interface"),
    spec!(NoInterface, Modes::CONFIG, Modes::ROUTER, [K("no"), K("interface"), Rest("<subinterface>")], "Delete a subinterface"),
    spec!(
        IpRoute,
        Modes::CONFIG,
        Modes::BOTH,
        [
            K("ip"),
            K("route"),
            Arg("A.B.C.D"),
            Arg("MASK"),
            Rest("<next hop or interface> [distance] [tag <1-4294967295>] [track <1-1000>] [permanent]")
        ],
        "Add a static route (a distance above the protocol's makes it a backup, a tag labels it, track ties it to a tracked object)"
    ),
    spec!(
        NoIpRoute,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("route"), Arg("A.B.C.D"), Arg("MASK"), Rest("<next hop or interface>")],
        "Remove a static route"
    ),
    spec!(NoIpRoute, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("route"), Arg("A.B.C.D"), Arg("MASK")], "Remove static routes"),
    spec!(Vlan, Modes::CONFIG, Modes::SWITCH.or(Modes::CARD), [K("vlan"), Arg("<1-4094>[,-]")], "Create or edit VLANs"),
    spec!(NoVlan, Modes::CONFIG, Modes::SWITCH.or(Modes::CARD), [K("no"), K("vlan"), Arg("<1-4094>[,-]")], "Delete VLANs"),
    spec!(Do, Modes::CONFIG.or(SUBMODES), BOTH_FW, [K("do"), Rest("<command>")], "Run a privileged command"),
    spec!(IpAddress, IFS, Modes::ROUTER.or(Modes::FIREWALL), [K("ip"), K("address"), Arg("A.B.C.D"), Arg("MASK")], "Set the interface address"),
    spec!(NoIpAddress, IFS, Modes::ROUTER.or(Modes::FIREWALL), [K("no"), K("ip"), K("address")], "Remove the interface address"),
    spec!(IpAddressDhcp, Modes::IF, Modes::BOTH, [K("ip"), K("address"), K("dhcp")], "Take the address from a DHCP server"),
    spec!(Shutdown, ANY_IF, BOTH_FW, [K("shutdown")], "Disable the interface"),
    spec!(NoShutdown, ANY_IF, BOTH_FW, [K("no"), K("shutdown")], "Enable the interface"),
    spec!(Description, ANY_IF, BOTH_FW, [K("description"), Rest("LINE")], "Describe the interface"),
    spec!(NoDescription, ANY_IF, BOTH_FW, [K("no"), K("description")], "Remove the description"),
    spec!(IpAddress, Modes::SVI, Modes::SWITCH, [K("ip"), K("address"), Arg("A.B.C.D"), Arg("MASK")], "Set the management address"),
    spec!(NoIpAddress, Modes::SVI, Modes::SWITCH, [K("no"), K("ip"), K("address")], "Remove the management address"),
    spec!(
        AccessList,
        Modes::CONFIG,
        Modes::BOTH,
        [K("access-list"), Arg("<1-199>"), Rest("{permit|deny|remark} ...")],
        "Add a line to a numbered access list"
    ),
    spec!(NoAccessList, Modes::CONFIG, Modes::BOTH, [K("no"), K("access-list"), Arg("<1-199>")], "Delete a numbered access list"),
    spec!(
        IpAccessListStandard,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("access-list"), K("standard"), Arg("WORD")],
        "Create or edit a named standard list"
    ),
    spec!(
        IpAccessListExtended,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("access-list"), K("extended"), Arg("WORD")],
        "Create or edit a named extended list"
    ),
    spec!(
        NoIpAccessList,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("access-list"), Arg("{standard|extended}"), Arg("WORD")],
        "Delete a named list"
    ),
    spec!(AclEntryLine, Modes::ACL, Modes::BOTH, [K("permit"), Rest("...")], "Allow matching packets"),
    spec!(AclEntryLine, Modes::ACL, Modes::BOTH, [K("deny"), Rest("...")], "Drop matching packets"),
    spec!(AclRemark, Modes::ACL, Modes::BOTH, [K("remark"), Rest("LINE")], "A note kept with the list"),
    spec!(NoAclRemark, Modes::ACL, Modes::BOTH, [K("no"), K("remark"), Rest("LINE")], "Delete a note"),
    spec!(
        NoAclEntryLine,
        Modes::ACL,
        Modes::BOTH,
        [K("no"), Rest("{<1-2147483647>|permit ...|deny ...}")],
        "Remove a line (by number or by its words)"
    ),
    spec!(AclSeqLine, Modes::ACL, Modes::BOTH, [Arg("<1-2147483647>"), Rest("{permit|deny} ...")], "Add a line at this sequence number"),
    spec!(
        AclResequence,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("access-list"), K("resequence"), Arg("WORD"), Arg("<1-2147483647>"), Arg("<1-2147483647>")],
        "Renumber a list's lines: first number, then the step"
    ),
    spec!(
        NoAccessListRemark,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("access-list"), Arg("<1-199>"), K("remark"), Rest("LINE")],
        "Delete a note from a numbered list"
    ),
    spec!(AccessGroup, ANY_IF, Modes::BOTH, [K("ip"), K("access-group"), Arg("WORD"), Arg("{in|out}")], "Filter this interface's traffic"),
    spec!(NoAccessGroup, ANY_IF, Modes::BOTH, [K("no"), K("ip"), K("access-group"), Arg("WORD"), Arg("{in|out}")], "Stop filtering"),
    spec!(Accepted, Modes::LINE, Modes::BOTH, [K("access-class"), Rest("WORD {in|out}")], "Restrict remote logins (accepted, not simulated)"),
    spec!(ShowAccessLists, EXECS, Modes::BOTH, [K("show"), K("access-lists")], "Access lists and their matches"),
    spec!(ShowAccessLists, EXECS, Modes::BOTH, [K("show"), K("ip"), K("access-lists")], "Access lists and their matches"),
    spec!(ShowAccessLists, EXECS, Modes::BOTH, [K("show"), K("access-lists"), Arg("WORD")], "One access list and its matches"),
    spec!(ShowAccessLists, EXECS, Modes::BOTH, [K("show"), K("ip"), K("access-lists"), Arg("WORD")], "One access list and its matches"),
    spec!(ClearAclCounters, Modes::EXEC, Modes::BOTH, [K("clear"), K("access-list"), K("counters")], "Reset the match counts"),
    spec!(ClearAclCounters, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("access-list"), K("counters")], "Reset the match counts"),
    spec!(
        ClearAclCounters,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("access-list"), K("counters"), Arg("NAME")],
        "Reset the match counts of one list"
    ),
    spec!(
        ClearAclCounters,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("access-list"), K("counters"), Arg("NAME")],
        "Reset the match counts of one list"
    ),
    spec!(NatSideCmd, ANY_IF, Modes::BOTH, [K("ip"), K("nat"), Arg("{inside|outside}")], "Mark this interface inside or outside NAT"),
    spec!(NoNatSide, ANY_IF, Modes::BOTH, [K("no"), K("ip"), K("nat"), Arg("{inside|outside}")], "Take this interface out of NAT"),
    spec!(
        NatSource,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("nat"), K("inside"), K("source"), Rest("{static A B [vrf NAME] | list ACL {interface IF | pool NAME} [vrf NAME] [overload]}")],
        "Translate inside addresses"
    ),
    spec!(NoNatSource, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("nat"), K("inside"), K("source"), Rest("...")], "Remove a translation rule"),
    spec!(
        NatPool,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("nat"), K("pool"), Arg("WORD"), Rest("START END {netmask M | prefix-length N}")],
        "Addresses to translate to"
    ),
    spec!(NoNatPool, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("nat"), K("pool"), Arg("WORD")], "Delete a NAT pool"),
    spec!(
        NatTimeout,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("nat"), K("translation"), Arg("{timeout|udp-timeout|icmp-timeout|tcp-timeout}"), Arg("<1-2147483>")],
        "Seconds a dynamic translation lives without traffic"
    ),
    spec!(
        NoNatTimeout,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("nat"), K("translation"), Arg("{timeout|udp-timeout|icmp-timeout|tcp-timeout}")],
        "The default lifetime of dynamic translations again"
    ),
    spec!(ShowNat, EXECS, Modes::BOTH, [K("show"), K("ip"), K("nat"), K("translations")], "Translations in use"),
    spec!(
        ShowNat,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("nat"), K("translations"), Arg("verbose")],
        "Translations in use, with their age, last use and packet count"
    ),
    spec!(ClearNatStats, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("nat"), K("statistics")], "Reset the NAT hit and miss counts"),
    spec!(ClearNat, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("nat"), K("translation"), Rest("*")], "Forget dynamic translations"),
    // ---- loopback interfaces (`interface Loopback N`) ----
    spec!(IpAddress, Modes::LOOPBACK, Modes::BOTH, [K("ip"), K("address"), Arg("A.B.C.D"), Arg("MASK")], "Set the loopback's address"),
    spec!(NoIpAddress, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("ip"), K("address")], "Remove the loopback's address"),
    spec!(Shutdown, Modes::LOOPBACK, Modes::BOTH, [K("shutdown")], "Take the loopback down"),
    spec!(NoShutdown, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("shutdown")], "Bring the loopback up again"),
    spec!(Description, Modes::LOOPBACK, Modes::BOTH, [K("description"), Rest("LINE")], "Describe the loopback"),
    spec!(NoDescription, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("description")], "Remove the description"),
    spec!(Ipv6Address, Modes::LOOPBACK, Modes::BOTH, [K("ipv6"), K("address"), Arg("X:X::X/<0-128>")], "Add an IPv6 address"),
    spec!(
        Ipv6AddressLinkLocal,
        Modes::LOOPBACK,
        Modes::BOTH,
        [K("ipv6"), K("address"), Arg("FE80::X"), K("link-local")],
        "Set the link-local address"
    ),
    spec!(NoIpv6Address, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("ipv6"), K("address")], "Remove every IPv6 address"),
    spec!(NoIpv6Address, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("ipv6"), K("address"), Rest("<address>")], "Remove one IPv6 address"),
    spec!(Ipv6Enable, Modes::LOOPBACK, Modes::BOTH, [K("ipv6"), K("enable")], "IPv6 with a link-local address only"),
    spec!(NoIpv6Enable, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("ipv6"), K("enable")], "Turn link-local-only IPv6 off"),
    spec!(
        Ipv6OspfArea,
        Modes::LOOPBACK,
        Modes::BOTH,
        [K("ipv6"), K("ospf"), Arg("<1-65535>"), K("area"), Arg("<0-4294967295>")],
        "Advertise this loopback in OSPFv3"
    ),
    spec!(
        NoIpv6OspfArea,
        Modes::LOOPBACK,
        Modes::BOTH,
        [K("no"), K("ipv6"), K("ospf"), Arg("<1-65535>"), K("area"), Arg("<0-4294967295>")],
        "Stop advertising it in OSPFv3"
    ),
    spec!(IpOspfCost, Modes::LOOPBACK, Modes::BOTH, [K("ip"), K("ospf"), K("cost"), Arg("<1-65535>")], "This loopback's OSPF cost"),
    spec!(NoIpOspfCost, Modes::LOOPBACK, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("cost")], "Cost 1 again"),
    // ---- routers as IPv6 clients ----
    spec!(Ipv6AddressAutoconfig, Modes::IF, Modes::BOTH, [K("ipv6"), K("address"), K("autoconfig")], "Take an address from router advertisements"),
    spec!(
        Ipv6AddressAutoconfig,
        Modes::IF,
        Modes::BOTH,
        [K("ipv6"), K("address"), K("autoconfig"), K("default")],
        "Autoconfigure, and route by default to the advertising router"
    ),
    spec!(NoIpv6AddressAutoconfig, Modes::IF, Modes::BOTH, [K("no"), K("ipv6"), K("address"), K("autoconfig")], "Stop autoconfiguring"),
    spec!(Ipv6AddressDhcp, Modes::IF, Modes::BOTH, [K("ipv6"), K("address"), K("dhcp")], "Take an address from a DHCPv6 server"),
    spec!(NoIpv6AddressDhcp, Modes::IF, Modes::BOTH, [K("no"), K("ipv6"), K("address"), K("dhcp")], "Give the DHCPv6 address back"),
    // ---- OSPF as the courses teach it ----
    spec!(
        IpOspfArea,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), Arg("<1-65535>"), K("area"), Arg("<0-4294967295>|A.B.C.D")],
        "Run OSPF on this interface, in this area"
    ),
    spec!(NoIpOspfArea, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), Arg("<1-65535>"), K("area"), Rest("[AREA]")], "Stop OSPF here"),
    spec!(IpOspfHello, OSPF_IFS, Modes::BOTH, [K("ip"), K("ospf"), K("hello-interval"), Arg("<1-65535>")], "Seconds between hellos (10)"),
    spec!(NoIpOspfHello, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("hello-interval")], "Hellos every 10 seconds again"),
    spec!(IpOspfDead, OSPF_IFS, Modes::BOTH, [K("ip"), K("ospf"), K("dead-interval"), Arg("<1-65535>")], "Silence before a neighbour is dropped"),
    spec!(NoIpOspfDead, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("dead-interval")], "Four hello intervals again"),
    spec!(
        IpOspfRetransmit,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("retransmit-interval"), Arg("<1-65535>")],
        "Seconds before an unacknowledged update is sent again (5)"
    ),
    spec!(NoIpOspfRetransmit, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("retransmit-interval")], "Five seconds again"),
    spec!(
        IpOspfTransmitDelay,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("transmit-delay"), Arg("<1-65535>")],
        "Seconds added to the age of every LSA sent (1)"
    ),
    spec!(NoIpOspfTransmitDelay, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("transmit-delay")], "One second again"),
    spec!(
        IpOspfNetwork,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("network"), Arg("{point-to-point|broadcast}")],
        "Link type: point-to-point elects no DR"
    ),
    spec!(NoIpOspfNetwork, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("network")], "The link type its medium has"),
    spec!(IpOspfAuth, OSPF_IFS, Modes::BOTH, [K("ip"), K("ospf"), K("authentication")], "Authenticate OSPF packets here with a clear-text password"),
    spec!(NoIpOspfAuth, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("authentication")], "Use the area's authentication again"),
    spec!(
        IpOspfAuth,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("authentication"), Rest("[message-digest|null]")],
        "Authenticate OSPF packets here: a password, or message digests"
    ),
    spec!(
        NoIpOspfAuth,
        OSPF_IFS,
        Modes::BOTH,
        [K("no"), K("ip"), K("ospf"), K("authentication"), Rest("[message-digest|null]")],
        "Use the area's authentication again"
    ),
    spec!(
        IpOspfAuthKey,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("authentication-key"), Arg("KEY")],
        "The clear-text password (eight characters count)"
    ),
    spec!(NoIpOspfAuthKey, OSPF_IFS, Modes::BOTH, [K("no"), K("ip"), K("ospf"), K("authentication-key")], "Forget the password"),
    spec!(
        IpOspfMd5Key,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("message-digest-key"), Arg("<1-255>"), K("md5"), Arg("KEY")],
        "A message-digest key, by id"
    ),
    spec!(
        NoIpOspfMd5Key,
        OSPF_IFS,
        Modes::BOTH,
        [K("no"), K("ip"), K("ospf"), K("message-digest-key"), Arg("<1-255>")],
        "Remove a message-digest key"
    ),
    spec!(
        ShowIpOspfMaxage,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("ospf"), K("maxage-database")],
        "LSAs this router still holds at MaxAge, withdrawn by their originator"
    ),
    spec!(
        OspfTimersThrottleSpf,
        Modes::OSPF,
        Modes::BOTH,
        [K("timers"), K("throttle"), K("spf"), Arg("<0-600000>"), Arg("<0-600000>"), Arg("<0-600000>")],
        "Milliseconds SPF waits after a change, the least between two runs, and the most the hold grows to"
    ),
    spec!(
        NoOspfTimersThrottleSpf,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("timers"), K("throttle"), K("spf")],
        "The default SPF delays again (50, 200 and 5000 ms)"
    ),
    spec!(
        IpOspfKeyChain,
        OSPF_IFS,
        Modes::BOTH,
        [K("ip"), K("ospf"), K("authentication"), K("key-chain"), Arg("NAME")],
        "Sign OSPF packets with the keys of a key chain"
    ),
    spec!(
        NoIpOspfKeyChain,
        OSPF_IFS,
        Modes::BOTH,
        [K("no"), K("ip"), K("ospf"), K("authentication"), K("key-chain")],
        "Stop reading the keys from a key chain"
    ),
    spec!(KeyChain, Modes::CONFIG, Modes::BOTH, [K("key"), K("chain"), Arg("NAME")], "Create or edit a chain of keys with lifetimes"),
    spec!(NoKeyChain, Modes::CONFIG, Modes::BOTH, [K("no"), K("key"), K("chain"), Arg("NAME")], "Delete a key chain"),
    spec!(KeyChainKey, Modes::KEYCHAIN.or(Modes::KEYCHAIN_KEY), Modes::BOTH, [K("key"), Arg("<0-2147483647>")], "Create or edit a key of the chain"),
    spec!(
        NoKeyChainKey,
        Modes::KEYCHAIN.or(Modes::KEYCHAIN_KEY),
        Modes::BOTH,
        [K("no"), K("key"), Arg("<0-2147483647>")],
        "Delete a key of the chain"
    ),
    spec!(KeyString, Modes::KEYCHAIN_KEY, Modes::BOTH, [K("key-string"), Arg("TEXT")], "The secret the key signs with"),
    spec!(NoKeyString, Modes::KEYCHAIN_KEY, Modes::BOTH, [K("no"), K("key-string")], "Forget the key's secret"),
    spec!(
        AcceptLifetime,
        Modes::KEYCHAIN_KEY,
        Modes::BOTH,
        [K("accept-lifetime"), Rest("hh:mm:ss <month> <day> <year> {hh:mm:ss <month> <day> <year>|infinite|duration <seconds>}")],
        "When packets signed with this key are accepted"
    ),
    spec!(
        SendLifetime,
        Modes::KEYCHAIN_KEY,
        Modes::BOTH,
        [K("send-lifetime"), Rest("hh:mm:ss <month> <day> <year> {hh:mm:ss <month> <day> <year>|infinite|duration <seconds>}")],
        "When this key signs packets"
    ),
    spec!(NoAcceptLifetime, Modes::KEYCHAIN_KEY, Modes::BOTH, [K("no"), K("accept-lifetime")], "Accept the key at any time again"),
    spec!(NoSendLifetime, Modes::KEYCHAIN_KEY, Modes::BOTH, [K("no"), K("send-lifetime")], "Sign with the key at any time again"),
    spec!(ShowKeyChain, EXECS, Modes::BOTH, [K("show"), K("key"), K("chain")], "Every key chain, its keys and when they are valid"),
    spec!(ShowKeyChain, EXECS, Modes::BOTH, [K("show"), K("key"), K("chain"), Arg("NAME")], "One key chain"),
    spec!(
        OspfRedistribute,
        Modes::OSPF,
        Modes::BOTH,
        [
            K("redistribute"),
            Rest(
                "{connected|static|rip|eigrp <1-65535>|bgp <1-4294967295>} [metric <0-16777214>] [metric-type {1|2}] [tag <0-4294967295>] [subnets] [nssa-only] [route-map NAME]"
            )
        ],
        "Advertise the routes another source gave as external routes"
    ),
    spec!(
        NoOspfRedistribute,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("redistribute"), Rest("{connected|static|rip|eigrp <1-65535>|bgp <1-4294967295>}")],
        "Stop advertising the routes of a source"
    ),
    spec!(ClearIpOspf, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("ospf"), K("process")], "Restart OSPF: neighbours and DR elections anew"),
    spec!(ClearIpOspf, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("ospf"), Arg("<1-65535>"), K("process")], "Restart this OSPF process"),
    spec!(ShowIpOspfDatabase, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ospf"), K("database")], "OSPF link-state database"),
    spec!(
        ShowIpOspfDatabase,
        EXECS,
        Modes::BOTH,
        [
            K("show"),
            K("ip"),
            K("ospf"),
            K("database"),
            Rest(
                "{router|network|summary|asbr-summary|external|nssa-external} [A.B.C.D|self-originate|adv-router A.B.C.D] | self-originate | adv-router A.B.C.D"
            )
        ],
        "LSAs in full: one kind, the ones this router originated, or the ones a router advertised"
    ),
    spec!(ShowOspfNeighborDetail, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ospf"), K("neighbor"), K("detail")], "OSPF neighbours in full"),
    // ---- site-to-site VPN: GRE tunnels (`interface Tunnel N`) and IPsec ----
    spec!(IpAddress, Modes::TUNNEL, Modes::ROUTER, [K("ip"), K("address"), Arg("A.B.C.D"), Arg("MASK")], "Set the tunnel's address"),
    spec!(NoIpAddress, Modes::TUNNEL, Modes::ROUTER, [K("no"), K("ip"), K("address")], "Remove the tunnel's address"),
    spec!(Shutdown, Modes::TUNNEL, Modes::ROUTER, [K("shutdown")], "Disable the tunnel"),
    spec!(NoShutdown, Modes::TUNNEL, Modes::ROUTER, [K("no"), K("shutdown")], "Enable the tunnel"),
    spec!(Description, Modes::TUNNEL, Modes::ROUTER, [K("description"), Rest("LINE")], "Describe the tunnel"),
    spec!(NoDescription, Modes::TUNNEL, Modes::ROUTER, [K("no"), K("description")], "Remove the description"),
    spec!(IpOspfCost, Modes::TUNNEL, Modes::ROUTER, [K("ip"), K("ospf"), K("cost"), Arg("<1-65535>")], "This tunnel's OSPF cost"),
    spec!(NoIpOspfCost, Modes::TUNNEL, Modes::ROUTER, [K("no"), K("ip"), K("ospf"), K("cost")], "Cost from the bandwidth again"),
    spec!(TunnelSource, Modes::TUNNEL, Modes::ROUTER, [K("tunnel"), K("source"), Rest("<interface>|A.B.C.D")], "Where the tunnel starts"),
    spec!(NoTunnelSource, Modes::TUNNEL, Modes::ROUTER, [K("no"), K("tunnel"), K("source")], "Clear the tunnel's source"),
    spec!(TunnelDestination, Modes::TUNNEL, Modes::ROUTER, [K("tunnel"), K("destination"), Arg("A.B.C.D")], "Where the tunnel ends"),
    spec!(NoTunnelDestination, Modes::TUNNEL, Modes::ROUTER, [K("no"), K("tunnel"), K("destination")], "Clear the tunnel's destination"),
    spec!(
        TunnelMode,
        Modes::TUNNEL,
        Modes::ROUTER,
        [K("tunnel"), K("mode"), Rest("{gre ip|ipsec ipv4}")],
        "Encapsulation: GRE over IPv4 (the default) or IPsec over IPv4 with no GRE header"
    ),
    spec!(IsakmpPolicy, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("isakmp"), K("policy"), Arg("<1-10000>")], "Define an IKE phase-1 policy"),
    spec!(NoIsakmpPolicy, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("isakmp"), K("policy"), Arg("<1-10000>")], "Delete an IKE policy"),
    spec!(IsakmpEncryption, Modes::ISAKMP, Modes::ROUTER, [K("encryption"), Rest("{des|3des|aes [128|192|256]}")], "Cipher the policy proposes"),
    spec!(IsakmpHash, Modes::ISAKMP, Modes::ROUTER, [K("hash"), Arg("{sha|sha256|md5}")], "Hash the policy proposes"),
    spec!(IsakmpAuthentication, Modes::ISAKMP, Modes::ROUTER, [K("authentication"), Arg("{pre-share|rsa-sig}")], "How peers prove who they are"),
    spec!(IsakmpGroup, Modes::ISAKMP, Modes::ROUTER, [K("group"), Arg("{1|2|5|14|15|16|19|20|24}")], "Diffie-Hellman group"),
    spec!(IsakmpLifetime, Modes::ISAKMP, Modes::ROUTER, [K("lifetime"), Arg("<60-86400>")], "Seconds before the keys are renewed"),
    spec!(
        IsakmpKey,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("isakmp"), K("key"), Rest("[0] KEY address A.B.C.D")],
        "Pre-shared key for a peer"
    ),
    spec!(
        NoIsakmpKey,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("isakmp"), K("key"), Rest("[0] KEY address A.B.C.D")],
        "Delete a pre-shared key"
    ),
    spec!(
        TransformSet,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("ipsec"), K("transform-set"), Arg("WORD"), Rest("TRANSFORM [TRANSFORM]")],
        "Define how protected traffic is wrapped"
    ),
    spec!(
        NoTransformSet,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("ipsec"), K("transform-set"), Arg("WORD")],
        "Delete a transform set"
    ),
    spec!(TransformMode, Modes::TRANSFORM, Modes::ROUTER, [K("mode"), Arg("{tunnel|transport}")], "Protect whole packets or only their payload"),
    spec!(
        CryptoMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("map"), Arg("WORD"), Arg("<1-65535>"), K("ipsec-isakmp")],
        "Define or edit a crypto map entry"
    ),
    spec!(
        NoCryptoMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("map"), Arg("WORD"), Rest("[<1-65535>]")],
        "Delete one crypto map entry"
    ),
    spec!(NoCryptoMap, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("map"), Arg("WORD")], "Delete a whole crypto map"),
    spec!(CryptoSetPeer, Modes::CRYPTO_MAP, Modes::ROUTER, [K("set"), K("peer"), Arg("A.B.C.D")], "The far end of the IPsec tunnel"),
    spec!(NoCryptoSetPeer, Modes::CRYPTO_MAP, Modes::ROUTER, [K("no"), K("set"), K("peer")], "Clear the peer"),
    spec!(NoCryptoSetPeer, Modes::CRYPTO_MAP, Modes::ROUTER, [K("no"), K("set"), K("peer"), Arg("A.B.C.D")], "Clear the peer"),
    spec!(CryptoSetTransformSet, MAP_OR_PROFILE, Modes::ROUTER, [K("set"), K("transform-set"), Arg("WORD")], "The transform set to use"),
    spec!(NoCryptoSetTransformSet, MAP_OR_PROFILE, Modes::ROUTER, [K("no"), K("set"), K("transform-set")], "Clear the transform set"),
    spec!(
        IpsecSaLifetime,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("ipsec"), K("security-association"), K("lifetime"), Arg("{seconds|kilobytes}"), Arg("<N>")],
        "How long IPsec keys last before they are renewed"
    ),
    spec!(
        NoIpsecSaLifetime,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("ipsec"), K("security-association"), K("lifetime"), Arg("{seconds|kilobytes}")],
        "Back to the default IPsec key lifetime"
    ),
    spec!(
        CryptoSetSaLifetime,
        MAP_OR_PROFILE,
        Modes::ROUTER,
        [K("set"), K("security-association"), K("lifetime"), Arg("{seconds|kilobytes}"), Arg("<N>")],
        "This entry's key lifetime"
    ),
    spec!(
        NoCryptoSetSaLifetime,
        MAP_OR_PROFILE,
        Modes::ROUTER,
        [K("no"), K("set"), K("security-association"), K("lifetime"), Arg("{seconds|kilobytes}")],
        "Use the global key lifetime"
    ),
    spec!(
        CryptoSetPfs,
        MAP_OR_PROFILE,
        Modes::ROUTER,
        [K("set"), K("pfs"), Arg("{group2|group5|group14|group15|group16|group19|group20|group24}")],
        "Run a fresh Diffie-Hellman exchange for every new set of IPsec keys"
    ),
    spec!(NoCryptoSetPfs, MAP_OR_PROFILE, Modes::ROUTER, [K("no"), K("set"), K("pfs")], "Derive IPsec keys from the IKE keys alone"),
    spec!(CryptoMatchAddress, Modes::CRYPTO_MAP, Modes::ROUTER, [K("match"), K("address"), Arg("ACL")], "The access list choosing what to protect"),
    spec!(NoCryptoMatchAddress, Modes::CRYPTO_MAP, Modes::ROUTER, [K("no"), K("match"), K("address")], "Protect nothing"),
    spec!(CryptoMapIf, Modes::IF.or(Modes::SUBIF), Modes::ROUTER, [K("crypto"), K("map"), Arg("WORD")], "Protect traffic leaving this interface"),
    spec!(NoCryptoMapIf, Modes::IF.or(Modes::SUBIF), Modes::ROUTER, [K("no"), K("crypto"), K("map")], "Stop protecting traffic here"),
    spec!(NoCryptoMapIf, Modes::IF.or(Modes::SUBIF), Modes::ROUTER, [K("no"), K("crypto"), K("map"), Arg("WORD")], "Stop protecting traffic here"),
    spec!(
        IpLocalPool,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("local"), K("pool"), Arg("WORD"), Arg("FIRST"), Arg("LAST")],
        "Addresses for remote-access VPN clients"
    ),
    spec!(NoIpLocalPool, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ip"), K("local"), K("pool"), Arg("WORD")], "Delete a local address pool"),
    spec!(ShowIpLocalPool, EXECS, Modes::ROUTER, [K("show"), K("ip"), K("local"), K("pool")], "Local address pools and who holds what"),
    spec!(
        ClientGroup,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("isakmp"), K("client"), K("configuration"), K("group"), Arg("WORD")],
        "Define or edit a remote-access client group"
    ),
    spec!(
        NoClientGroup,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("isakmp"), K("client"), K("configuration"), K("group"), Arg("WORD")],
        "Delete a client group"
    ),
    spec!(ClientGroupKey, Modes::CLIENT_GROUP, Modes::ROUTER, [K("key"), Arg("KEY")], "The group's pre-shared key"),
    spec!(ClientGroupPool, Modes::CLIENT_GROUP, Modes::ROUTER, [K("pool"), Arg("WORD")], "The local pool the clients' addresses come from"),
    spec!(
        ClientGroupAcl,
        Modes::CLIENT_GROUP,
        Modes::ROUTER,
        [K("acl"), Arg("WORD")],
        "The split-tunnel access list: only these networks use the tunnel"
    ),
    spec!(ClientGroupDns, Modes::CLIENT_GROUP, Modes::ROUTER, [K("dns"), Arg("A.B.C.D")], "The name server pushed to the clients"),
    spec!(ClientGroupDomain, Modes::CLIENT_GROUP, Modes::ROUTER, [K("domain"), Arg("WORD")], "The DNS domain pushed to the clients"),
    spec!(NoClientGroupAcl, Modes::CLIENT_GROUP, Modes::ROUTER, [K("no"), K("acl")], "Send everything through the tunnel again"),
    spec!(NoClientGroupDns, Modes::CLIENT_GROUP, Modes::ROUTER, [K("no"), K("dns")], "Push no name server"),
    spec!(NoClientGroupDomain, Modes::CLIENT_GROUP, Modes::ROUTER, [K("no"), K("domain")], "Push no DNS domain"),
    spec!(
        CryptoDynamicMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("dynamic-map"), Arg("WORD"), Arg("<1-65535>")],
        "Define or edit a dynamic map entry"
    ),
    spec!(
        NoCryptoDynamicMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("dynamic-map"), Arg("WORD"), Rest("[<1-65535>]")],
        "Delete a dynamic map (or one entry)"
    ),
    spec!(NoCryptoDynamicMap, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("dynamic-map"), Arg("WORD")], "Delete a whole dynamic map"),
    spec!(
        CryptoReverseRoute,
        Modes::CRYPTO_MAP,
        Modes::ROUTER,
        [K("reverse-route")],
        "Install routes to the clients or the protected networks while the session is up"
    ),
    spec!(NoCryptoReverseRoute, Modes::CRYPTO_MAP, Modes::ROUTER, [K("no"), K("reverse-route")], "Stop installing routes for the sessions"),
    spec!(
        CryptoMapDynamic,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("map"), Arg("WORD"), Arg("<1-65535>"), K("ipsec-isakmp"), K("dynamic"), Arg("WORD")],
        "Let remote-access clients use a dynamic map"
    ),
    spec!(
        CryptoMapClientAuth,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("map"), Arg("WORD"), K("client"), K("authentication"), K("list"), Arg("WORD")],
        "The AAA list that checks a client's user name"
    ),
    spec!(
        CryptoMapIsakmpAuthz,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("map"), Arg("WORD"), K("isakmp"), K("authorization"), K("list"), Arg("WORD")],
        "The AAA list that hands a group's settings out"
    ),
    spec!(
        CryptoMapClientAddress,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("map"), Arg("WORD"), K("client"), K("configuration"), K("address"), Arg("{respond|initiate}")],
        "Who starts the exchange of the client's address"
    ),
    spec!(
        AaaLoginList,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("aaa"), K("authentication"), K("login"), Arg("WORD"), K("local")],
        "A named list that checks users with the local user names"
    ),
    spec!(
        AaaAuthzNetwork,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("aaa"), K("authorization"), K("network"), Arg("WORD"), K("local")],
        "A named list that hands network settings out locally"
    ),
    spec!(ShowCryptoIsakmpSa, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("isakmp"), K("sa")], "IKE peers and their state"),
    spec!(ShowCryptoIsakmpPolicy, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("isakmp"), K("policy")], "IKE policies"),
    spec!(ShowCryptoIpsecSa, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("ipsec"), K("sa")], "IPsec associations and packet counts"),
    spec!(
        IpsecProfile,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("ipsec"), K("profile"), Arg("WORD")],
        "Define or edit the IPsec settings of a protected tunnel"
    ),
    spec!(NoIpsecProfile, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("ipsec"), K("profile"), Arg("WORD")], "Delete an IPsec profile"),
    spec!(
        TunnelProtection,
        Modes::TUNNEL,
        Modes::ROUTER,
        [K("tunnel"), K("protection"), K("ipsec"), K("profile"), Arg("WORD")],
        "Protect this tunnel's packets with an IPsec profile"
    ),
    spec!(
        TunnelProtectionShared,
        Modes::TUNNEL,
        Modes::ROUTER,
        [K("tunnel"), K("protection"), K("ipsec"), K("profile"), Arg("WORD"), K("shared")],
        "Protect this tunnel's packets with an IPsec profile that tunnels from the same source share"
    ),
    spec!(
        NoTunnelProtection,
        Modes::TUNNEL,
        Modes::ROUTER,
        [K("no"), K("tunnel"), K("protection"), K("ipsec"), K("profile")],
        "Send this tunnel's packets unprotected"
    ),
    spec!(
        NoTunnelProtection,
        Modes::TUNNEL,
        Modes::ROUTER,
        [K("no"), K("tunnel"), K("protection"), K("ipsec"), K("profile"), Arg("WORD")],
        "Send this tunnel's packets unprotected"
    ),
    spec!(
        ShowCryptoIpsecProfile,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("crypto"), K("ipsec"), K("profile")],
        "IPsec profiles and the tunnels they protect"
    ),
    spec!(CryptoKeyring, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("keyring"), Arg("NAME")], "Define or edit a keyring of IKEv1 pre-shared keys"),
    spec!(NoCryptoKeyring, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("keyring"), Arg("NAME")], "Delete a keyring"),
    spec!(
        KeyringKey,
        Modes::KEYRING,
        Modes::ROUTER,
        [K("pre-shared-key"), K("address"), Rest("A.B.C.D [MASK] key KEY")],
        "Pre-shared key for the peers in an address range"
    ),
    spec!(
        NoKeyringKey,
        Modes::KEYRING,
        Modes::ROUTER,
        [K("no"), K("pre-shared-key"), K("address"), Rest("A.B.C.D [MASK]")],
        "Delete the key of an address range"
    ),
    spec!(
        IsakmpProfileEnter,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("isakmp"), K("profile"), Arg("NAME")],
        "Define or edit an ISAKMP profile"
    ),
    spec!(NoIsakmpProfile, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("isakmp"), K("profile"), Arg("NAME")], "Delete an ISAKMP profile"),
    spec!(IsakmpProfileKeyring, Modes::ISAKMP_PROFILE, Modes::ROUTER, [K("keyring"), Arg("NAME")], "The keyring that holds the peers' keys"),
    spec!(NoIsakmpProfileKeyring, Modes::ISAKMP_PROFILE, Modes::ROUTER, [K("no"), K("keyring")], "Use no keyring"),
    spec!(
        IsakmpProfileMatch,
        Modes::ISAKMP_PROFILE,
        Modes::ROUTER,
        [K("match"), K("identity"), K("address"), Rest("A.B.C.D [MASK]")],
        "Peers this profile accepts"
    ),
    spec!(
        NoIsakmpProfileMatch,
        Modes::ISAKMP_PROFILE,
        Modes::ROUTER,
        [K("no"), K("match"), K("identity"), K("address"), Rest("A.B.C.D [MASK]")],
        "Stop accepting an address range"
    ),
    spec!(
        CryptoSetIsakmpProfile,
        MAP_OR_PROFILE,
        Modes::ROUTER,
        [K("set"), K("isakmp-profile"), Arg("NAME")],
        "Take the peer's key from an ISAKMP profile"
    ),
    spec!(NoCryptoSetIsakmpProfile, MAP_OR_PROFILE, Modes::ROUTER, [K("no"), K("set"), K("isakmp-profile")], "Back to the global keys"),
    spec!(ShowCryptoIsakmpProfile, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("isakmp"), K("profile")], "ISAKMP profiles and their keyrings"),
    // ---- QoS ----
    spec!(ClassMap, Modes::CONFIG, Modes::BOTH, [K("class-map"), Rest("[match-all|match-any] NAME")], "Define or edit a traffic class"),
    spec!(NoClassMap, Modes::CONFIG, Modes::BOTH, [K("no"), K("class-map"), Rest("[match-all|match-any] NAME")], "Delete a traffic class"),
    spec!(PolicyMap, Modes::CONFIG, Modes::BOTH, [K("policy-map"), Arg("NAME")], "Define or edit what happens to each class"),
    spec!(NoPolicyMap, Modes::CONFIG, Modes::BOTH, [K("no"), K("policy-map"), Arg("NAME")], "Delete a policy map"),
    spec!(QosMatchDscp, Modes::CLASS_MAP, Modes::BOTH, [K("match"), K("dscp"), Rest("DSCP [DSCP...]")], "Packets carrying one of these DSCPs"),
    spec!(
        QosMatchDscp,
        Modes::CLASS_MAP,
        Modes::BOTH,
        [K("match"), K("ip"), K("dscp"), Rest("DSCP [DSCP...]")],
        "Packets carrying one of these DSCPs"
    ),
    spec!(
        QosMatchPrecedence,
        Modes::CLASS_MAP,
        Modes::BOTH,
        [K("match"), K("ip"), K("precedence"), Rest("<0-7> [<0-7>...]")],
        "Packets with one of these IP precedences"
    ),
    spec!(
        QosMatchPrecedence,
        Modes::CLASS_MAP,
        Modes::BOTH,
        [K("match"), K("precedence"), Rest("<0-7> [<0-7>...]")],
        "Packets with one of these IP precedences"
    ),
    spec!(
        QosMatchAccessGroup,
        Modes::CLASS_MAP,
        Modes::BOTH,
        [K("match"), K("access-group"), Arg("<1-2699>")],
        "Packets a numbered access list permits"
    ),
    spec!(
        QosMatchAccessGroupName,
        Modes::CLASS_MAP,
        Modes::BOTH,
        [K("match"), K("access-group"), K("name"), Arg("NAME")],
        "Packets a named access list permits"
    ),
    spec!(
        QosMatchProtocol,
        Modes::CLASS_MAP,
        Modes::BOTH,
        [K("match"), K("protocol"), Arg("{icmp|tcp|udp|http|https|dns|telnet|ssh|ftp|smtp|pop3|snmp|tftp|ntp}")],
        "Packets of a protocol (applications by their well-known port)"
    ),
    spec!(QosMatchAny, Modes::CLASS_MAP, Modes::BOTH, [K("match"), K("any")], "Every packet"),
    spec!(NoQosMatch, Modes::CLASS_MAP, Modes::BOTH, [K("no"), K("match"), Rest("CRITERION")], "Remove a match line"),
    spec!(
        PolicyClass,
        Modes::POLICY_MAP.or(Modes::POLICY_CLASS),
        Modes::BOTH,
        [K("class"), Arg("{NAME|class-default}")],
        "Set what happens to a class"
    ),
    spec!(
        NoPolicyClass,
        Modes::POLICY_MAP.or(Modes::POLICY_CLASS),
        Modes::BOTH,
        [K("no"), K("class"), Arg("{NAME|class-default}")],
        "Remove a class from the policy"
    ),
    spec!(QosSetDscp, Modes::POLICY_CLASS, Modes::BOTH, [K("set"), K("dscp"), Arg("DSCP")], "Mark the class's packets with a DSCP"),
    spec!(QosSetDscp, Modes::POLICY_CLASS, Modes::BOTH, [K("set"), K("ip"), K("dscp"), Arg("DSCP")], "Mark the class's packets with a DSCP"),
    spec!(
        QosSetPrecedence,
        Modes::POLICY_CLASS,
        Modes::BOTH,
        [K("set"), K("ip"), K("precedence"), Arg("<0-7>")],
        "Mark the class's packets with an IP precedence"
    ),
    spec!(
        QosSetPrecedence,
        Modes::POLICY_CLASS,
        Modes::BOTH,
        [K("set"), K("precedence"), Arg("<0-7>")],
        "Mark the class's packets with an IP precedence"
    ),
    spec!(NoQosSet, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("set"), Rest("{dscp|ip precedence} ...")], "Stop marking"),
    spec!(QosPriority, Modes::POLICY_CLASS, Modes::BOTH, [K("priority"), Arg("<8-10000000> kbit/s")], "Strict-priority queue for the class"),
    spec!(
        QosPriorityPercent,
        Modes::POLICY_CLASS,
        Modes::BOTH,
        [K("priority"), K("percent"), Arg("<1-100>")],
        "Strict-priority queue, share of the link"
    ),
    spec!(NoQosPriority, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("priority")], "Remove the priority queue"),
    spec!(NoQosPriority, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("priority"), Rest("...")], "Remove the priority queue"),
    spec!(QosBandwidth, Modes::POLICY_CLASS, Modes::BOTH, [K("bandwidth"), Arg("<8-10000000> kbit/s")], "Guaranteed bandwidth for the class"),
    spec!(QosBandwidthPercent, Modes::POLICY_CLASS, Modes::BOTH, [K("bandwidth"), K("percent"), Arg("<1-100>")], "Guaranteed share of the link"),
    spec!(NoQosBandwidth, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("bandwidth")], "Remove the bandwidth guarantee"),
    spec!(NoQosBandwidth, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("bandwidth"), Rest("...")], "Remove the bandwidth guarantee"),
    spec!(
        QosPolice,
        Modes::POLICY_CLASS,
        Modes::BOTH,
        [K("police"), Rest("BPS [BURST] [conform-action ACTION] [exceed-action ACTION]")],
        "Limit the class to a rate (token bucket)"
    ),
    spec!(NoQosPolice, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("police")], "Stop policing"),
    spec!(NoQosPolice, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("police"), Rest("...")], "Stop policing"),
    spec!(QosShape, Modes::POLICY_CLASS, Modes::BOTH, [K("shape"), K("average"), Arg("BPS")], "Shape the class to an average rate"),
    spec!(NoQosShape, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("shape")], "Stop shaping"),
    spec!(NoQosShape, Modes::POLICY_CLASS, Modes::BOTH, [K("no"), K("shape"), Rest("...")], "Stop shaping"),
    spec!(ServicePolicy, QOS_IFS, Modes::BOTH, [K("service-policy"), Arg("{input|output}"), Arg("NAME")], "Apply a policy map to this interface"),
    spec!(NoServicePolicy, QOS_IFS, Modes::BOTH, [K("no"), K("service-policy"), Arg("{input|output}")], "Remove a service policy"),
    spec!(NoServicePolicy, QOS_IFS, Modes::BOTH, [K("no"), K("service-policy"), Arg("{input|output}"), Arg("NAME")], "Remove a service policy"),
    spec!(ShowClassMap, EXECS, Modes::BOTH, [K("show"), K("class-map")], "Traffic classes"),
    spec!(ShowClassMap, EXECS, Modes::BOTH, [K("show"), K("class-map"), Arg("NAME")], "One traffic class"),
    spec!(ShowPolicyMap, EXECS, Modes::BOTH, [K("show"), K("policy-map")], "Policy maps"),
    spec!(ShowPolicyMap, EXECS, Modes::BOTH, [K("show"), K("policy-map"), Arg("NAME")], "One policy map"),
    spec!(ShowPolicyMapInterface, EXECS, Modes::BOTH, [K("show"), K("policy-map"), K("interface")], "Service policies and their counters"),
    spec!(
        ShowPolicyMapInterface,
        EXECS,
        Modes::BOTH,
        [K("show"), K("policy-map"), K("interface"), Rest("<interface>")],
        "One interface's service policies and counters"
    ),
    spec!(ShowCryptoMap, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("map")], "Crypto maps and where they apply"),
    spec!(ShowCryptoSession, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("session")], "Every VPN session this router holds"),
    spec!(
        WlanAdd,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("wlan"), Arg("<1-16>"), Arg("SSID"), Rest("{open | psk PASSPHRASE | enterprise} [vlan V] [central]")],
        "A WLAN this controller offers through its access points"
    ),
    spec!(NoWlan, Modes::CONFIG, Modes::SWITCH, [K("no"), K("wlan"), Arg("<1-16>")], "Stop offering a WLAN"),
    spec!(
        CapwapController,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("capwap"), K("controller"), Arg("A.B.C.D")],
        "The wireless LAN controller this access point joins"
    ),
    spec!(NoCapwapController, Modes::CONFIG, Modes::SWITCH, [K("no"), K("capwap"), K("controller")], "Join a controller in this subnet"),
    spec!(ShowWlan, EXECS, Modes::SWITCH, [K("show"), K("wlan")], "WLANs and the hosts on them"),
    spec!(ShowCapwap, EXECS, Modes::SWITCH, [K("show"), K("capwap")], "Access points joined to this controller, or this AP's controller"),
    spec!(
        CellularPool,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("cellular"), K("pool"), Arg("NETWORK"), Arg("MASK")],
        "The network mobile devices' addresses come from (this server's own interface in it is their gateway)"
    ),
    spec!(NoCellularPool, Modes::CONFIG, Modes::ROUTER, [K("no"), K("cellular"), K("pool")], "Stop admitting mobile devices"),
    spec!(CellularApn, Modes::CONFIG, Modes::ROUTER, [K("cellular"), K("apn"), Arg("NAME")], "Admit only devices asking for this access point name"),
    spec!(NoCellularApn, Modes::CONFIG, Modes::ROUTER, [K("no"), K("cellular"), K("apn")], "Admit any access point name"),
    spec!(
        CellularPlan,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("cellular"), K("data-plan"), Arg("{on|off}")],
        "Switch the data plan on or off for every device"
    ),
    spec!(ShowCellular, EXECS, Modes::ROUTER, [K("show"), K("cellular")], "The cellular service: pool, APN, plan and the devices admitted"),
    spec!(ClearCryptoSa, Modes::EXEC, Modes::ROUTER, [K("clear"), K("crypto"), K("sa")], "Forget IPsec associations and counters"),
    spec!(EncapSerial, Modes::IF, Modes::ROUTER, [K("encapsulation"), Arg("{hdlc|ppp}")], "Framing on a serial link"),
    spec!(ClockRate, Modes::IF, Modes::ROUTER, [K("clock"), K("rate"), Arg("<1200-2000000>")], "Clock a serial link from its DCE end"),
    spec!(NoClockRate, Modes::IF, Modes::ROUTER, [K("no"), K("clock"), K("rate")], "Remove the clock rate"),
    spec!(ShowControllers, EXECS, Modes::BOTH, [K("show"), K("controllers"), Rest("<interface>")], "Cable type at an interface (DCE or DTE)"),
    spec!(ShowClock, EXECS, Modes::BOTH, [K("show"), K("clock")], "The device's date and time"),
    spec!(ShowClock, EXECS, Modes::BOTH, [K("show"), K("clock"), K("detail")], "The date and time, where it came from and the uptime"),
    spec!(ClockSet, Modes::EXEC, Modes::BOTH, [K("clock"), K("set"), Rest("hh:mm:ss <day> <month> <year>")], "Set the date and time"),
    spec!(ShowFlash, EXECS, Modes::BOTH, [K("show"), K("flash:")], "Files in flash memory"),
    spec!(ShowFlash, EXECS, Modes::BOTH, [K("show"), K("flash")], "Files in flash memory"),
    spec!(ShowFlash, Modes::EXEC, Modes::BOTH, [K("dir"), K("flash:")], "Files in flash memory"),
    spec!(ShowUsb, EXECS, Modes::BOTH, [K("show"), K("usb")], "The USB port and what is plugged into it"),
    spec!(DirUsb, Modes::EXEC, Modes::BOTH, [K("dir"), K("usbflash0:")], "Files on the USB stick"),
    spec!(
        ServiceTimestamps,
        Modes::CONFIG,
        Modes::BOTH,
        [K("service"), K("timestamps"), Arg("{log|debug}"), K("datetime")],
        "Stamp messages with date and time"
    ),
    spec!(
        ServiceTimestamps,
        Modes::CONFIG,
        Modes::BOTH,
        [K("service"), K("timestamps"), Arg("{log|debug}"), K("datetime"), Rest("[msec]")],
        "Stamp messages with date and time (msec: and milliseconds)"
    ),
    spec!(
        NoServiceTimestamps,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("service"), K("timestamps"), Arg("{log|debug}")],
        "Back to the time of day only"
    ),
    spec!(
        LoggingTrap,
        Modes::CONFIG,
        Modes::BOTH,
        [K("logging"), K("trap"), Arg("<0-7>|LEVEL")],
        "The most detailed severity sent to syslog servers"
    ),
    spec!(NoLoggingTrap, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("trap")], "Syslog servers get informational and above"),
    spec!(
        LoggingConsole,
        Modes::CONFIG,
        Modes::BOTH,
        [K("logging"), K("console"), Arg("<0-7>|LEVEL")],
        "The most detailed severity shown on the console"
    ),
    spec!(NoLoggingConsole, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("console")], "The console shows every severity"),
    spec!(
        LoggingMonitor,
        Modes::CONFIG,
        Modes::BOTH,
        [K("logging"), K("monitor"), Arg("<0-7>|LEVEL")],
        "The most detailed severity shown in terminal-monitor sessions"
    ),
    spec!(NoLoggingMonitor, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("monitor")], "Monitor sessions show every severity"),
    spec!(NoLoggingBuffered, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("buffered")], "The logging buffer keeps every severity again"),
    spec!(NtpMaster, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("master")], "Serve NTP from this device's own clock"),
    spec!(NtpMaster, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("master"), Arg("<1-15>")], "Serve NTP from this device's own clock, at this stratum"),
    spec!(NoNtpMaster, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("master")], "Stop serving NTP"),
    spec!(NtpAuthenticate, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("authenticate")], "Only take the time from servers that sign with a trusted key"),
    spec!(NoNtpAuthenticate, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("authenticate")], "Take unsigned NTP time"),
    spec!(
        NtpAuthKey,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ntp"), K("authentication-key"), Arg("<1-4294967295>"), K("md5"), Arg("KEY")],
        "Define an NTP key"
    ),
    spec!(NoNtpAuthKey, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("authentication-key"), Arg("<1-4294967295>")], "Delete an NTP key"),
    spec!(NtpTrustedKey, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("trusted-key"), Arg("<1-4294967295>")], "Trust time signed with this key"),
    spec!(NoNtpTrustedKey, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("trusted-key"), Arg("<1-4294967295>")], "Stop trusting a key"),
    spec!(
        NtpServerKey,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ntp"), K("server"), Arg("A.B.C.D"), K("key"), Arg("<1-4294967295>")],
        "Take the time from an NTP server that signs with this key"
    ),
    spec!(NtpUpdateCalendar, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("update-calendar")], "Let NTP set the hardware calendar too"),
    spec!(NoNtpUpdateCalendar, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("update-calendar")], "Leave the hardware calendar alone"),
    spec!(
        ShowIpNatStatistics,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("nat"), K("statistics")],
        "NAT translations counted, and where NAT applies"
    ),
    spec!(ShowFileSystems, EXECS, Modes::BOTH, [K("show"), K("file"), K("systems")], "Flash, NVRAM and network file systems"),
    spec!(ShowFlash, Modes::EXEC, Modes::BOTH, [K("dir")], "Files in flash memory"),
    spec!(BootSystem, Modes::CONFIG, Modes::BOTH, [K("boot"), K("system"), Arg("flash:NAME")], "The image to start from"),
    spec!(NoBootSystem, Modes::CONFIG, Modes::BOTH, [K("no"), K("boot"), K("system")], "Start from the factory image"),
    spec!(NoBootSystem, Modes::CONFIG, Modes::BOTH, [K("no"), K("boot"), K("system"), Arg("flash:NAME")], "Forget one boot image"),
    spec!(
        ConfigRegister,
        Modes::CONFIG,
        Modes::BOTH,
        [K("config-register"), Arg("0x0-0xFFFF")],
        "How the device starts (0x2142 skips the startup-config)"
    ),
    spec!(
        CopyStartRun,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("startup-config"), K("running-config")],
        "Merge the saved configuration into the running one"
    ),
    spec!(
        CopyFlashTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("flash:"), K("tftp:"), Rest("<file> <address> [name on the server]")],
        "Back up a flash file to a TFTP server"
    ),
    spec!(
        CopyTftpFlash,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("tftp:"), K("flash:"), Rest("<address> <file> [name in flash]")],
        "Copy a file from a TFTP server into flash"
    ),
    spec!(
        CopyRunFlash,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("running-config"), K("flash:"), Arg("NAME")],
        "Keep the running configuration as a file in flash"
    ),
    spec!(
        CopyStartFlash,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("startup-config"), K("flash:"), Arg("NAME")],
        "Keep the startup configuration as a file in flash"
    ),
    spec!(
        CopyFlashRun,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("flash:"), K("running-config"), Arg("NAME")],
        "Merge a configuration file from flash into the running one"
    ),
    spec!(
        CopyFlashStart,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("flash:"), K("startup-config"), Arg("NAME")],
        "Make a configuration file in flash the startup configuration"
    ),
    spec!(
        CopyFlashFtp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("flash:"), K("ftp:"), Rest("<file> <address> [name on the server]")],
        "Back up a flash file to an FTP server"
    ),
    spec!(
        CopyFtpFlash,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("ftp:"), K("flash:"), Rest("<address> <file> [name in flash]")],
        "Copy a file from an FTP server into flash"
    ),
    spec!(
        CopyFlashUsb,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("flash:"), K("usbflash0:"), Rest("<file> [name on the stick]")],
        "Copy a flash file onto the USB stick"
    ),
    spec!(
        CopyUsbFlash,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("usbflash0:"), K("flash:"), Rest("<file> [name in flash]")],
        "Copy a file of the USB stick into flash"
    ),
    spec!(
        CopyHttpRun,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("http:"), K("running-config"), Rest("<address> <path>")],
        "Merge a configuration fetched from a web server"
    ),
    spec!(
        CopyHttpStart,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("http:"), K("startup-config"), Rest("<address> <path>")],
        "Make a page of a web server the startup configuration"
    ),
    spec!(
        CopyHttpFlash,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("http:"), K("flash:"), Rest("<address> <path> [name in flash]")],
        "Fetch a page of a web server into flash"
    ),
    spec!(ShowUsers, EXECS, Modes::BOTH, [K("show"), K("users")], "Who is logged in, and where"),
    spec!(
        TerminalLength,
        EXECS,
        Modes::BOTH,
        [K("terminal"), Rest("length N | width N | monitor")],
        "Terminal settings (output here is never paged)"
    ),
    spec!(NoTerminalMonitor, EXECS, Modes::BOTH, [K("no"), K("terminal"), K("monitor")], "Stop copying log messages to this session"),
    spec!(CdpRun, Modes::CONFIG, Modes::BOTH, [K("cdp"), K("run")], "Discover neighbouring routers and switches"),
    spec!(NoCdpRun, Modes::CONFIG, Modes::BOTH, [K("no"), K("cdp"), K("run")], "Stop neighbour discovery on this device"),
    spec!(CdpEnable, Modes::IF, Modes::BOTH, [K("cdp"), K("enable")], "Discover neighbours on this port"),
    spec!(NoCdpEnable, Modes::IF, Modes::BOTH, [K("no"), K("cdp"), K("enable")], "Stop neighbour discovery on this port"),
    spec!(ShowCdp, EXECS, Modes::BOTH, [K("show"), K("cdp")], "Neighbour discovery settings"),
    spec!(ShowCdpNeighbors, EXECS, Modes::BOTH, [K("show"), K("cdp"), K("neighbors")], "Neighbouring routers and switches"),
    spec!(ShowCdpNeighborsDetail, EXECS, Modes::BOTH, [K("show"), K("cdp"), K("neighbors"), K("detail")], "Neighbours with their addresses"),
    spec!(ShowCdpNeighborsDetail, EXECS, Modes::BOTH, [K("show"), K("cdp"), K("entry"), K("*")], "Neighbours with their addresses"),
    spec!(LldpRun, Modes::CONFIG, Modes::BOTH, [K("lldp"), K("run")], "Send and hear LLDP advertisements (IEEE 802.1AB)"),
    spec!(NoLldpRun, Modes::CONFIG, Modes::BOTH, [K("no"), K("lldp"), K("run")], "Stop LLDP on this device"),
    spec!(LldpTransmit, Modes::IF, Modes::BOTH, [K("lldp"), K("transmit")], "Send LLDP advertisements on this port"),
    spec!(NoLldpTransmit, Modes::IF, Modes::BOTH, [K("no"), K("lldp"), K("transmit")], "Stop sending LLDP on this port"),
    spec!(LldpReceive, Modes::IF, Modes::BOTH, [K("lldp"), K("receive")], "Hear LLDP advertisements on this port"),
    spec!(NoLldpReceive, Modes::IF, Modes::BOTH, [K("no"), K("lldp"), K("receive")], "Ignore LLDP advertisements on this port"),
    spec!(ShowLldp, EXECS, Modes::BOTH, [K("show"), K("lldp")], "LLDP settings"),
    spec!(ShowLldpNeighbors, EXECS, Modes::BOTH, [K("show"), K("lldp"), K("neighbors")], "Neighbours heard through LLDP"),
    spec!(
        ShowLldpNeighborsDetail,
        EXECS,
        Modes::BOTH,
        [K("show"), K("lldp"), K("neighbors"), K("detail")],
        "LLDP neighbours with everything they advertise"
    ),
    spec!(ShowLldpNeighborsDetail, EXECS, Modes::BOTH, [K("show"), K("lldp"), K("entry"), K("*")], "LLDP neighbours with everything they advertise"),
    spec!(ShowProcesses, EXECS, Modes::BOTH, [K("show"), K("processes")], "What the device is busy with"),
    spec!(ShowProcesses, EXECS, Modes::BOTH, [K("show"), K("processes"), K("cpu")], "What the device is busy with"),
    spec!(ShowProcesses, EXECS, Modes::BOTH, [K("show"), K("processes"), K("cpu"), K("sorted")], "Tasks ordered by run time"),
    spec!(ShowProcesses, EXECS, Modes::BOTH, [K("show"), K("processes"), K("cpu"), K("history")], "Processor use over time"),
    spec!(ShowProcesses, EXECS, Modes::BOTH, [K("show"), K("processes"), K("memory")], "Memory held by each task"),
    spec!(ShowMemory, EXECS, Modes::BOTH, [K("show"), K("memory")], "Memory in use"),
    spec!(ShowMemory, EXECS, Modes::BOTH, [K("show"), K("memory"), K("statistics")], "Memory in use"),
    spec!(ShowIpInterface, EXECS, Modes::BOTH, [K("show"), K("ip"), K("interface")], "Layer-3 settings of every interface"),
    spec!(ShowIpInterface, EXECS, Modes::BOTH, [K("show"), K("ip"), K("interface"), Rest("<interface>")], "Layer-3 settings of an interface"),
    spec!(
        ShowIntTransceiver,
        EXECS,
        Modes::SWITCH.or(Modes::CARD),
        [K("show"), K("interfaces"), K("transceiver")],
        "Transceiver, loss budget and margin of each fiber port"
    ),
    spec!(ShowIntStatus, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("interfaces"), K("status")], "Port state, VLAN and speed"),
    spec!(
        ShowRunInterface,
        Modes::EXEC,
        Modes::BOTH,
        [K("show"), K("running-config"), K("interface"), Rest("<interface>")],
        "One interface's configuration"
    ),
    spec!(ShowLogging, EXECS, BOTH_FW, [K("show"), K("logging")], "The logging buffer"),
    spec!(ClearLogging, Modes::EXEC, BOTH_FW, [K("clear"), K("logging")], "Empty the logging buffer"),
    spec!(
        LoggingBuffered,
        Modes::CONFIG,
        Modes::BOTH,
        [K("logging"), K("buffered"), Rest("[size] [level]")],
        "Keep messages in the logging buffer, up to a severity"
    ),
    spec!(LoggingBuffered, Modes::CONFIG, Modes::BOTH, [K("logging"), K("buffered")], "Keep every severity in the logging buffer"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("icmp")], "Report echo requests and replies this device receives"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("rip")], "Report the RIP updates this router hears"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("rip"), K("events")], "Report the routes RIP learns, refreshes and drops"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("packet")], "Report each packet this device routes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("packet"), Arg("ACL")], "Report the routed packets an access list permits"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("nat")], "Report new NAT translations"),
    spec!(
        DebugTopic,
        Modes::EXEC,
        Modes::BOTH,
        [K("debug"), K("ip"), K("nat"), K("detailed")],
        "Report NAT translations with their ports and tables"
    ),
    spec!(
        DebugTopic,
        Modes::EXEC,
        Modes::BOTH,
        [K("debug"), K("ip"), K("dhcp"), K("server"), K("events")],
        "Report the addresses this DHCP server hands out"
    ),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("eigrp"), K("packets")], "Report the EIGRP packets this router hears"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("eigrp"), K("fsm")], "Report the EIGRP route computations"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("eigrp"), K("neighbors")], "Report EIGRP neighbours coming and going"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("arp")], "Report the ARP requests and replies this device handles"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("spanning-tree"), K("events")], "Report spanning-tree port role and state changes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("spanning-tree"), K("bpdu")], "Report the BPDUs this device receives"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("spanning-tree"), K("root")], "Report the root bridge changing"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("cdp"), K("packets")], "Report the CDP advertisements this device receives"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("cdp"), K("events")], "Report CDP neighbours added and aged out"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("lldp")], "Report the LLDP advertisements this device receives"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ppp"), K("negotiation")], "Report PPP link and address negotiation"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ppp"), K("authentication")], "Report PPP PAP and CHAP exchanges"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ppp"), K("packet")], "Report every PPP frame"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("pppoe"), K("events")], "Report PPPoE discovery and session changes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("pppoe"), K("packets")], "Report the PPPoE frames this device handles"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("http")], "Report the requests this device's web server handles"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("standby")], "Report HSRP hellos and state changes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("vrrp")], "Report VRRP advertisements and state changes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("routing")], "Report routes being added and removed"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ntp"), K("events")], "Report NTP exchanges and clock changes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ntp"), K("packets")], "Report NTP exchanges and clock changes"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("snmp"), K("packets")], "Report SNMP requests, answers and traps"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("dot1x"), K("events")], "Report 802.1X port authentication"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("dot1x"), K("packets")], "Report 802.1X port authentication"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("ssh")], "Report SSH logins to this device"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("crypto"), K("isakmp")], "Report the IKE exchanges of this device"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("crypto"), K("ipsec")], "Report IPsec SAs coming and going"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("crypto"), K("pki")], "Report certificates checked, requests, grants and revocations"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("policy")], "Report the decisions of policy-based routing"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("pim")], "Report the PIM hellos, joins and registers this router hears"),
    spec!(DebugTopic, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("mpacket")], "Report what this router does with each multicast data packet"),
    spec!(UndebugAll, Modes::EXEC, Modes::BOTH, [K("undebug"), K("all")], "Turn every debug off"),
    spec!(UndebugAll, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("all")], "Turn every debug off"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("icmp")], "Stop reporting echo messages"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("rip")], "Stop reporting RIP updates"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("rip"), K("events")], "Stop reporting RIP route events"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("packet")], "Stop reporting packets"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("packet"), Arg("ACL")], "Stop reporting packets"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("nat")], "Stop reporting NAT"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("nat"), K("detailed")], "Stop reporting detailed NAT"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("dhcp"), K("server"), K("events")], "Stop reporting DHCP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("eigrp"), K("packets")], "Stop reporting EIGRP packets"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("eigrp"), K("fsm")], "Stop reporting EIGRP route computations"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("eigrp"), K("neighbors")], "Stop reporting EIGRP neighbours"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("arp")], "Stop reporting ARP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("spanning-tree"), K("events")], "Stop reporting spanning-tree events"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("spanning-tree"), K("bpdu")], "Stop reporting BPDUs"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("spanning-tree"), K("root")], "Stop reporting root changes"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("cdp"), K("packets")], "Stop reporting CDP packets"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("cdp"), K("events")], "Stop reporting CDP events"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("lldp")], "Stop reporting LLDP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ppp"), K("negotiation")], "Stop reporting PPP negotiation"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ppp"), K("authentication")], "Stop reporting PPP authentication"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ppp"), K("packet")], "Stop reporting PPP frames"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("pppoe"), K("events")], "Stop reporting PPPoE events"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("pppoe"), K("packets")], "Stop reporting PPPoE frames"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("http")], "Stop reporting web requests"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("standby")], "Stop reporting HSRP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("vrrp")], "Stop reporting VRRP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("routing")], "Stop reporting route changes"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ntp"), K("events")], "Stop reporting NTP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ntp"), K("packets")], "Stop reporting NTP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("snmp"), K("packets")], "Stop reporting SNMP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("dot1x"), K("events")], "Stop reporting 802.1X"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("dot1x"), K("packets")], "Stop reporting 802.1X"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("ssh")], "Stop reporting SSH"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("crypto"), K("isakmp")], "Stop reporting ISAKMP"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("crypto"), K("ipsec")], "Stop reporting IPsec"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("crypto"), K("pki")], "Stop reporting PKI"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("policy")], "Stop reporting policy routing"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("pim")], "Stop reporting PIM"),
    spec!(NoDebugTopic, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("mpacket")], "Stop reporting multicast packets"),
    spec!(
        DebugDhcpPacket,
        Modes::EXEC,
        Modes::BOTH,
        [K("debug"), K("ip"), K("dhcp"), K("server"), K("packet")],
        "Report every DHCP message this server receives and sends"
    ),
    spec!(
        NoDebugDhcpPacket,
        Modes::EXEC,
        Modes::BOTH,
        [K("no"), K("debug"), K("ip"), K("dhcp"), K("server"), K("packet")],
        "Stop reporting DHCP messages"
    ),
    spec!(
        DebugIpOspf,
        Modes::EXEC,
        Modes::ROUTER,
        [K("debug"), K("ip"), K("ospf"), Rest("adj|events|hello|lsa-generation|flood|packet|retransmission")],
        "Report OSPF: hellos heard, adjacency states, events, LSAs originated, LSAs flooded, every packet, or packets sent again"
    ),
    spec!(
        NoDebugIpOspf,
        Modes::EXEC,
        Modes::ROUTER,
        [K("no"), K("debug"), K("ip"), K("ospf"), Rest("adj|events|hello|lsa-generation|flood|packet|retransmission")],
        "Stop one kind of OSPF report"
    ),
    spec!(NoDebugIpOspf, Modes::EXEC, Modes::ROUTER, [K("no"), K("debug"), K("ip"), K("ospf")], "Stop every OSPF report"),
    spec!(ShowDebugging, EXECS, Modes::BOTH, [K("show"), K("debugging")], "Which debugs are on"),
    spec!(StandbyIp, IFS, Modes::ROUTER, [K("standby"), Arg("<0-255>"), K("ip"), Arg("A.B.C.D")], "HSRP: the group's virtual gateway address"),
    spec!(StandbyIpGroup0, IFS, Modes::ROUTER, [K("standby"), K("ip"), Arg("A.B.C.D")], "HSRP group 0's virtual gateway address"),
    spec!(StandbyPriority, IFS, Modes::ROUTER, [K("standby"), Arg("<0-255>"), K("priority"), Arg("<0-255>")], "HSRP: higher priority becomes active"),
    spec!(
        StandbyPreempt,
        IFS,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("preempt")],
        "HSRP: take over when this router has the highest priority"
    ),
    spec!(NoStandby, IFS, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>")], "Remove an HSRP group"),
    spec!(StandbyVersion, IFS, Modes::ROUTER, [K("standby"), K("version"), Arg("{1|2}")], "HSRP version on this interface"),
    spec!(NoStandbyVersion, IFS, Modes::ROUTER, [K("no"), K("standby"), K("version")], "Back to HSRP version 1"),
    spec!(
        StandbyTrack,
        IFS,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE")],
        "Lower the priority by 10 while an interface is down"
    ),
    spec!(
        StandbyTrack,
        IFS,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE"), K("decrement"), Arg("<1-255>")],
        "Lower the priority by this much while an interface is down"
    ),
    spec!(
        StandbyTrack,
        IFS,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE"), Arg("<1-255>")],
        "Lower the priority by this much while an interface is down"
    ),
    spec!(NoStandbyTrack, IFS, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE")], "Stop tracking an interface"),
    spec!(StandbyVersion, Modes::SVI, Modes::SWITCH, [K("standby"), K("version"), Arg("{1|2}")], "HSRP version on this interface"),
    spec!(NoStandbyVersion, Modes::SVI, Modes::SWITCH, [K("no"), K("standby"), K("version")], "Back to HSRP version 1"),
    spec!(
        StandbyTrack,
        Modes::SVI,
        Modes::SWITCH,
        [K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE")],
        "Lower the priority by 10 while an interface is down"
    ),
    spec!(
        StandbyTrack,
        Modes::SVI,
        Modes::SWITCH,
        [K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE"), K("decrement"), Arg("<1-255>")],
        "Lower the priority by this much while an interface is down"
    ),
    spec!(
        StandbyTrack,
        Modes::SVI,
        Modes::SWITCH,
        [K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE"), Arg("<1-255>")],
        "Lower the priority by this much while an interface is down"
    ),
    spec!(
        NoStandbyTrack,
        Modes::SVI,
        Modes::SWITCH,
        [K("no"), K("standby"), Arg("<0-255>"), K("track"), Arg("INTERFACE")],
        "Stop tracking an interface"
    ),
    spec!(StandbyIp, Modes::SVI, Modes::SWITCH, [K("standby"), Arg("<0-255>"), K("ip"), Arg("A.B.C.D")], "HSRP: the group's virtual gateway address"),
    spec!(StandbyIpGroup0, Modes::SVI, Modes::SWITCH, [K("standby"), K("ip"), Arg("A.B.C.D")], "HSRP group 0's virtual gateway address"),
    spec!(
        StandbyPriority,
        Modes::SVI,
        Modes::SWITCH,
        [K("standby"), Arg("<0-255>"), K("priority"), Arg("<0-255>")],
        "HSRP: higher priority becomes active"
    ),
    spec!(
        StandbyPreempt,
        Modes::SVI,
        Modes::SWITCH,
        [K("standby"), Arg("<0-255>"), K("preempt")],
        "HSRP: take over when this switch has the highest priority"
    ),
    spec!(NoStandby, Modes::SVI, Modes::SWITCH, [K("no"), K("standby"), Arg("<0-255>")], "Remove an HSRP group"),
    spec!(ShowStandby, EXECS, Modes::BOTH, [K("show"), K("standby")], "HSRP groups and who is active"),
    spec!(ShowStandby, EXECS, Modes::BOTH, [K("show"), K("standby"), K("brief")], "HSRP groups and who is active"),
    spec!(
        PppAuthentication,
        Modes::IF,
        Modes::ROUTER,
        [K("ppp"), K("authentication"), Rest("{chap | pap | chap pap | pap chap}")],
        "Demand authentication from the other end"
    ),
    spec!(NoPppAuthentication, Modes::IF, Modes::ROUTER, [K("no"), K("ppp"), K("authentication")], "Demand no authentication"),
    spec!(
        PppPapSent,
        Modes::IF,
        Modes::ROUTER,
        [K("ppp"), K("pap"), K("sent-username"), Arg("WORD"), K("password"), Arg("WORD")],
        "The name and password this end answers PAP with"
    ),
    spec!(IpOspfCost, IFS, Modes::ROUTER, [K("ip"), K("ospf"), K("cost"), Arg("<1-65535>")], "This interface's OSPF cost"),
    spec!(NoIpOspfCost, IFS, Modes::ROUTER, [K("no"), K("ip"), K("ospf"), K("cost")], "Cost from the bandwidth again"),
    spec!(IpOspfPriority, IFS, Modes::ROUTER, [K("ip"), K("ospf"), K("priority"), Arg("<0-255>")], "DR election priority (0: never DR)"),
    spec!(NoIpOspfPriority, IFS, Modes::ROUTER, [K("no"), K("ip"), K("ospf"), K("priority")], "Priority 1 again"),
    spec!(IpOspfCost, Modes::SVI.or(Modes::IF), Modes::SWITCH, [K("ip"), K("ospf"), K("cost"), Arg("<1-65535>")], "This interface's OSPF cost"),
    spec!(NoIpOspfCost, Modes::SVI.or(Modes::IF), Modes::SWITCH, [K("no"), K("ip"), K("ospf"), K("cost")], "Cost from the bandwidth again"),
    spec!(
        IpOspfPriority,
        Modes::SVI.or(Modes::IF),
        Modes::SWITCH,
        [K("ip"), K("ospf"), K("priority"), Arg("<0-255>")],
        "DR election priority (0: never DR)"
    ),
    spec!(NoIpOspfPriority, Modes::SVI.or(Modes::IF), Modes::SWITCH, [K("no"), K("ip"), K("ospf"), K("priority")], "Priority 1 again"),
    spec!(AutoCost, Modes::OSPF, Modes::BOTH, [K("auto-cost"), K("reference-bandwidth"), Arg("<1-4294967>")], "Mbit/s that cost 1"),
    spec!(
        AreaStub,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("stub")],
        "No external routes in this area: a default route instead"
    ),
    spec!(
        AreaStub,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("stub"), K("no-summary")],
        "Border router: routes from other areas stay out of this stub area too"
    ),
    spec!(NoAreaStub, Modes::OSPF, Modes::BOTH, [K("no"), K("area"), Arg("<0-4294967295>"), K("stub")], "A normal area again"),
    spec!(
        NoAreaStub,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("area"), Arg("<0-4294967295>"), K("stub"), K("no-summary")],
        "Let routes from other areas in again"
    ),
    spec!(
        AreaNssa,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<1-4294967295>"), K("nssa")],
        "Not-so-stubby area: its routers' external routes travel as type 7 LSAs, and none come in"
    ),
    spec!(
        AreaNssa,
        Modes::OSPF,
        Modes::BOTH,
        [
            K("area"),
            Arg("<1-4294967295>"),
            K("nssa"),
            Rest("[no-summary] [no-redistribution] [default-information-originate [nssa-only]] [translate type7 always]")
        ],
        "Border router: no routes from other areas (a default instead), no type 7 for its own redistributed routes, and/or a type 7 default into the area"
    ),
    spec!(NoAreaNssa, Modes::OSPF, Modes::BOTH, [K("no"), K("area"), Arg("<1-4294967295>"), K("nssa")], "A normal area again"),
    spec!(
        NoAreaNssa,
        Modes::OSPF,
        Modes::BOTH,
        [
            K("no"),
            K("area"),
            Arg("<1-4294967295>"),
            K("nssa"),
            Rest("[no-summary] [no-redistribution] [default-information-originate [nssa-only]] [translate type7 always]")
        ],
        "Undo only those options of the NSSA"
    ),
    spec!(
        AreaDefaultCost,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<1-4294967295>"), K("default-cost"), Arg("<0-16777215>")],
        "Border router: the metric of the default route it sends into a stub area or NSSA"
    ),
    spec!(
        NoAreaDefaultCost,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("area"), Arg("<1-4294967295>"), K("default-cost")],
        "Default route metric 1 again"
    ),
    spec!(
        AreaVirtualLink,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<1-4294967295>"), K("virtual-link"), Arg("A.B.C.D")],
        "Join the backbone through this area to the border router with that router ID"
    ),
    spec!(
        AreaVirtualLink,
        Modes::OSPF,
        Modes::BOTH,
        [
            K("area"),
            Arg("<1-4294967295>"),
            K("virtual-link"),
            Arg("A.B.C.D"),
            Rest(
                "[hello-interval N] [dead-interval N] [retransmit-interval N] [transmit-delay N] [authentication [message-digest|null]] [authentication-key KEY] [message-digest-key ID md5 KEY]"
            )
        ],
        "The link's timers (both ends must agree on hello and dead) and its own authentication"
    ),
    spec!(
        NoAreaVirtualLink,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("area"), Arg("<1-4294967295>"), K("virtual-link"), Arg("A.B.C.D")],
        "Remove the virtual link"
    ),
    spec!(
        NoAreaVirtualLink,
        Modes::OSPF,
        Modes::BOTH,
        [
            K("no"),
            K("area"),
            Arg("<1-4294967295>"),
            K("virtual-link"),
            Arg("A.B.C.D"),
            Rest("hello-interval|dead-interval|retransmit-interval|transmit-delay|authentication|authentication-key|message-digest-key [ID]")
        ],
        "Put only that option of the virtual link back to its default"
    ),
    spec!(
        ShowIpOspfVirtualLinks,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("ospf"), K("virtual-links")],
        "OSPF virtual links and whether they are up"
    ),
    spec!(
        AreaRange,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("range"), Arg("A.B.C.D"), Arg("A.B.C.D")],
        "Border router: advertise one summary for the area's networks inside it"
    ),
    spec!(
        NoAreaRange,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("area"), Arg("<0-4294967295>"), K("range"), Arg("A.B.C.D"), Arg("A.B.C.D")],
        "Stop summarising"
    ),
    spec!(
        AreaAuth,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("authentication")],
        "Authenticate OSPF packets on every interface of this area with a password"
    ),
    spec!(NoAreaAuth, Modes::OSPF, Modes::BOTH, [K("no"), K("area"), Arg("<0-4294967295>"), K("authentication")], "No area-wide authentication"),
    spec!(
        AreaAuth,
        Modes::OSPF,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("authentication"), Rest("[message-digest]")],
        "Authenticate OSPF packets on every interface of this area"
    ),
    spec!(
        NoAreaAuth,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("area"), Arg("<0-4294967295>"), K("authentication"), Rest("[message-digest]")],
        "No area-wide authentication"
    ),
    spec!(ShowIpOspf, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ospf")], "OSPF process summary"),
    spec!(ShowIpOspfInterface, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ospf"), K("interface")], "OSPF interfaces: area, cost, state"),
    spec!(ShowIpOspfInterface, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ospf"), K("interface"), K("brief")], "OSPF interfaces: area, cost, state"),
    spec!(
        ShowIpOspfInterfaceOne,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("ospf"), K("interface"), Rest("<interface>")],
        "One OSPF interface: area, cost, timers, priority, DR and BDR"
    ),
    spec!(Ipv6DhcpPool, Modes::CONFIG, Modes::ROUTER, [K("ipv6"), K("dhcp"), K("pool"), Arg("WORD")], "Create or edit a DHCPv6 pool"),
    spec!(NoIpv6DhcpPool, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ipv6"), K("dhcp"), K("pool"), Arg("WORD")], "Delete a DHCPv6 pool"),
    spec!(Dhcp6AddressPrefix, Modes::DHCP6, Modes::ROUTER, [K("address"), K("prefix"), Arg("X:X::/64")], "Addresses to hand out (stateful DHCPv6)"),
    spec!(Dhcp6DnsServer, Modes::DHCP6, Modes::ROUTER, [K("dns-server"), Arg("X:X::X")], "The DNS server clients get"),
    spec!(Dhcp6DomainName, Modes::DHCP6, Modes::ROUTER, [K("domain-name"), Arg("WORD")], "The domain clients get"),
    spec!(Ipv6DhcpServer, ANY_IF, Modes::BOTH, [K("ipv6"), K("dhcp"), K("server"), Arg("WORD")], "Answer DHCPv6 on this interface from a pool"),
    spec!(NoIpv6DhcpServer, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("dhcp"), K("server")], "Stop answering DHCPv6 here"),
    spec!(NdManaged, ANY_IF, Modes::BOTH, [K("ipv6"), K("nd"), K("managed-config-flag")], "Tell hosts to take addresses from DHCPv6"),
    spec!(NoNdManaged, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("nd"), K("managed-config-flag")], "Hosts build their own addresses"),
    spec!(NdOther, ANY_IF, Modes::BOTH, [K("ipv6"), K("nd"), K("other-config-flag")], "Tell hosts to take DNS and domain from DHCPv6"),
    spec!(NoNdOther, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("nd"), K("other-config-flag")], "No other settings from DHCPv6"),
    spec!(NdSuppress, ANY_IF, Modes::BOTH, [K("ipv6"), K("nd"), K("ra"), K("suppress")], "Send no router advertisements on this interface"),
    spec!(NdSuppress, ANY_IF, Modes::BOTH, [K("ipv6"), K("nd"), K("ra"), K("suppress"), K("all")], "Send no router advertisements on this interface"),
    spec!(NoNdSuppress, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("nd"), K("ra"), K("suppress")], "Answer router solicitations again"),
    spec!(NoNdSuppress, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("nd"), K("ra"), K("suppress"), K("all")], "Answer router solicitations again"),
    spec!(
        NdRaLifetime,
        ANY_IF,
        Modes::BOTH,
        [K("ipv6"), K("nd"), K("ra"), K("lifetime"), Arg("<0-9000>")],
        "Seconds this router may serve as a default router (0: never)"
    ),
    spec!(NoNdRaLifetime, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("nd"), K("ra"), K("lifetime")], "A lifetime of 1800 seconds again"),
    spec!(ShowIpv6DhcpPool, EXECS, Modes::ROUTER, [K("show"), K("ipv6"), K("dhcp"), K("pool")], "DHCPv6 pools"),
    spec!(ShowIpv6DhcpBinding, EXECS, Modes::ROUTER, [K("show"), K("ipv6"), K("dhcp"), K("binding")], "DHCPv6 addresses handed out"),
    spec!(NtpServer, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("server"), Arg("A.B.C.D")], "Take the time from an NTP server"),
    spec!(NoNtpServer, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("server"), Arg("A.B.C.D")], "Stop using an NTP server"),
    spec!(ShowNtp, EXECS, Modes::BOTH, [K("show"), K("ntp"), K("status")], "Whether the clock is synchronised"),
    spec!(ShowNtp, EXECS, Modes::BOTH, [K("show"), K("ntp"), K("associations")], "NTP servers and which one answered"),
    spec!(LoggingHost, Modes::CONFIG, Modes::BOTH, [K("logging"), K("host"), Arg("A.B.C.D")], "Send log messages to a syslog server"),
    spec!(LoggingHost, Modes::CONFIG, Modes::BOTH, [K("logging"), Arg("A.B.C.D")], "Send log messages to a syslog server"),
    spec!(NoLoggingHost, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("host"), Arg("A.B.C.D")], "Stop sending to a syslog server"),
    spec!(
        FlowExportDestination,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("flow-export"), K("destination"), Arg("A.B.C.D"), Arg("<1-65535>")],
        "Send flow records to a collector (at most two)"
    ),
    spec!(
        NoFlowExportDestination,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("ip"), K("flow-export"), K("destination"), Arg("A.B.C.D"), Arg("<1-65535>")],
        "Stop sending flow records to a collector"
    ),
    spec!(
        FlowExportVersion,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("flow-export"), K("version"), Arg("{5|9}")],
        "The format flow records are exported in"
    ),
    spec!(
        NoFlowExportVersion,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("ip"), K("flow-export"), K("version")],
        "Export flow records in version 5 again"
    ),
    spec!(FlowIngress, IFS, Modes::ROUTER, [K("ip"), K("flow"), K("ingress")], "Count the flows that come in on this interface"),
    spec!(FlowIngress, IFS, Modes::ROUTER, [K("ip"), K("route-cache"), K("flow")], "Count the flows that come in on this interface"),
    spec!(NoFlowIngress, IFS, Modes::ROUTER, [K("no"), K("ip"), K("flow"), K("ingress")], "Stop counting the flows that come in on this interface"),
    spec!(
        NoFlowIngress,
        IFS,
        Modes::ROUTER,
        [K("no"), K("ip"), K("route-cache"), K("flow")],
        "Stop counting the flows that come in on this interface"
    ),
    spec!(ShowIpFlowExport, EXECS, Modes::ROUTER, [K("show"), K("ip"), K("flow"), K("export")], "Where flow records go and how many were sent"),
    spec!(ShowIpCacheFlow, EXECS, Modes::ROUTER, [K("show"), K("ip"), K("cache"), K("flow")], "The flows the router is counting"),
    spec!(ClearIpFlowStats, Modes::EXEC, Modes::ROUTER, [K("clear"), K("ip"), K("flow"), K("stats")], "Empty the flow cache and its counts"),
    // Without the server: the copy asks for it, then for the file name.
    spec!(CopyToTftp, Modes::EXEC, Modes::BOTH, [K("copy"), K("running-config"), K("tftp:")], "Save the configuration on a TFTP server (asks where)"),
    spec!(
        CopyToTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("startup-config"), K("tftp:")],
        "Save the startup configuration on a TFTP server (asks where)"
    ),
    spec!(
        CopyFromTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("tftp:"), K("running-config")],
        "Merge a configuration from a TFTP server (asks which)"
    ),
    spec!(
        CopyFromTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("tftp:"), K("startup-config")],
        "Make a TFTP file the startup configuration (asks which)"
    ),
    spec!(
        CopyToTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("running-config"), K("tftp:"), Rest("<address> [file]")],
        "Save the configuration on a TFTP server"
    ),
    spec!(
        CopyToTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("startup-config"), K("tftp:"), Rest("<address> [file]")],
        "Save the startup configuration on a TFTP server"
    ),
    spec!(
        CopyFromTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("tftp:"), K("running-config"), Rest("<address> <file>")],
        "Merge a configuration from a TFTP server"
    ),
    spec!(
        CopyFromTftp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("tftp:"), K("startup-config"), Rest("<address> <file>")],
        "Make a TFTP file the startup configuration"
    ),
    spec!(
        CopyToFtp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("running-config"), K("ftp:"), Rest("<address> [file]")],
        "Save the configuration on an FTP server"
    ),
    spec!(
        CopyToFtp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("startup-config"), K("ftp:"), Rest("<address> [file]")],
        "Save the startup configuration on an FTP server"
    ),
    spec!(
        CopyFromFtp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("ftp:"), K("running-config"), Rest("<address> <file>")],
        "Merge a configuration from an FTP server"
    ),
    spec!(
        CopyFromFtp,
        Modes::EXEC,
        Modes::BOTH,
        [K("copy"), K("ftp:"), K("startup-config"), Rest("<address> <file>")],
        "Make an FTP file the startup configuration"
    ),
    spec!(IpFtpUsername, Modes::CONFIG, Modes::BOTH, [K("ip"), K("ftp"), K("username"), Arg("WORD")], "The FTP account `copy … ftp:` uses"),
    spec!(IpFtpPassword, Modes::CONFIG, Modes::BOTH, [K("ip"), K("ftp"), K("password"), Arg("WORD")], "The FTP account's password"),
    spec!(NoIpFtpLogin, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("ftp"), K("username")], "Forget the FTP account"),
    spec!(RouterRip, Modes::CONFIG, Modes::BOTH, [K("router"), K("rip")], "Start or configure RIP"),
    spec!(NoRouterRip, Modes::CONFIG, Modes::BOTH, [K("no"), K("router"), K("rip")], "Stop RIP"),
    spec!(RipVersion, Modes::RIP, Modes::BOTH, [K("version"), Arg("{1|2}")], "RIP version"),
    spec!(RipNetwork, Modes::RIP, Modes::BOTH, [K("network"), Arg("A.B.C.D")], "Run RIP on this classful network's interfaces"),
    spec!(NoRipNetwork, Modes::RIP, Modes::BOTH, [K("no"), K("network"), Arg("A.B.C.D")], "Stop RIP on these interfaces"),
    spec!(RipPassive, Modes::RIP, Modes::BOTH, [K("passive-interface"), Rest("<interface>")], "Advertise but send no updates there"),
    spec!(NoRipPassive, Modes::RIP, Modes::BOTH, [K("no"), K("passive-interface"), Rest("<interface>")], "Send updates there again"),
    spec!(RipDefaultOriginate, Modes::RIP, Modes::BOTH, [K("default-information"), K("originate")], "Advertise this router's default route"),
    spec!(NoRipDefaultOriginate, Modes::RIP, Modes::BOTH, [K("no"), K("default-information"), K("originate")], "Stop advertising the default route"),
    spec!(RipAutoSummary, Modes::RIP, Modes::BOTH, [K("auto-summary")], "Summarise at classful boundaries (kept, not simulated)"),
    spec!(NoRipAutoSummary, Modes::RIP, Modes::BOTH, [K("no"), K("auto-summary")], "Advertise subnets as they are"),
    spec!(
        RipRedistribute,
        Modes::RIP,
        Modes::BOTH,
        [K("redistribute"), Rest("{connected|static|ospf <1-65535>|eigrp <1-65535>|bgp <1-4294967295>} [metric <1-16>] [route-map NAME]")],
        "Advertise the routes another source gave as RIP routes"
    ),
    spec!(
        NoRipRedistribute,
        Modes::RIP,
        Modes::BOTH,
        [K("no"), K("redistribute"), Rest("{connected|static|ospf <1-65535>|eigrp <1-65535>|bgp <1-4294967295>}")],
        "Stop advertising the routes of a source"
    ),
    spec!(ShowIpRipDatabase, EXECS, Modes::BOTH, [K("show"), K("ip"), K("rip"), K("database")], "Routes RIP knows"),
    spec!(RouterEigrp, Modes::CONFIG, Modes::BOTH, [K("router"), K("eigrp"), Arg("<1-65535>")], "Start or configure EIGRP in this autonomous system"),
    spec!(NoRouterEigrp, Modes::CONFIG, Modes::BOTH, [K("no"), K("router"), K("eigrp"), Arg("<1-65535>")], "Stop EIGRP"),
    spec!(EigrpNetwork, Modes::EIGRP, Modes::BOTH, [K("network"), Arg("A.B.C.D")], "Run EIGRP on this classful network's interfaces"),
    spec!(EigrpNetwork, Modes::EIGRP, Modes::BOTH, [K("network"), Arg("A.B.C.D"), Arg("WILDCARD")], "Run EIGRP on matching interfaces"),
    spec!(NoEigrpNetwork, Modes::EIGRP, Modes::BOTH, [K("no"), K("network"), Arg("A.B.C.D")], "Stop EIGRP on these interfaces"),
    spec!(NoEigrpNetwork, Modes::EIGRP, Modes::BOTH, [K("no"), K("network"), Arg("A.B.C.D"), Arg("WILDCARD")], "Stop EIGRP on these interfaces"),
    spec!(EigrpPassive, Modes::EIGRP, Modes::BOTH, [K("passive-interface"), Rest("<interface>")], "Advertise but send no hellos there"),
    spec!(NoEigrpPassive, Modes::EIGRP, Modes::BOTH, [K("no"), K("passive-interface"), Rest("<interface>")], "Send hellos there again"),
    spec!(EigrpRouterId, Modes::EIGRP, Modes::BOTH, [K("eigrp"), K("router-id"), Arg("A.B.C.D")], "Set the router id"),
    spec!(NoEigrpRouterId, Modes::EIGRP, Modes::BOTH, [K("no"), K("eigrp"), K("router-id")], "Use the highest interface address"),
    spec!(EigrpAutoSummary, Modes::EIGRP, Modes::BOTH, [K("auto-summary")], "Summarise at classful boundaries (kept, not simulated)"),
    spec!(NoEigrpAutoSummary, Modes::EIGRP, Modes::BOTH, [K("no"), K("auto-summary")], "Advertise subnets as they are"),
    spec!(
        EigrpRedistribute,
        Modes::EIGRP,
        Modes::BOTH,
        [
            K("redistribute"),
            Rest(
                "{connected|static|rip|ospf <1-65535>|bgp <1-4294967295>} [metric <1-4294967295> <0-4294967295> <0-255> <1-255> <1-65535>] [route-map NAME]"
            )
        ],
        "Advertise the routes another source gave as external EIGRP routes"
    ),
    spec!(
        NoEigrpRedistribute,
        Modes::EIGRP,
        Modes::BOTH,
        [K("no"), K("redistribute"), Rest("{connected|static|rip|ospf <1-65535>|bgp <1-4294967295>}")],
        "Stop advertising the routes of a source"
    ),
    spec!(EigrpMaximumPaths, Modes::EIGRP, Modes::BOTH, [K("maximum-paths"), Arg("<1-16>")], "Paths installed per destination"),
    spec!(NoEigrpMaximumPaths, Modes::EIGRP, Modes::BOTH, [K("no"), K("maximum-paths")], "Four paths per destination again"),
    spec!(EigrpVariance, Modes::EIGRP, Modes::BOTH, [K("variance"), Arg("<1-128>")], "Also use feasible successors up to N times the best metric"),
    spec!(NoEigrpVariance, Modes::EIGRP, Modes::BOTH, [K("no"), K("variance")], "Equal-cost paths only"),
    spec!(OspfMaximumPaths, Modes::OSPF, Modes::BOTH, [K("maximum-paths"), Arg("<1-16>")], "Equal-cost paths installed per destination"),
    spec!(NoOspfMaximumPaths, Modes::OSPF, Modes::BOTH, [K("no"), K("maximum-paths")], "Four paths per destination again"),
    spec!(RipDefaultMetric, Modes::RIP, Modes::BOTH, [K("default-metric"), Arg("<1-16>")], "The hop count of redistributed routes that name none"),
    spec!(NoRipDefaultMetric, Modes::RIP, Modes::BOTH, [K("no"), K("default-metric")], "Redistributed routes name their own metric again"),
    spec!(
        OspfDefaultMetric,
        Modes::OSPF,
        Modes::BOTH,
        [K("default-metric"), Arg("<1-16777214>")],
        "The metric of redistributed routes that name none"
    ),
    spec!(NoOspfDefaultMetric, Modes::OSPF, Modes::BOTH, [K("no"), K("default-metric")], "Redistributed routes get metric 20 again"),
    spec!(
        EigrpDefaultMetric,
        Modes::EIGRP,
        Modes::BOTH,
        [K("default-metric"), Arg("<1-4294967295>"), Arg("<0-4294967295>"), Arg("<0-255>"), Arg("<1-255>"), Arg("<1-65535>")],
        "Bandwidth, delay, reliability, load and MTU of redistributed routes that name none"
    ),
    spec!(NoEigrpDefaultMetric, Modes::EIGRP, Modes::BOTH, [K("no"), K("default-metric")], "Redistributed routes name their own metric again"),
    spec!(
        DistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("distribute-list"), K("prefix"), Arg("NAME"), Arg("{in|out}")],
        "Filter the routes installed or advertised with a prefix list"
    ),
    spec!(
        DistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("distribute-list"), K("prefix"), Arg("NAME"), Arg("{in|out}"), Rest("<interface>")],
        "Filter the routes installed or advertised with a prefix list on one interface"
    ),
    spec!(
        DistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("distribute-list"), Arg("<ACL>"), Arg("{in|out}")],
        "Filter the routes installed or advertised with an access list"
    ),
    spec!(
        DistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("distribute-list"), Arg("<ACL>"), Arg("{in|out}"), Rest("<interface>")],
        "Filter the routes installed or advertised with an access list on one interface"
    ),
    spec!(
        DistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("distribute-list"), K("route-map"), Arg("NAME"), K("in")],
        "Filter the routes installed or advertised with a route map"
    ),
    spec!(
        DistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("distribute-list"), K("route-map"), Arg("NAME"), K("in"), Rest("<interface>")],
        "Filter the routes installed or advertised with a route map on one interface"
    ),
    spec!(
        NoDistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("no"), K("distribute-list"), K("prefix"), Arg("NAME"), Arg("{in|out}")],
        "Stop filtering with a prefix list"
    ),
    spec!(
        NoDistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("no"), K("distribute-list"), K("prefix"), Arg("NAME"), Arg("{in|out}"), Rest("<interface>")],
        "Stop filtering with a prefix list on one interface"
    ),
    spec!(
        NoDistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("no"), K("distribute-list"), Arg("<ACL>"), Arg("{in|out}")],
        "Stop filtering with an access list"
    ),
    spec!(
        NoDistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("no"), K("distribute-list"), Arg("<ACL>"), Arg("{in|out}"), Rest("<interface>")],
        "Stop filtering with an access list on one interface"
    ),
    spec!(
        NoDistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("no"), K("distribute-list"), K("route-map"), Arg("NAME"), K("in")],
        "Stop filtering with a route map"
    ),
    spec!(
        NoDistList,
        Modes::RIP.or(Modes::EIGRP).or(Modes::OSPF),
        Modes::BOTH,
        [K("no"), K("distribute-list"), K("route-map"), Arg("NAME"), K("in"), Rest("<interface>")],
        "Stop filtering with a route map on one interface"
    ),
    spec!(
        IpHelloEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("ip"), K("hello-interval"), K("eigrp"), Arg("<1-65535>"), Arg("<1-65535> seconds")],
        "How often EIGRP says hello on this interface"
    ),
    spec!(
        NoIpHelloEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("no"), K("ip"), K("hello-interval"), K("eigrp"), Arg("<1-65535>")],
        "Hellos every 5 seconds again"
    ),
    spec!(
        IpHoldEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("ip"), K("hold-time"), K("eigrp"), Arg("<1-65535>"), Arg("<1-65535> seconds")],
        "How long neighbours wait for this router's hellos"
    ),
    spec!(
        NoIpHoldEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("no"), K("ip"), K("hold-time"), K("eigrp"), Arg("<1-65535>")],
        "A 15-second hold time again"
    ),
    spec!(
        Ipv6HelloEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("ipv6"), K("hello-interval"), K("eigrp"), Arg("<1-65535>"), Arg("<1-65535> seconds")],
        "How often EIGRP for IPv6 says hello on this interface"
    ),
    spec!(
        NoIpv6HelloEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("no"), K("ipv6"), K("hello-interval"), K("eigrp"), Arg("<1-65535>")],
        "Hellos every 5 seconds again"
    ),
    spec!(
        Ipv6HoldEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("ipv6"), K("hold-time"), K("eigrp"), Arg("<1-65535>"), Arg("<1-65535> seconds")],
        "How long neighbours wait for this router's EIGRP for IPv6 hellos"
    ),
    spec!(
        NoIpv6HoldEigrp,
        IFS.or(Modes::SVI).or(Modes::TUNNEL),
        Modes::BOTH,
        [K("no"), K("ipv6"), K("hold-time"), K("eigrp"), Arg("<1-65535>")],
        "A 15-second hold time again"
    ),
    spec!(ShowIpEigrpNeighbors, EXECS, Modes::BOTH, [K("show"), K("ip"), K("eigrp"), K("neighbors")], "EIGRP neighbours"),
    spec!(ShowIpEigrpTopology, EXECS, Modes::BOTH, [K("show"), K("ip"), K("eigrp"), K("topology")], "Successors and feasible successors"),
    spec!(ShowIpEigrpInterfaces, EXECS, Modes::BOTH, [K("show"), K("ip"), K("eigrp"), K("interfaces")], "Interfaces running EIGRP"),
    spec!(BgpRouter, Modes::CONFIG, Modes::BOTH, [K("router"), K("bgp"), Arg("<1-4294967295>")], "Start or configure BGP in this autonomous system"),
    spec!(NoBgpRouter, Modes::CONFIG, Modes::BOTH, [K("no"), K("router"), K("bgp"), Arg("<1-4294967295>")], "Stop BGP"),
    spec!(BgpRouterId, Modes::BGP, Modes::BOTH, [K("bgp"), K("router-id"), Arg("A.B.C.D")], "Set the BGP router id"),
    spec!(NoBgpRouterId, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("router-id")], "Take the router id from the interfaces again"),
    spec!(BgpLogChanges, Modes::BGP, Modes::BOTH, [K("bgp"), K("log-neighbor-changes")], "Log each neighbour session that comes up or goes down"),
    spec!(NoBgpLogChanges, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("log-neighbor-changes")], "Stop logging session changes"),
    spec!(
        BgpDefaultLocalPref,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("default"), K("local-preference"), Arg("<0-4294967295>")],
        "The local preference paths get when nothing else sets it"
    ),
    spec!(NoBgpDefaultLocalPref, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("default"), K("local-preference")], "Local preference 100 again"),
    spec!(
        BgpNeighborRemoteAs,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("remote-as"), Arg("<1-4294967295>")],
        "Name a neighbour and the autonomous system it is in"
    ),
    spec!(NoBgpNeighbor, Modes::BGP, Modes::BOTH, [K("no"), K("neighbor"), Arg("A.B.C.D")], "Remove a neighbour and every setting it had"),
    spec!(
        NoBgpNeighbor,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D"), K("remote-as"), Arg("<1-4294967295>")],
        "Remove a neighbour and every setting it had"
    ),
    spec!(
        BgpNeighborUpdateSource,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("update-source"), Rest("<interface>")],
        "Send the session from the address of this interface"
    ),
    spec!(
        NoBgpNeighborUpdateSource,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("update-source")],
        "Send the session from the interface towards the neighbour again"
    ),
    spec!(
        BgpNeighborNextHopSelf,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("next-hop-self")],
        "Name this router as the next hop of the paths it sends this neighbour"
    ),
    spec!(
        NoBgpNeighborNextHopSelf,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("next-hop-self")],
        "Keep the next hop a path came with"
    ),
    spec!(
        BgpNeighborShutdown,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D"), K("shutdown")],
        "Close the session and keep the neighbour configured"
    ),
    spec!(NoBgpNeighborShutdown, Modes::BGP, Modes::BOTH, [K("no"), K("neighbor"), Arg("A.B.C.D"), K("shutdown")], "Open the session again"),
    spec!(
        BgpNeighborDescription,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D"), K("description"), Rest("<text>")],
        "A note about this neighbour"
    ),
    spec!(NoBgpNeighborDescription, Modes::BGP, Modes::BOTH, [K("no"), K("neighbor"), Arg("A.B.C.D"), K("description")], "Remove the note"),
    spec!(
        BgpNeighborMultihop,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("ebgp-multihop")],
        "Let an external neighbour be up to 255 routers away"
    ),
    spec!(
        BgpNeighborMultihop,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("ebgp-multihop"), Arg("<1-255>")],
        "Let an external neighbour be this many routers away"
    ),
    spec!(
        NoBgpNeighborMultihop,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("ebgp-multihop")],
        "An external neighbour must be directly connected again"
    ),
    spec!(
        BgpNeighborWeight,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("weight"), Arg("<0-65535>")],
        "The weight of every path learned from this neighbour"
    ),
    spec!(NoBgpNeighborWeight, Modes::BGP, Modes::BOTH, [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("weight")], "Weight 0 again"),
    spec!(
        BgpPeerGroup,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("NAME"), K("peer-group")],
        "Create a peer group: settings its members take unless they set their own"
    ),
    spec!(
        NoBgpPeerGroup,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("NAME"), K("peer-group")],
        "Delete a peer group; its members stay with what they set themselves"
    ),
    spec!(
        BgpNeighborPeerGroup,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D"), K("peer-group"), Arg("NAME")],
        "Put a neighbour in a peer group (it is added when missing)"
    ),
    spec!(
        NoBgpNeighborPeerGroup,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D"), K("peer-group"), Arg("NAME")],
        "Take a neighbour out of its peer group"
    ),
    spec!(BgpNetwork, Modes::BGP, Modes::BOTH, [K("network"), Arg("A.B.C.D")], "Advertise this classful network while it is in the routing table"),
    spec!(
        BgpNetwork,
        Modes::BGP,
        Modes::BOTH,
        [K("network"), Arg("A.B.C.D"), K("mask"), Arg("A.B.C.D")],
        "Advertise this prefix while it is in the routing table"
    ),
    spec!(NoBgpNetwork, Modes::BGP, Modes::BOTH, [K("no"), K("network"), Arg("A.B.C.D")], "Stop advertising this classful network"),
    spec!(NoBgpNetwork, Modes::BGP, Modes::BOTH, [K("no"), K("network"), Arg("A.B.C.D"), K("mask"), Arg("A.B.C.D")], "Stop advertising this prefix"),
    spec!(
        BgpRedistribute,
        Modes::BGP,
        Modes::BOTH,
        [K("redistribute"), Rest("{connected|static|ospf <1-65535>} [route-map NAME]")],
        "Advertise the routes another source gave"
    ),
    spec!(NoBgpRedistribute, Modes::BGP, Modes::BOTH, [K("no"), K("redistribute"), Rest("{connected|static|ospf}")], "Stop advertising them"),
    spec!(ShowIpBgp, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp")], "Every path BGP knows, the best of each prefix marked"),
    spec!(ShowIpBgpPrefix, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), Arg("A.B.C.D")], "The paths to one destination"),
    spec!(ShowIpBgpPrefix, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), Arg("A.B.C.D"), Arg("A.B.C.D")], "The paths to exactly one prefix"),
    spec!(ShowIpBgpSummary, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), K("summary")], "Each neighbour's session state and prefix count"),
    spec!(ShowIpBgpNeighbors, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), K("neighbors")], "Every neighbour in detail"),
    spec!(ShowIpBgpNeighbors, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), K("neighbors"), Arg("A.B.C.D")], "One neighbour in detail"),
    spec!(ShowIpBgpPeerGroup, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), K("peer-group")], "Every peer group, its settings and its members"),
    spec!(
        ShowIpBgpPeerGroup,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("peer-group"), Arg("NAME")],
        "One peer group, its settings and its members"
    ),
    spec!(ClearIpBgp, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("bgp"), Arg("{*|A.B.C.D}")], "Reset BGP sessions so they start again"),
    spec!(DebugIpBgp, Modes::EXEC, Modes::BOTH, [K("debug"), K("ip"), K("bgp")], "Report the BGP messages this router hears and its session changes"),
    spec!(NoDebugIpBgp, Modes::EXEC, Modes::BOTH, [K("no"), K("debug"), K("ip"), K("bgp")], "Stop reporting BGP"),
    spec!(
        ClearIpBgpSoft,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("bgp"), Arg("{*|A.B.C.D}"), K("soft")],
        "Apply the neighbour policy again without resetting sessions"
    ),
    spec!(
        ClearIpBgpSoft,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("bgp"), Arg("{*|A.B.C.D}"), K("soft"), Arg("{in|out}")],
        "Apply the neighbour policy again in one direction"
    ),
    spec!(
        BgpNeighborPrefixList,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("prefix-list"), Arg("NAME"), Arg("{in|out}")],
        "Filter the prefixes this neighbour sends or is sent with a prefix list"
    ),
    spec!(
        NoBgpNeighborPrefixList,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("prefix-list"), Arg("NAME"), Arg("{in|out}")],
        "Stop filtering this neighbour with the prefix list"
    ),
    spec!(
        BgpNeighborRouteMap,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("route-map"), Arg("NAME"), Arg("{in|out}")],
        "Filter and change the paths this neighbour sends or is sent with a route map"
    ),
    spec!(
        NoBgpNeighborRouteMap,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("route-map"), Arg("NAME"), Arg("{in|out}")],
        "Stop applying the route map to this neighbour"
    ),
    spec!(
        PrefixListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("prefix-list"), Arg("NAME"), Rest("[seq <1-4294967294>] {permit|deny} A.B.C.D/LEN [ge <0-32>] [le <0-32>]")],
        "Add a line to a prefix list"
    ),
    spec!(NoPrefixList, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("prefix-list"), Arg("NAME")], "Delete a prefix list"),
    spec!(
        NoPrefixListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("prefix-list"), Arg("NAME"), Rest("{seq <1-4294967294>|{permit|deny} A.B.C.D/LEN [ge <0-32>] [le <0-32>]}")],
        "Delete one line of a prefix list"
    ),
    spec!(ShowIpPrefixList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("prefix-list")], "Every prefix list"),
    spec!(ShowIpPrefixList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("prefix-list"), Arg("NAME")], "One prefix list"),
    spec!(
        Prefix6ListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ipv6"), K("prefix-list"), Arg("NAME"), Rest("[seq <1-4294967294>] {permit|deny} X:X::X/LEN [ge <0-128>] [le <0-128>]")],
        "Add a line to an IPv6 prefix list"
    ),
    spec!(NoPrefix6List, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("prefix-list"), Arg("NAME")], "Delete an IPv6 prefix list"),
    spec!(
        NoPrefix6ListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ipv6"), K("prefix-list"), Arg("NAME"), Rest("{seq <1-4294967294>|{permit|deny} X:X::X/LEN [ge <0-128>] [le <0-128>]}")],
        "Delete one line of an IPv6 prefix list"
    ),
    spec!(ShowIpv6PrefixList, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("prefix-list")], "Every IPv6 prefix list"),
    spec!(ShowIpv6PrefixList, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("prefix-list"), Arg("NAME")], "One IPv6 prefix list"),
    spec!(ShowRouteMap, EXECS, Modes::BOTH, [K("show"), K("route-map")], "Every route map"),
    spec!(ShowRouteMap, EXECS, Modes::BOTH, [K("show"), K("route-map"), Arg("NAME")], "One route map"),
    spec!(
        IpPolicyRouteMap,
        IFS,
        Modes::ROUTER,
        [K("ip"), K("policy"), K("route-map"), Arg("NAME")],
        "Route the packets that arrive here by a route map first"
    ),
    spec!(
        NoIpPolicyRouteMap,
        IFS,
        Modes::ROUTER,
        [K("no"), K("ip"), K("policy"), K("route-map")],
        "Route the packets that arrive here by the table only"
    ),
    spec!(
        NoIpPolicyRouteMap,
        IFS,
        Modes::ROUTER,
        [K("no"), K("ip"), K("policy"), K("route-map"), Arg("NAME")],
        "Route the packets that arrive here by the table only"
    ),
    spec!(
        IpLocalPolicy,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("local"), K("policy"), K("route-map"), Arg("NAME")],
        "Route this router's own packets by a route map first"
    ),
    spec!(
        NoIpLocalPolicy,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("ip"), K("local"), K("policy"), K("route-map")],
        "Route this router's own packets by the table only"
    ),
    spec!(
        ShowIpPolicy,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("ip"), K("policy")],
        "Which route map routes the packets of each interface, and what each clause took"
    ),
    spec!(
        RmMatchLength,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("match"), K("length"), Arg("<0-65535>"), Arg("<0-65535>")],
        "Match packets of this length (policy routing)"
    ),
    spec!(NoRmMatchLength, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("length")], "Remove the length match"),
    spec!(
        RmSetDefaultNextHop,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("ip"), K("default"), K("next-hop"), Arg("A.B.C.D")],
        "Policy routing: send here when the table has no route to the destination"
    ),
    spec!(
        NoRmSetDefaultNextHop,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("no"), K("set"), K("ip"), K("default"), K("next-hop")],
        "Forget the default next hop"
    ),
    spec!(RmSetInterface, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("interface"), Arg("INTERFACE")], "Policy routing: send out of this interface"),
    spec!(NoRmSetInterface, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("interface")], "Forget the exit interface"),
    spec!(
        RmSetPrecedence,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("ip"), K("precedence"), Arg("<0-7>")],
        "Policy routing: mark the packets with this IP precedence"
    ),
    spec!(NoRmSetPrecedence, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("ip"), K("precedence")], "Leave the precedence alone"),
    spec!(RmSetDscp, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("ip"), K("dscp"), Arg("DSCP")], "Policy routing: mark the packets with this DSCP"),
    spec!(NoRmSetDscp, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("ip"), K("dscp")], "Leave the DSCP alone"),
    spec!(
        RmSetNextHopVerify,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("ip"), K("next-hop"), K("verify-availability"), Arg("A.B.C.D"), Arg("<1-65535>"), K("track"), Arg("<1-1000>")],
        "Policy routing: use this next hop only while a tracked object is up"
    ),
    spec!(
        TrackInterface,
        Modes::CONFIG,
        Modes::BOTH,
        [K("track"), Arg("<1-1000>"), K("interface"), Rest("<interface> {line-protocol|ip routing}")],
        "Track whether an interface works (or routes IP)"
    ),
    spec!(
        TrackIpRoute,
        Modes::CONFIG,
        Modes::BOTH,
        [K("track"), Arg("<1-1000>"), K("ip"), K("route"), Arg("A.B.C.D/<0-32>"), K("reachability")],
        "Track whether the routing table has a prefix"
    ),
    spec!(
        TrackIpRoute,
        Modes::CONFIG,
        Modes::BOTH,
        [K("track"), Arg("<1-1000>"), K("ip"), K("route"), Arg("A.B.C.D"), Arg("MASK"), K("reachability")],
        "Track whether the routing table has a prefix"
    ),
    spec!(
        TrackSla,
        Modes::CONFIG,
        Modes::BOTH,
        [K("track"), Arg("<1-1000>"), K("ip"), K("sla"), Arg("<1-2147483647>")],
        "Track an IP SLA operation (up while its last probe succeeded)"
    ),
    spec!(
        TrackSla,
        Modes::CONFIG,
        Modes::BOTH,
        [K("track"), Arg("<1-1000>"), K("ip"), K("sla"), Arg("<1-2147483647>"), Arg("{reachability|state}")],
        "Track an IP SLA operation: its reachability (a slow probe counts) or its state"
    ),
    spec!(
        TrackList,
        Modes::CONFIG,
        Modes::BOTH,
        [K("track"), Arg("<1-1000>"), K("list"), K("boolean"), Arg("{and|or}")],
        "Track several objects together"
    ),
    spec!(TrackEnter, Modes::CONFIG, Modes::BOTH, [K("track"), Arg("<1-1000>")], "Edit a tracked object"),
    spec!(NoTrack, Modes::CONFIG, Modes::BOTH, [K("no"), K("track"), Arg("<1-1000>")], "Delete a tracked object"),
    spec!(
        TrackDelay,
        Modes::TRACK,
        Modes::BOTH,
        [K("delay"), Rest("{up|down} <0-180> [{up|down} <0-180>]")],
        "Wait this many seconds before reporting a change of state"
    ),
    spec!(NoTrackDelay, Modes::TRACK, Modes::BOTH, [K("no"), K("delay")], "Report changes at once"),
    spec!(TrackObject, Modes::TRACK, Modes::BOTH, [K("object"), Arg("<1-1000>")], "Add an object to the list"),
    spec!(TrackObjectNot, Modes::TRACK, Modes::BOTH, [K("object"), Arg("<1-1000>"), K("not")], "Add an object to the list, negated"),
    spec!(NoTrackObject, Modes::TRACK, Modes::BOTH, [K("no"), K("object"), Arg("<1-1000>")], "Take an object out of the list"),
    spec!(ShowTrack, EXECS, Modes::BOTH, [K("show"), K("track")], "Every tracked object, its state and what follows it"),
    spec!(ShowTrack, EXECS, Modes::BOTH, [K("show"), K("track"), Arg("<1-1000>")], "One tracked object"),
    spec!(IpSla, Modes::CONFIG, Modes::BOTH, [K("ip"), K("sla"), Arg("<1-2147483647>")], "Create or edit an IP SLA operation"),
    spec!(NoIpSla, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("sla"), Arg("<1-2147483647>")], "Delete an IP SLA operation"),
    spec!(
        IpSlaSchedule,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("sla"), K("schedule"), Arg("<1-2147483647>"), Rest("[life {forever|<1-2147483647>}] [start-time {now|pending|after hh:mm:ss}]")],
        "Start an operation (life is in seconds, 3600 when left out)"
    ),
    spec!(
        NoIpSlaSchedule,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("sla"), K("schedule"), Arg("<1-2147483647>")],
        "Stop an operation and clear its results"
    ),
    spec!(IpSlaResponder, Modes::CONFIG, Modes::BOTH, [K("ip"), K("sla"), K("responder")], "Answer the UDP probes of other devices"),
    spec!(NoIpSlaResponder, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("sla"), K("responder")], "Stop answering UDP probes"),
    spec!(
        IpSlaReaction,
        Modes::CONFIG,
        Modes::BOTH,
        [
            K("ip"),
            K("sla"),
            K("reaction-configuration"),
            Arg("<1-2147483647>"),
            Rest(
                "react {timeout|rtt|connectionLoss|verifyError|jitterAvg} [threshold-type {immediate|never}] [action-type {none|trapOnly|triggerOnly|trapAndTrigger}]"
            )
        ],
        "Keep a reaction of an operation (it is shown, nothing acts on it)"
    ),
    spec!(
        NoIpSlaReaction,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("sla"), K("reaction-configuration"), Arg("<1-2147483647>")],
        "Forget the reactions of an operation"
    ),
    spec!(SlaIcmpEcho, Modes::TRACK, Modes::BOTH, [K("icmp-echo"), Arg("A.B.C.D")], "Probe with ICMP echo requests"),
    spec!(
        SlaIcmpEchoSource,
        Modes::TRACK,
        Modes::BOTH,
        [K("icmp-echo"), Arg("A.B.C.D"), K("source-ip"), Arg("A.B.C.D")],
        "Probe with ICMP echo requests from an address"
    ),
    spec!(SlaTcpConnect, Modes::TRACK, Modes::BOTH, [K("tcp-connect"), Arg("A.B.C.D"), Arg("<1-65535>")], "Probe with a TCP connection"),
    spec!(
        SlaUdpEcho,
        Modes::TRACK,
        Modes::BOTH,
        [K("udp-echo"), Arg("A.B.C.D"), Arg("<1-65535>")],
        "Probe with a UDP datagram (the far end needs ip sla responder)"
    ),
    spec!(
        SlaUdpJitter,
        Modes::TRACK,
        Modes::BOTH,
        [K("udp-jitter"), Arg("A.B.C.D"), Arg("<1-65535>")],
        "Probe with UDP datagrams (the far end needs ip sla responder)"
    ),
    spec!(SlaHttpGet, Modes::TRACK, Modes::BOTH, [K("http"), K("get"), Arg("URL")], "Probe with an HTTP request to http://A.B.C.D/path"),
    spec!(SlaFrequency, Modes::TRACK, Modes::BOTH, [K("frequency"), Arg("<1-604800>")], "Seconds between probes"),
    spec!(NoSlaFrequency, Modes::TRACK, Modes::BOTH, [K("no"), K("frequency")], "Probe every 60 seconds"),
    spec!(SlaTimeout, Modes::TRACK, Modes::BOTH, [K("timeout"), Arg("<0-604800000>")], "Milliseconds to wait for an answer"),
    spec!(NoSlaTimeout, Modes::TRACK, Modes::BOTH, [K("no"), K("timeout")], "Wait 5000 milliseconds"),
    spec!(SlaThreshold, Modes::TRACK, Modes::BOTH, [K("threshold"), Arg("<0-60000>")], "Milliseconds above which an answer is over threshold"),
    spec!(NoSlaThreshold, Modes::TRACK, Modes::BOTH, [K("no"), K("threshold")], "The threshold is 5000 milliseconds"),
    spec!(SlaTag, Modes::TRACK, Modes::BOTH, [K("tag"), Rest("TEXT")], "A label for the operation"),
    spec!(NoSlaTag, Modes::TRACK, Modes::BOTH, [K("no"), K("tag")], "Remove the label"),
    spec!(ShowIpSlaStatistics, EXECS, Modes::BOTH, [K("show"), K("ip"), K("sla"), K("statistics")], "What each IP SLA operation measured"),
    spec!(
        ShowIpSlaStatistics,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("sla"), K("statistics"), Arg("<1-2147483647>")],
        "What one IP SLA operation measured"
    ),
    spec!(ShowIpSlaConfiguration, EXECS, Modes::BOTH, [K("show"), K("ip"), K("sla"), K("configuration")], "How each IP SLA operation is set"),
    spec!(
        ShowIpSlaConfiguration,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("sla"), K("configuration"), Arg("<1-2147483647>")],
        "How one IP SLA operation is set"
    ),
    spec!(ShowIpSlaSummary, EXECS, Modes::BOTH, [K("show"), K("ip"), K("sla"), K("summary")], "One line per IP SLA operation"),
    spec!(RouteMapEnter, Modes::CONFIG, Modes::BOTH, [K("route-map"), Arg("NAME")], "Create or edit a route map clause"),
    spec!(
        RouteMapEnter,
        Modes::CONFIG,
        Modes::BOTH,
        [K("route-map"), Arg("NAME"), Rest("{permit|deny} [<1-4294967294>]")],
        "Create or edit a route map clause that permits or denies"
    ),
    spec!(NoRouteMap, Modes::CONFIG, Modes::BOTH, [K("no"), K("route-map"), Arg("NAME")], "Delete a route map"),
    spec!(
        NoRouteMap,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("route-map"), Arg("NAME"), Rest("{permit|deny} [<1-4294967294>]")],
        "Delete one clause of a route map"
    ),
    spec!(
        RmMatchAddress,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("match"), K("ip"), K("address"), Rest("[prefix-list] <name> [<name>...]")],
        "Match prefixes that prefix lists or access lists permit"
    ),
    spec!(NoRmMatchAddress, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("ip"), K("address")], "Remove every address match"),
    spec!(
        NoRmMatchAddress,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("no"), K("match"), K("ip"), K("address"), Rest("[prefix-list] <name> [<name>...]")],
        "Remove these names from the address match"
    ),
    spec!(
        RmMatchAddress6,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("match"), K("ipv6"), K("address"), Rest("prefix-list <name> [<name>...]")],
        "Match IPv6 prefixes that IPv6 prefix lists permit"
    ),
    spec!(NoRmMatchAddress6, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("ipv6"), K("address")], "Remove every IPv6 address match"),
    spec!(
        NoRmMatchAddress6,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("no"), K("match"), K("ipv6"), K("address"), Rest("prefix-list <name> [<name>...]")],
        "Remove these names from the IPv6 address match"
    ),
    spec!(RmMatchMetric, Modes::ROUTE_MAP, Modes::BOTH, [K("match"), K("metric"), Arg("<0-4294967295>")], "Match routes with this metric"),
    spec!(NoRmMatchMetric, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("metric")], "Remove the metric match"),
    spec!(RmMatchTag, Modes::ROUTE_MAP, Modes::BOTH, [K("match"), K("tag"), Rest("<tag> [<tag>...]")], "Match routes that carry one of these tags"),
    spec!(NoRmMatchTag, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("tag")], "Remove the tag match"),
    spec!(
        RmSetLocalPref,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("local-preference"), Arg("<0-4294967295>")],
        "Give the paths this local preference"
    ),
    spec!(NoRmSetLocalPref, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("local-preference")], "Leave the local preference alone"),
    spec!(RmSetMetric, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("metric"), Arg("<0-4294967295>")], "Give the routes this metric"),
    spec!(NoRmSetMetric, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("metric")], "Leave the metric alone"),
    spec!(RmSetWeight, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("weight"), Arg("<0-65535>")], "Give the paths this weight"),
    spec!(NoRmSetWeight, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("weight")], "Leave the weight alone"),
    spec!(
        RmSetMetricType,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("metric-type"), Arg("{type-1|type-2}")],
        "Give the redistributed OSPF routes this external type"
    ),
    spec!(NoRmSetMetricType, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("metric-type")], "Leave the external type alone"),
    spec!(RmSetTag, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("tag"), Arg("<0-4294967295>")], "Give the redistributed routes this tag"),
    spec!(NoRmSetTag, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("tag")], "Leave the tag alone"),
    spec!(
        RmSetPrepend,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("as-path"), K("prepend"), Rest("<AS> [<AS>...]")],
        "Put these AS numbers in front of the AS path"
    ),
    spec!(NoRmSetPrepend, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("as-path"), K("prepend")], "Leave the AS path alone"),
    spec!(RmSetNextHop, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("ip"), K("next-hop"), Arg("A.B.C.D")], "Give the paths this next hop"),
    spec!(NoRmSetNextHop, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("ip"), K("next-hop")], "Leave the next hop alone"),
    spec!(RmSetNextHop6, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("ipv6"), K("next-hop"), Arg("X:X::X")], "Give the IPv6 paths this next hop"),
    spec!(NoRmSetNextHop6, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("ipv6"), K("next-hop")], "Leave the IPv6 next hop alone"),
    spec!(RmSetOrigin, Modes::ROUTE_MAP, Modes::BOTH, [K("set"), K("origin"), Arg("{igp|egp|incomplete}")], "Give the paths this origin"),
    spec!(NoRmSetOrigin, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("origin")], "Leave the origin alone"),
    spec!(
        CommunityListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("community-list"), Rest("{standard|expanded} NAME {permit|deny} <community>...|<regular expression>")],
        "Add a line to a community list"
    ),
    spec!(
        NoCommunityList,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("community-list"), Rest("{standard|expanded} NAME [{permit|deny} <community>...|<regular expression>]")],
        "Delete a community list, or one line of it"
    ),
    spec!(
        ExtCommunityListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("extcommunity-list"), Rest("{standard|expanded} NAME {permit|deny} {rt|soo} <ASN:NN|A.B.C.D:NN>...|<regular expression>")],
        "Add a line to an extended community list"
    ),
    spec!(
        NoExtCommunityList,
        Modes::CONFIG,
        Modes::BOTH,
        [
            K("no"),
            K("ip"),
            K("extcommunity-list"),
            Rest("{standard|expanded} NAME [{permit|deny} {rt|soo} <ASN:NN|A.B.C.D:NN>...|<regular expression>]")
        ],
        "Delete an extended community list, or one line of it"
    ),
    spec!(ShowIpExtCommunityList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("extcommunity-list")], "Every extended community list"),
    spec!(ShowIpExtCommunityList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("extcommunity-list"), Arg("NAME")], "One extended community list"),
    spec!(
        RmMatchExtCommunity,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("match"), K("extcommunity"), Rest("<list> [<list>...]")],
        "Match paths that extended community lists permit"
    ),
    spec!(NoRmMatchExtCommunity, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("extcommunity")], "Remove every extended community match"),
    spec!(
        NoRmMatchExtCommunity,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("no"), K("match"), K("extcommunity"), Rest("<list> [<list>...]")],
        "Remove these lists from the extended community match"
    ),
    spec!(
        RmSetExtCommunity,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("extcommunity"), Rest("{rt|soo} <ASN:NN|A.B.C.D:NN>... [additive]")],
        "Give the paths these route targets or site-of-origin values"
    ),
    spec!(NoRmSetExtCommunity, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("extcommunity")], "Leave the extended communities alone"),
    spec!(
        AsPathListLine,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("as-path"), K("access-list"), Rest("<1-500> {permit|deny} <regular expression>")],
        "Add a line to an AS-path list"
    ),
    spec!(
        NoAsPathList,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("as-path"), K("access-list"), Rest("<1-500> [{permit|deny} <regular expression>]")],
        "Delete an AS-path list, or one line of it"
    ),
    spec!(
        BgpCommunityNewFormat,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("bgp-community"), K("new-format")],
        "Show communities as AA:NN instead of one number"
    ),
    spec!(
        NoBgpCommunityNewFormat,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("bgp-community"), K("new-format")],
        "Show communities as one number again"
    ),
    spec!(ShowIpCommunityList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("community-list")], "Every community list"),
    spec!(ShowIpCommunityList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("community-list"), Arg("NAME")], "One community list"),
    spec!(ShowIpAsPathList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("as-path-access-list")], "Every AS-path list"),
    spec!(ShowIpAsPathList, EXECS, Modes::BOTH, [K("show"), K("ip"), K("as-path-access-list"), Arg("<1-500>")], "One AS-path list"),
    spec!(
        RmMatchCommunity,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("match"), K("community"), Rest("<list> [<list>...]")],
        "Match paths that community lists permit"
    ),
    spec!(NoRmMatchCommunity, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("community")], "Remove every community match"),
    spec!(
        NoRmMatchCommunity,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("no"), K("match"), K("community"), Rest("<list> [<list>...]")],
        "Remove these lists from the community match"
    ),
    spec!(
        RmMatchAsPath,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("match"), K("as-path"), Rest("<1-500> [<1-500>...]")],
        "Match paths that AS-path lists permit"
    ),
    spec!(NoRmMatchAsPath, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("match"), K("as-path")], "Remove every AS-path match"),
    spec!(
        NoRmMatchAsPath,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("no"), K("match"), K("as-path"), Rest("<1-500> [<1-500>...]")],
        "Remove these lists from the AS-path match"
    ),
    spec!(
        RmSetCommunity,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("community"), Rest("{none | <community>... [additive]}")],
        "Give the paths these communities"
    ),
    spec!(NoRmSetCommunity, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("community")], "Leave the communities alone"),
    spec!(
        BgpNeighborSendCommunity,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("send-community")],
        "Send the communities a path carries to this neighbour"
    ),
    spec!(
        BgpNeighborSendCommunity,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("send-community"), Arg("{both|standard|extended}")],
        "Send the standard, the extended or both kinds of communities a path carries to this neighbour"
    ),
    spec!(
        NoBgpNeighborSendCommunity,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("send-community")],
        "Stop sending communities to this neighbour"
    ),
    spec!(
        NoBgpNeighborSendCommunity,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("send-community"), Arg("{both|standard|extended}")],
        "Stop sending this kind of communities to this neighbour"
    ),
    spec!(
        BgpNeighborTimers,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("timers"), Arg("<0-65535>"), Arg("<0|3-65535>")],
        "Keepalive interval and hold time for this neighbour (seconds)"
    ),
    spec!(
        NoBgpNeighborTimers,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("timers")],
        "Keepalive 60 and hold time 180 again"
    ),
    spec!(
        BgpNeighborFilterList,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("filter-list"), Arg("<1-500>"), Arg("{in|out}")],
        "Filter this neighbour's paths with an AS-path list"
    ),
    spec!(
        NoBgpNeighborFilterList,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("filter-list"), Arg("<1-500>"), Arg("{in|out}")],
        "Stop filtering with that AS-path list"
    ),
    spec!(
        BgpAggregate,
        Modes::BGP,
        Modes::BOTH,
        [K("aggregate-address"), Arg("A.B.C.D"), Arg("A.B.C.D")],
        "Advertise one summary while a more specific path exists"
    ),
    spec!(
        BgpAggregate,
        Modes::BGP,
        Modes::BOTH,
        [K("aggregate-address"), Arg("A.B.C.D"), Arg("A.B.C.D"), Rest("[summary-only] [as-set]")],
        "Advertise one summary while a more specific path exists"
    ),
    spec!(
        BgpAggregate,
        Modes::BGP,
        Modes::BOTH,
        [K("aggregate-address"), Arg("X:X::X/LEN")],
        "Advertise one IPv6 summary while a more specific path exists"
    ),
    spec!(NoBgpAggregate, Modes::BGP, Modes::BOTH, [K("no"), K("aggregate-address"), Arg("A.B.C.D"), Arg("A.B.C.D")], "Stop summarising"),
    spec!(NoBgpAggregate, Modes::BGP, Modes::BOTH, [K("no"), K("aggregate-address"), Arg("X:X::X/LEN")], "Stop summarising"),
    spec!(
        NoBgpAggregate,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("aggregate-address"), Arg("A.B.C.D"), Arg("A.B.C.D"), Rest("[summary-only] [as-set]")],
        "Stop summarising"
    ),
    spec!(
        BgpMaximumPaths,
        Modes::BGP,
        Modes::BOTH,
        [K("maximum-paths"), Arg("<1-32>")],
        "Put up to this many equal external paths in the routing table"
    ),
    spec!(NoBgpMaximumPaths, Modes::BGP, Modes::BOTH, [K("no"), K("maximum-paths")], "One path per prefix again"),
    spec!(
        ShowIpBgpCommunity,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("community"), Rest("<community>... [exact-match]")],
        "The paths that carry these communities"
    ),
    spec!(
        ShowIpBgpCommunityList,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("community-list"), Arg("NAME")],
        "The paths a community list permits"
    ),
    spec!(
        BgpNeighborRrClient,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("route-reflector-client")],
        "Make this internal neighbour a client of this route reflector"
    ),
    spec!(
        NoBgpNeighborRrClient,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("route-reflector-client")],
        "This neighbour is an ordinary internal neighbour again"
    ),
    spec!(
        BgpClusterId,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("cluster-id"), Arg("{A.B.C.D|<1-4294967295>}")],
        "Name the cluster this route reflector serves"
    ),
    spec!(NoBgpClusterId, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("cluster-id")], "The cluster id is the router id again"),
    spec!(
        BgpConfedId,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("confederation"), K("identifier"), Arg("<1-4294967295>")],
        "The autonomous system the confederation shows to the outside"
    ),
    spec!(NoBgpConfedId, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("confederation"), K("identifier")], "Leave the confederation"),
    spec!(
        BgpConfedPeers,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("confederation"), K("peers"), Rest("<1-4294967295>...")],
        "Name the other member autonomous systems of the confederation"
    ),
    spec!(NoBgpConfedPeers, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("confederation"), K("peers")], "Forget every confederation peer"),
    spec!(
        NoBgpConfedPeers,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("bgp"), K("confederation"), K("peers"), Rest("<1-4294967295>...")],
        "Forget these confederation peers"
    ),
    spec!(
        BgpNeighborDefaultOriginate,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("default-originate")],
        "Send this neighbour a default route whether or not there is one here"
    ),
    spec!(
        BgpNeighborDefaultOriginate,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("default-originate"), K("route-map"), Arg("NAME")],
        "Send this neighbour a default route only while a route passes the route map, with the map's changes"
    ),
    spec!(
        NoBgpNeighborDefaultOriginate,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("default-originate")],
        "Stop sending the default route"
    ),
    spec!(
        NoBgpNeighborDefaultOriginate,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("default-originate"), K("route-map"), Arg("NAME")],
        "Stop sending the default route"
    ),
    spec!(
        BgpNeighborPassword,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("password"), Rest("[0|7] PASSWORD")],
        "Protect the session with a TCP MD5 password; the session comes up only when both ends have the same one"
    ),
    spec!(
        NoBgpNeighborPassword,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("password")],
        "Remove the session's password"
    ),
    spec!(
        BgpNeighborRemovePrivate,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("remove-private-as")],
        "Take private AS numbers out of the paths sent to this external neighbour"
    ),
    spec!(
        BgpNeighborRemovePrivate,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("remove-private-as"), Arg("all")],
        "Take every private AS number out, even from a path that has public ones"
    ),
    spec!(
        NoBgpNeighborRemovePrivate,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("remove-private-as")],
        "Send the AS numbers as they are"
    ),
    spec!(
        BgpNeighborLocalAs,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("local-as"), Arg("<1-4294967295>")],
        "Present this AS number to the external neighbour instead of the router's own"
    ),
    spec!(
        BgpNeighborLocalAs,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("local-as"), Arg("<1-4294967295>"), Rest("no-prepend [replace-as [dual-as]]")],
        "Also keep it off the paths received (no-prepend), swap it for the real AS in the paths sent (replace-as) and let the neighbour use the real AS (dual-as)"
    ),
    spec!(
        NoBgpNeighborLocalAs,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("local-as")],
        "Present the router's own AS number again"
    ),
    spec!(
        NoBgpNeighborLocalAs,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("local-as"), Rest("<1-4294967295> [no-prepend [replace-as [dual-as]]]")],
        "Present the router's own AS number again"
    ),
    spec!(
        BgpNeighborSoftReconf,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("soft-reconfiguration"), K("inbound")],
        "Keep what this neighbour sends before the inbound policy, to list it"
    ),
    spec!(
        NoBgpNeighborSoftReconf,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("soft-reconfiguration"), K("inbound")],
        "Stop keeping what this neighbour sends"
    ),
    spec!(
        BgpAlwaysCompareMed,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("always-compare-med")],
        "Compare the MED of paths from different neighbouring autonomous systems too"
    ),
    spec!(
        NoBgpAlwaysCompareMed,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("bgp"), K("always-compare-med")],
        "Compare the MED only within one neighbouring AS"
    ),
    spec!(
        BgpAsPathIgnore,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("bestpath"), K("as-path"), K("ignore")],
        "Leave the AS-path length out of the best-path choice"
    ),
    spec!(
        NoBgpAsPathIgnore,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("bgp"), K("bestpath"), K("as-path"), K("ignore")],
        "Count the AS-path length again"
    ),
    spec!(
        BgpMaximumPathsIbgp,
        Modes::BGP,
        Modes::BOTH,
        [K("maximum-paths"), K("ibgp"), Arg("<1-32>")],
        "Put up to this many equal internal paths in the routing table"
    ),
    spec!(NoBgpMaximumPathsIbgp, Modes::BGP, Modes::BOTH, [K("no"), K("maximum-paths"), K("ibgp")], "One internal path per prefix again"),
    spec!(
        ShowIpBgpReceived,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("neighbors"), Arg("A.B.C.D"), K("received-routes")],
        "What a neighbour sent before the inbound policy (needs soft-reconfiguration inbound)"
    ),
    spec!(
        BgpTimers,
        Modes::BGP,
        Modes::BOTH,
        [K("timers"), K("bgp"), Arg("<0-65535>"), Arg("<0|3-65535>")],
        "Keepalive interval and hold time of every neighbour that has none of its own (seconds)"
    ),
    spec!(NoBgpTimers, Modes::BGP, Modes::BOTH, [K("no"), K("timers"), K("bgp")], "Keepalive 60 and hold time 180 again"),
    spec!(
        BgpDampening,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("dampening")],
        "Penalise flapping external routes and hold them down (half-life 15 minutes, reuse 750, suppress 2000, at most 60 minutes)"
    ),
    spec!(
        BgpDampening,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("dampening"), Arg("<1-45>"), Arg("<1-20000>"), Arg("<1-20000>"), Arg("<1-255>")],
        "Dampen with a half-life (minutes), a reuse limit, a suppress limit and a longest suppression (minutes)"
    ),
    spec!(
        BgpDampening,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("dampening"), K("route-map"), Arg("NAME")],
        "Dampen only the routes this route map permits, with its set dampening values"
    ),
    spec!(NoBgpDampening, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("dampening")], "Stop dampening and forget the penalties"),
    spec!(
        NoBgpDampening,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("bgp"), K("dampening"), Rest("<1-45> <1-20000> <1-20000> <1-255> | route-map NAME")],
        "Stop dampening and forget the penalties"
    ),
    spec!(
        RmSetDampening,
        Modes::ROUTE_MAP,
        Modes::BOTH,
        [K("set"), K("dampening"), Arg("<1-45>"), Arg("<1-20000>"), Arg("<1-20000>"), Arg("<1-255>")],
        "Dampen the matched routes with a half-life, a reuse limit, a suppress limit and a longest suppression"
    ),
    spec!(NoRmSetDampening, Modes::ROUTE_MAP, Modes::BOTH, [K("no"), K("set"), K("dampening")], "Dampen the matched routes with the default values"),
    spec!(
        ShowIpBgpDampened,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("dampened-paths")],
        "The routes dampening holds down, with the penalty and when they are used again"
    ),
    spec!(
        ShowIpBgpFlapStatistics,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("flap-statistics")],
        "The routes that flapped: how often, the penalty and whether they are held down"
    ),
    spec!(
        ClearIpBgpDampening,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("bgp"), K("dampening")],
        "Forget every penalty and use the held-down routes again"
    ),
    spec!(
        ClearIpBgpDampening,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("bgp"), K("dampening"), Arg("A.B.C.D")],
        "Forget the penalty of the route to this network"
    ),
    spec!(
        ClearIpBgpDampening,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("bgp"), K("dampening"), Arg("A.B.C.D"), Arg("MASK")],
        "Forget the penalty of the route to this network and mask"
    ),
    spec!(
        ShowIpBgpAdvertised,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("neighbors"), Arg("A.B.C.D"), K("advertised-routes")],
        "What this router sends a neighbour after the outbound policy"
    ),
    spec!(
        ShowIpBgpNeighborRoutes,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("neighbors"), Arg("A.B.C.D"), K("routes")],
        "The paths accepted from a neighbour after the inbound policy"
    ),
    spec!(
        ShowIpBgpRegexp,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("regexp"), Rest("<regular expression>")],
        "The paths whose AS path matches a regular expression"
    ),
    spec!(
        ShowIpBgpFilterList,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("bgp"), K("filter-list"), Arg("<1-500>")],
        "The paths an AS-path list permits"
    ),
    spec!(
        BgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("bestpath"), K("as-path"), K("multipath-relax")],
        "Let paths from different neighbouring ASes share the load"
    ),
    spec!(
        NoBgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("bgp"), K("bestpath"), K("as-path"), K("multipath-relax")],
        "Return this setting to its default"
    ),
    spec!(
        BgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("bestpath"), K("compare-routerid")],
        "Prefer the lowest router id between equal external paths"
    ),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("bestpath"), K("compare-routerid")], "Return this setting to its default"),
    spec!(
        BgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("bestpath"), K("med"), K("missing-as-worst")],
        "Count a path without a MED as the worst one"
    ),
    spec!(
        NoBgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("bgp"), K("bestpath"), K("med"), K("missing-as-worst")],
        "Return this setting to its default"
    ),
    spec!(
        BgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("bestpath"), K("med"), K("confed")],
        "Compare the MED between member ASes of a confederation"
    ),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("bestpath"), K("med"), K("confed")], "Return this setting to its default"),
    spec!(BgpOption, Modes::BGP, Modes::BOTH, [K("bgp"), K("deterministic-med")], "Choose among the paths of one neighbouring AS first"),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("deterministic-med")], "Return this setting to its default"),
    spec!(BgpOption, Modes::BGP, Modes::BOTH, [K("bgp"), K("fast-external-fallover")], "End a direct external session when its link goes down (on)"),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("fast-external-fallover")], "Turn this off (it is on by default)"),
    spec!(
        BgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("client-to-client"), K("reflection")],
        "Pass a route reflector client path to the other clients (on)"
    ),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("client-to-client"), K("reflection")], "Turn this off (it is on by default)"),
    spec!(
        BgpOption,
        Modes::BGP,
        Modes::BOTH,
        [K("bgp"), K("default"), K("ipv4-unicast")],
        "Exchange IPv4 routes with every neighbour without activating it (on)"
    ),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("bgp"), K("default"), K("ipv4-unicast")], "Turn this off (it is on by default)"),
    spec!(BgpOption, Modes::BGP, Modes::BOTH, [K("synchronization")], "Wait for an IGP route before using an internal path"),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("synchronization")], "Return this setting to its default"),
    spec!(BgpOption, Modes::BGP, Modes::BOTH, [K("auto-summary")], "Summarise networks at their classful boundary"),
    spec!(NoBgpOption, Modes::BGP, Modes::BOTH, [K("no"), K("auto-summary")], "Return this setting to its default"),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("version"), Arg("<4-4>")],
        "The BGP version the session speaks"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("version")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("advertisement-interval"), Arg("<0-600>")],
        "Seconds between the updates sent to this neighbour"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("advertisement-interval")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("maximum-prefix"), Arg("<1-4294967295>")],
        "Most prefixes this neighbour may send"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("maximum-prefix")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("maximum-prefix"), Arg("<1-4294967295>"), Rest("[threshold] [restart <minutes>] [warning-only]")],
        "Most prefixes this neighbour may send, with its options"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("maximum-prefix")],
        "Return this setting to its default"
    ),
    spec!(BgpNeighborOption, Modes::BGP, Modes::BOTH, [K("neighbor"), Arg("A.B.C.D|NAME"), K("allowas-in")], "Accept paths that contain this AS"),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("allowas-in")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("allowas-in"), Arg("<1-10>")],
        "Accept paths that contain this AS up to this many times"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("allowas-in")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("as-override")],
        "Replace the neighbour AS in the paths sent to it with this one"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("as-override")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("ttl-security"), K("hops"), Arg("<1-254>")],
        "Accept only packets from at most this many hops away"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("ttl-security"), K("hops")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("disable-connected-check")],
        "Let a loopback-to-loopback external session come up"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("disable-connected-check")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("transport"), K("connection-mode"), Arg("{active|passive}")],
        "Open the session or wait for the neighbour to"
    ),
    spec!(
        NoBgpNeighborOption,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("transport"), K("connection-mode"), Arg("{active|passive}")],
        "Return this setting to its default"
    ),
    spec!(
        BgpNeighborActivate,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("activate")],
        "Exchange routes of this address family with this neighbour"
    ),
    spec!(
        NoBgpNeighborActivate,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("activate")],
        "Stop exchanging routes of this address family with this neighbour"
    ),
    spec!(
        BgpAddressFamily,
        Modes::BGP,
        Modes::BOTH,
        [K("address-family"), K("ipv4")],
        "Configure the IPv4 unicast address family (its commands apply to the process)"
    ),
    spec!(
        BgpAddressFamily,
        Modes::BGP,
        Modes::BOTH,
        [K("address-family"), K("ipv4"), K("unicast")],
        "Configure the IPv4 unicast address family (its commands apply to the process)"
    ),
    spec!(
        BgpAddressFamily6,
        Modes::BGP,
        Modes::BOTH,
        [K("address-family"), K("ipv6")],
        "Configure the IPv6 unicast address family: which neighbours exchange IPv6 prefixes, and what is advertised"
    ),
    spec!(
        BgpAddressFamily6,
        Modes::BGP,
        Modes::BOTH,
        [K("address-family"), K("ipv6"), K("unicast")],
        "Configure the IPv6 unicast address family: which neighbours exchange IPv6 prefixes, and what is advertised"
    ),
    spec!(BgpExitAddressFamily, Modes::BGP, Modes::BOTH, [K("exit-address-family")], "Leave the address family"),
    spec!(
        BgpAddressFamilyOther,
        Modes::BGP,
        Modes::BOTH,
        [K("address-family"), Rest("<other address family>")],
        "Only IPv4 and IPv6 unicast and VPNv4 are simulated"
    ),
    spec!(
        ShowBgpIpv6Summary,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("unicast"), K("summary")],
        "Each neighbour's session state and IPv6 prefix count"
    ),
    spec!(
        ShowBgpIpv6Summary,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("summary")],
        "Each neighbour's session state and IPv6 prefix count"
    ),
    spec!(
        ShowBgpIpv6Table,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("unicast")],
        "Every IPv6 path BGP knows, the best of each prefix marked"
    ),
    spec!(
        ShowBgpIpv6Prefix,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("unicast"), Arg("X:X::X[/LEN]")],
        "The paths to one IPv6 destination or prefix"
    ),
    spec!(
        ShowBgpIpv6Neighbors,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("unicast"), K("neighbors")],
        "Every neighbour activated for IPv6, in detail"
    ),
    spec!(
        ShowBgpIpv6Neighbors,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("unicast"), K("neighbors"), Arg("A.B.C.D|X:X::X")],
        "One neighbour activated for IPv6, in detail"
    ),
    spec!(
        ShowBgpIpv6Advertised,
        EXECS,
        Modes::BOTH,
        [K("show"), K("bgp"), K("ipv6"), K("unicast"), K("neighbors"), Arg("A.B.C.D|X:X::X"), K("advertised-routes")],
        "The IPv6 prefixes this router sends one neighbour"
    ),
    spec!(
        BgpNeighborDistribute,
        Modes::BGP,
        Modes::BOTH,
        [K("neighbor"), Arg("A.B.C.D|NAME"), K("distribute-list"), Arg("<1-99>|NAME"), Arg("{in|out}")],
        "Filter the prefixes of this neighbour with a standard access list"
    ),
    spec!(
        NoBgpNeighborDistribute,
        Modes::BGP,
        Modes::BOTH,
        [K("no"), K("neighbor"), Arg("A.B.C.D|NAME"), K("distribute-list"), Arg("<1-99>|NAME"), Arg("{in|out}")],
        "Stop filtering this neighbour's prefixes with the list"
    ),
    spec!(Bandwidth, Modes::IF, Modes::BOTH, [K("bandwidth"), Arg("<1-10000000>")], "The bandwidth EIGRP's metric uses (kbit/s)"),
    spec!(NoBandwidth, Modes::IF, Modes::BOTH, [K("no"), K("bandwidth")], "Bandwidth from the port's speed again"),
    spec!(Delay, Modes::IF, Modes::BOTH, [K("delay"), Arg("<1-16777215>")], "The delay EIGRP's metric adds (tens of microseconds)"),
    spec!(NoDelay, Modes::IF, Modes::BOTH, [K("no"), K("delay")], "Delay from the port's type again"),
    spec!(RouterOspf, Modes::CONFIG, Modes::BOTH, [K("router"), K("ospf"), Arg("<1-65535>")], "Start or configure OSPF"),
    spec!(NoRouterOspf, Modes::CONFIG, Modes::BOTH, [K("no"), K("router"), K("ospf"), Arg("<1-65535>")], "Stop OSPF"),
    spec!(
        OspfNetwork,
        Modes::OSPF,
        Modes::BOTH,
        [K("network"), Arg("A.B.C.D"), Arg("WILDCARD"), K("area"), Arg("<0-4294967295>")],
        "Run OSPF on matching interfaces"
    ),
    spec!(
        NoOspfNetwork,
        Modes::OSPF,
        Modes::BOTH,
        [K("no"), K("network"), Arg("A.B.C.D"), Arg("WILDCARD"), K("area"), Arg("<0-4294967295>")],
        "Stop OSPF on matching interfaces"
    ),
    spec!(OspfRouterId, Modes::OSPF.or(Modes::OSPF6), Modes::BOTH, [K("router-id"), Arg("A.B.C.D")], "Set the router id"),
    spec!(NoOspfRouterId, Modes::OSPF.or(Modes::OSPF6), Modes::BOTH, [K("no"), K("router-id")], "Use the highest interface address"),
    spec!(OspfPassive, Modes::OSPF.or(Modes::OSPF6), Modes::BOTH, [K("passive-interface"), Rest("<interface>")], "Advertise but form no neighbours"),
    spec!(NoOspfPassive, Modes::OSPF.or(Modes::OSPF6), Modes::BOTH, [K("no"), K("passive-interface"), Rest("<interface>")], "Form neighbours again"),
    spec!(
        OspfDefaultOriginate,
        Modes::OSPF.or(Modes::OSPF6),
        Modes::BOTH,
        [K("default-information"), K("originate")],
        "Advertise this router's default route"
    ),
    spec!(
        NoOspfDefaultOriginate,
        Modes::OSPF.or(Modes::OSPF6),
        Modes::BOTH,
        [K("no"), K("default-information"), K("originate")],
        "Stop advertising the default route"
    ),
    spec!(ShowOspfNeighbor, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ospf"), K("neighbor")], "OSPF neighbours"),
    spec!(
        ShowOspfNeighbor,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("ospf"), K("neighbor"), Rest("{A.B.C.D | <interface>}")],
        "OSPF neighbours with one router ID, or on one interface"
    ),
    spec!(Ipv6RouterOspf, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("router"), K("ospf"), Arg("<1-65535>")], "Start or configure OSPFv3"),
    spec!(NoIpv6RouterOspf, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("router"), K("ospf"), Arg("<1-65535>")], "Stop OSPFv3"),
    spec!(
        Ipv6OspfArea,
        ANY_IF,
        Modes::BOTH,
        [K("ipv6"), K("ospf"), Arg("<1-65535>"), K("area"), Arg("<0-4294967295>")],
        "Run OSPFv3 on this interface"
    ),
    spec!(
        NoIpv6OspfArea,
        ANY_IF,
        Modes::BOTH,
        [K("no"), K("ipv6"), K("ospf"), Arg("<1-65535>"), K("area"), Arg("<0-4294967295>")],
        "Stop OSPFv3 on this interface"
    ),
    spec!(
        Ospfv3AuthIpsec,
        ANY_IF,
        Modes::BOTH,
        [K("ospfv3"), K("authentication"), K("ipsec"), K("spi"), Arg("<256-4294967295>"), Arg("{md5|sha1}"), Rest("[0] KEY")],
        "Protect OSPFv3 packets here with an AH header (the key is 32 hex digits for md5, 40 for sha1)"
    ),
    spec!(Ospfv3AuthNull, ANY_IF, Modes::BOTH, [K("ospfv3"), K("authentication"), K("null")], "No AH header here, whatever the area says"),
    spec!(NoOspfv3Auth, ANY_IF, Modes::BOTH, [K("no"), K("ospfv3"), K("authentication")], "Use the area's protection again"),
    spec!(
        Ospf6AreaAuthIpsec,
        Modes::OSPF6,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("authentication"), K("ipsec"), K("spi"), Arg("<256-4294967295>"), Arg("{md5|sha1}"), Rest("[0] KEY")],
        "Protect the OSPFv3 packets of every interface in the area with an AH header"
    ),
    spec!(
        Ospf6AreaAuthNull,
        Modes::OSPF6,
        Modes::BOTH,
        [K("area"), Arg("<0-4294967295>"), K("authentication"), K("null")],
        "No AH header in this area unless an interface sets one"
    ),
    spec!(
        NoOspf6AreaAuth,
        Modes::OSPF6,
        Modes::BOTH,
        [K("no"), K("area"), Arg("<0-4294967295>"), K("authentication")],
        "Take the area's OSPFv3 protection off"
    ),
    spec!(ShowIpv6OspfNeighbor, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("ospf"), K("neighbor")], "OSPFv3 neighbours"),
    spec!(Ipv6RouterEigrp, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("router"), K("eigrp"), Arg("<1-65535>")], "Start or configure EIGRP for IPv6"),
    spec!(NoIpv6RouterEigrp, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("router"), K("eigrp"), Arg("<1-65535>")], "Stop EIGRP for IPv6"),
    spec!(Ipv6EigrpIf, ANY_IF.or(Modes::LOOPBACK), Modes::BOTH, [K("ipv6"), K("eigrp"), Arg("<1-65535>")], "Run EIGRP for IPv6 on this interface"),
    spec!(NoIpv6EigrpIf, ANY_IF.or(Modes::LOOPBACK), Modes::BOTH, [K("no"), K("ipv6"), K("eigrp"), Arg("<1-65535>")], "Stop EIGRP for IPv6 here"),
    spec!(EigrpShutdown, Modes::EIGRP, Modes::BOTH, [K("shutdown")], "Keep the process configured but stopped"),
    spec!(NoEigrpShutdown, Modes::EIGRP, Modes::BOTH, [K("no"), K("shutdown")], "Run the process"),
    spec!(ShowIpv6EigrpNeighbors, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("eigrp"), K("neighbors")], "EIGRP for IPv6 neighbours"),
    spec!(
        ShowIpv6EigrpTopology,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ipv6"), K("eigrp"), K("topology")],
        "EIGRP for IPv6 successors and feasible successors"
    ),
    spec!(ShowIpv6EigrpInterfaces, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("eigrp"), K("interfaces")], "Interfaces running EIGRP for IPv6"),
    spec!(FhrpVrrpV3, Modes::CONFIG, Modes::BOTH, [K("fhrp"), K("version"), K("vrrp"), K("v3")], "Send VRRP version 3 advertisements (RFC 5798)"),
    spec!(NoFhrpVrrpV3, Modes::CONFIG, Modes::BOTH, [K("no"), K("fhrp"), K("version"), K("vrrp"), K("v3")], "Send VRRP version 2 advertisements"),
    spec!(VrrpIp, ANY_IF, Modes::BOTH, [K("vrrp"), Arg("<1-255>"), K("ip"), Arg("A.B.C.D")], "Share this gateway address with VRRP"),
    spec!(
        VrrpPriority,
        ANY_IF,
        Modes::BOTH,
        [K("vrrp"), Arg("<1-255>"), K("priority"), Arg("<1-254>")],
        "This router's VRRP priority (highest is master)"
    ),
    spec!(NoVrrpPriority, ANY_IF, Modes::BOTH, [K("no"), K("vrrp"), Arg("<1-255>"), K("priority")], "VRRP priority 100 again"),
    spec!(VrrpPreempt, ANY_IF, Modes::BOTH, [K("vrrp"), Arg("<1-255>"), K("preempt")], "Take over as master when better (the default)"),
    spec!(NoVrrpPreempt, ANY_IF, Modes::BOTH, [K("no"), K("vrrp"), Arg("<1-255>"), K("preempt")], "Leave a working master alone"),
    spec!(NoVrrp, ANY_IF, Modes::BOTH, [K("no"), K("vrrp"), Arg("<1-255>")], "Remove the VRRP group"),
    spec!(ShowVrrp, EXECS, Modes::BOTH, [K("show"), K("vrrp")], "VRRP groups and who is master"),
    spec!(ShowVrrp, EXECS, Modes::BOTH, [K("show"), K("vrrp"), Arg("{brief}")], "VRRP groups, one line each"),
    spec!(GlbpIp, ANY_IF, Modes::BOTH, [K("glbp"), Arg("<0-1023>"), K("ip"), Arg("A.B.C.D")], "Share this gateway address with GLBP"),
    spec!(
        GlbpPriority,
        ANY_IF,
        Modes::BOTH,
        [K("glbp"), Arg("<0-1023>"), K("priority"), Arg("<1-255>")],
        "This router's GLBP priority (highest is the gateway)"
    ),
    spec!(NoGlbpPriority, ANY_IF, Modes::BOTH, [K("no"), K("glbp"), Arg("<0-1023>"), K("priority")], "GLBP priority 100 again"),
    spec!(GlbpPreempt, ANY_IF, Modes::BOTH, [K("glbp"), Arg("<0-1023>"), K("preempt")], "Take over as active gateway when better"),
    spec!(NoGlbpPreempt, ANY_IF, Modes::BOTH, [K("no"), K("glbp"), Arg("<0-1023>"), K("preempt")], "Leave a working gateway alone (the default)"),
    spec!(
        GlbpBalancing,
        ANY_IF,
        Modes::BOTH,
        [K("glbp"), Arg("<0-1023>"), K("load-balancing"), Arg("{round-robin|host-dependent}")],
        "How hosts are shared among the forwarders"
    ),
    spec!(NoGlbp, ANY_IF, Modes::BOTH, [K("no"), K("glbp"), Arg("<0-1023>")], "Remove the GLBP group"),
    spec!(ShowGlbp, EXECS, Modes::BOTH, [K("show"), K("glbp")], "GLBP groups, gateway and forwarders"),
    spec!(ShowGlbp, EXECS, Modes::BOTH, [K("show"), K("glbp"), Arg("{brief}")], "GLBP groups, one line each"),
    spec!(ShowIpv6Ospf, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("ospf")], "OSPFv3 process"),
    spec!(ShowIpProtocols, EXECS, Modes::BOTH, [K("show"), K("ip"), K("protocols")], "Routing protocols running"),
    spec!(
        ShowIpProtocols,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("protocols"), Arg("summary")],
        "One line per routing protocol: router ID, interfaces, neighbours, routes"
    ),
    spec!(HelperAddress, IFS, Modes::ROUTER, [K("ip"), K("helper-address"), Arg("A.B.C.D")], "Relay DHCP requests to this server"),
    spec!(NoHelperAddress, IFS, Modes::ROUTER, [K("no"), K("ip"), K("helper-address"), Rest("[A.B.C.D]")], "Stop relaying (to one server)"),
    spec!(NoHelperAddress, IFS, Modes::ROUTER, [K("no"), K("ip"), K("helper-address")], "Stop relaying DHCP requests"),
    spec!(HelperAddress, Modes::SVI, Modes::SWITCH, [K("ip"), K("helper-address"), Arg("A.B.C.D")], "Relay DHCP requests to this server"),
    spec!(NoHelperAddress, Modes::SVI, Modes::SWITCH, [K("no"), K("ip"), K("helper-address"), Rest("[A.B.C.D]")], "Stop relaying (to one server)"),
    spec!(NoHelperAddress, Modes::SVI, Modes::SWITCH, [K("no"), K("ip"), K("helper-address")], "Stop relaying DHCP requests"),
    spec!(
        NoInterfaceVlan,
        Modes::CONFIG,
        Modes::SWITCH.or(Modes::CARD),
        [K("no"), K("interface"), K("vlan"), Arg("<1-4094>")],
        "Delete a VLAN interface"
    ),
    spec!(DefaultGateway, Modes::CONFIG, Modes::SWITCH, [K("ip"), K("default-gateway"), Arg("A.B.C.D")], "Gateway for the switch's own traffic"),
    spec!(NoDefaultGateway, Modes::CONFIG, Modes::SWITCH, [K("no"), K("ip"), K("default-gateway")], "Remove the gateway"),
    spec!(NoSwitchport, Modes::IF, Modes::SWITCH, [K("no"), K("switchport")], "Make this a routed port (multilayer switches)"),
    spec!(SwitchportOn, Modes::IF, Modes::SWITCH, [K("switchport")], "Make this a switch port again"),
    spec!(IpAddress, Modes::IF, Modes::SWITCH, [K("ip"), K("address"), Arg("A.B.C.D"), Arg("MASK")], "Address a routed port"),
    spec!(NoIpAddress, Modes::IF, Modes::SWITCH, [K("no"), K("ip"), K("address")], "Remove a routed port's address"),
    spec!(SwModeAccess, Modes::IF, Modes::SWITCH, [K("switchport"), K("mode"), K("access")], "Carry one VLAN, untagged"),
    spec!(SwModeTrunk, Modes::IF, Modes::SWITCH, [K("switchport"), K("mode"), K("trunk")], "Carry many VLANs, 802.1Q tagged"),
    spec!(
        SwModeDynAuto,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("mode"), K("dynamic"), K("auto")],
        "Become a trunk if the other end asks (DTP)"
    ),
    spec!(
        SwModeDynDesirable,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("mode"), K("dynamic"), K("desirable")],
        "Ask the other end to trunk (DTP)"
    ),
    spec!(SwNonegotiate, Modes::IF, Modes::SWITCH, [K("switchport"), K("nonegotiate")], "Send no DTP messages"),
    spec!(NoSwNonegotiate, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("nonegotiate")], "Send DTP messages again"),
    spec!(SwAccessVlan, Modes::IF, Modes::SWITCH, [K("switchport"), K("access"), K("vlan"), Arg("<1-4094>")], "Set the access VLAN"),
    spec!(NoSwAccessVlan, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("access"), K("vlan")], "Back to VLAN 1"),
    spec!(
        SwNativeVlan,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("trunk"), K("native"), K("vlan"), Arg("<1-4094>")],
        "Set the untagged trunk VLAN"
    ),
    spec!(NoSwNativeVlan, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("trunk"), K("native"), K("vlan")], "Back to native VLAN 1"),
    spec!(
        SwAllowed,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("trunk"), K("allowed"), K("vlan"), Rest("{all|none|add|remove} <list>")],
        "Set the trunk's VLANs"
    ),
    spec!(NoSwAllowed, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("trunk"), K("allowed"), K("vlan")], "Allow every VLAN"),
    spec!(Encapsulation, Modes::SUBIF, Modes::ROUTER, [K("encapsulation"), K("dot1q"), Arg("<1-4094>")], "Bind the subinterface to a VLAN"),
    spec!(VlanName, Modes::VLAN, Modes::SWITCH, [K("name"), Rest("WORD")], "Name the VLAN"),
    spec!(NoVlanName, Modes::VLAN, Modes::SWITCH, [K("no"), K("name")], "Back to the default name"),
    spec!(
        EnableSecret,
        Modes::CONFIG,
        Modes::BOTH,
        [K("enable"), K("secret"), Rest("[0|5] PASSWORD")],
        "Protect privileged mode with a hashed password"
    ),
    spec!(EnablePassword, Modes::CONFIG, BOTH_FW, [K("enable"), K("password"), Rest("[0|7] PASSWORD")], "Protect privileged mode with a password"),
    spec!(NoEnableSecret, Modes::CONFIG, Modes::BOTH, [K("no"), K("enable"), K("secret")], "Remove the enable secret"),
    spec!(NoEnablePassword, Modes::CONFIG, BOTH_FW, [K("no"), K("enable"), K("password")], "Remove the enable password"),
    spec!(LineConsole, Modes::CONFIG, Modes::BOTH, [K("line"), K("console"), Arg("0")], "Configure the console line"),
    spec!(LineVty, Modes::CONFIG, Modes::BOTH, [K("line"), K("vty"), Rest("<first> [<last>]")], "Configure the remote-access lines"),
    spec!(LineAsync, Modes::CONFIG, Modes::ROUTER, [K("line"), Arg("<1-16>")], "Configure one asynchronous line of an octal card"),
    spec!(
        LineAsync,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("line"), Arg("<first>"), Arg("<last>")],
        "Configure a range of asynchronous lines of an octal card"
    ),
    spec!(LinePassword, Modes::LINE, Modes::BOTH, [K("password"), Rest("[0|7] PASSWORD")], "Set the line password"),
    spec!(NoLinePassword, Modes::LINE, Modes::BOTH, [K("no"), K("password")], "Remove the line password"),
    spec!(Login, Modes::LINE, Modes::BOTH, [K("login")], "Ask for the line password"),
    spec!(NoLogin, Modes::LINE, Modes::BOTH, [K("no"), K("login")], "Don't ask for a password"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("exec-timeout"), Rest("<minutes> [<seconds>]")], "Minutes of silence after which the session is closed"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("exec-timeout")], "Return this setting to its default"),
    spec!(Accepted, Modes::LINE, Modes::BOTH, [K("logging"), K("synchronous")], "Keep messages from breaking your typing (accepted)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("service"), K("sequence-numbers")], "Number every log message"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("service"), K("sequence-numbers")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("service"), K("tcp-keepalives-in")], "Probe incoming TCP sessions so dead ones are dropped"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("service"), K("tcp-keepalives-in")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("service"), K("tcp-keepalives-out")], "Probe outgoing TCP sessions so dead ones are dropped"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("service"), K("tcp-keepalives-out")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("service"), K("pad")], "Allow packet assembly for X.25 terminals (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("service"), K("pad")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("service"), K("dhcp")], "Answer DHCP requests and relay them (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("service"), K("dhcp")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("classless")], "Send packets for a missing subnet to the default route (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("classless")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("subnet-zero")], "Allow the all-zeros subnet (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("subnet-zero")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("cef")], "Forward with the express forwarding table (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("cef")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("cef")], "Forward IPv6 with the express forwarding table"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("cef")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("source-route")], "Process packets that carry a source route (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("source-route")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("gratuitous-arps")], "Answer gratuitous ARP and send it on address changes (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("gratuitous-arps")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("multicast-routing")], "Route IPv6 multicast"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("multicast-routing")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("tcp"), K("synwait-time"), Arg("<5-300>")], "Seconds to wait for a TCP connection to open"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("tcp"), K("synwait-time")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("tcp"), K("window-size"), Arg("<68-1073741823>")], "The TCP receive window in bytes"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("tcp"), K("window-size")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("tcp"), K("path-mtu-discovery")], "Find the largest segment a path carries"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("tcp"), K("path-mtu-discovery")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("icmp"), K("rate-limit"), K("unreachable"), Arg("<1-4294967295>")],
        "Milliseconds between ICMP unreachables"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("icmp"), K("rate-limit"), K("unreachable")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("ssh"), K("source-interface"), Rest("INTERFACE")], "Interface whose address SSH clients use"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("ssh"), K("source-interface")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("tftp"), K("source-interface"), Rest("INTERFACE")],
        "Interface whose address TFTP transfers use"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("tftp"), K("source-interface")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("ftp"), K("source-interface"), Rest("INTERFACE")],
        "Interface whose address FTP transfers use"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("ftp"), K("source-interface")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("telnet"), K("source-interface"), Rest("INTERFACE")],
        "Interface whose address Telnet clients use"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("telnet"), K("source-interface")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("http"), K("port"), Arg("<1-65535>")], "TCP port of the web server"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("http"), K("port")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("dhcp"), K("ping"), K("packets"), Arg("<0-10>")],
        "Pings sent to test an address before it is offered"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("dhcp"), K("ping"), K("packets")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("dhcp"), K("conflict"), K("logging")], "Log the addresses found already in use (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("dhcp"), K("conflict"), K("logging")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("dhcp"), K("bootp"), K("ignore")], "Ignore BOOTP requests"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("dhcp"), K("bootp"), K("ignore")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("access-list"), K("logging"), K("interval"), Arg("<0-2147483647>")],
        "Milliseconds between logged access list matches"
    ),
    spec!(
        NoKnob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("access-list"), K("logging"), K("interval")],
        "Return this setting to its default"
    ),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("access-list"), K("log-update"), K("threshold"), Arg("<1-2147483647>")],
        "Matches that trigger a log update"
    ),
    spec!(
        NoKnob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("access-list"), K("log-update"), K("threshold")],
        "Return this setting to its default"
    ),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("hop-limit"), Arg("<1-255>")], "Hop limit of the IPv6 packets this device sends"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("hop-limit")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("icmp"), K("error-interval"), Arg("<0-2147483647>")], "Milliseconds between ICMPv6 errors"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("icmp"), K("error-interval")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ip"), K("device"), K("tracking")], "Track the hosts seen on access ports"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("device"), K("tracking")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("cdp"), K("advertise-v2")], "Send version 2 CDP advertisements (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("cdp"), K("advertise-v2")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("cdp"), K("timer"), Arg("<5-254>")], "Seconds between CDP advertisements"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("cdp"), K("timer")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("cdp"), K("holdtime"), Arg("<10-255>")], "Seconds a neighbour keeps what CDP told it"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("cdp"), K("holdtime")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("cdp"), K("source-interface"), Rest("INTERFACE")], "Interface whose address CDP advertises"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("cdp"), K("source-interface")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("lldp"), K("holdtime"), Arg("<0-65535>")], "Seconds a neighbour keeps what LLDP told it"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("lldp"), K("holdtime")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("lldp"), K("timer"), Arg("<5-65534>")], "Seconds between LLDP advertisements"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("lldp"), K("timer")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("lldp"), K("reinit"), Arg("<1-10>")], "Seconds LLDP waits before it starts again"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("lldp"), K("reinit")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("source"), Rest("INTERFACE")], "Interface whose address NTP packets use"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("source")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("max-associations"), Arg("<0-4294967295>")], "Most NTP peers and clients"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("max-associations")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("logging")], "Log NTP events"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("logging")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("ntp"), K("passive")], "Accept peers that ask for symmetric mode"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("ntp"), K("passive")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("trap-source"), Rest("INTERFACE")], "Interface whose address traps come from"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("trap-source")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("chassis-id"), Rest("TEXT")], "The chassis serial text SNMP reports"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("chassis-id")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("ifindex"), K("persist")], "Keep interface numbers across reloads"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("ifindex"), K("persist")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("packetsize"), Arg("<484-17940>")], "Largest SNMP packet in bytes"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("packetsize")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("queue-length"), Arg("<1-1000>")], "Traps held for each manager"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("queue-length")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("system-shutdown")], "Let SNMP managers reload this device"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("system-shutdown")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("trap-timeout"), Arg("<1-1000>")], "Seconds to retry sending a trap"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("trap-timeout")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("logging"), K("source-interface"), Rest("INTERFACE")],
        "Interface whose address log messages come from"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("source-interface")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("logging"), K("facility"), Arg("WORD")], "Syslog facility sent to servers"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("facility")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("logging"), K("history"), Arg("LEVEL")], "Most detailed severity kept for SNMP"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("history")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("logging"), K("history"), K("size"), Arg("<1-500>")], "Messages kept for SNMP"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("history"), K("size")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("logging"), K("rate-limit"), Rest("<messages> [except <LEVEL>]")], "Messages per second let through"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("rate-limit")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::BOTH,
        [K("logging"), K("origin-id"), Rest("{hostname|ip A.B.C.D|string TEXT}")],
        "Identifier sent with each log message"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("origin-id")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("logging"), K("queue-limit"), Arg("<1-2147483647>")], "Messages queued for the syslog servers"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("logging"), K("queue-limit")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("clock"), K("calendar-valid")], "Treat the hardware calendar as the time source"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("clock"), K("calendar-valid")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("tacacs-server"), K("directed-request")], "Allow user@server to pick a TACACS+ server"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("tacacs-server"), K("directed-request")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("radius-server"), K("timeout"), Arg("<1-1000>")], "Seconds to wait for a RADIUS answer"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("radius-server"), K("timeout")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("radius-server"), K("retransmit"), Arg("<0-100>")], "Times a RADIUS request is sent again"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("radius-server"), K("retransmit")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("radius-server"), K("deadtime"), Arg("<0-1440>")], "Minutes a silent RADIUS server is skipped"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("radius-server"), K("deadtime")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::BOTH, [K("tacacs-server"), K("timeout"), Arg("<1-1000>")], "Seconds to wait for a TACACS+ answer"),
    spec!(NoKnob, Modes::CONFIG, Modes::BOTH, [K("no"), K("tacacs-server"), K("timeout")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("backbonefast")], "Recover quickly from an indirect link failure"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("spanning-tree"), K("backbonefast")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("uplinkfast")], "Recover quickly when the root port fails"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("spanning-tree"), K("uplinkfast")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("logging")], "Log spanning tree state changes"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("spanning-tree"), K("logging")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("extend"), K("system-id")], "Put the VLAN number in the bridge priority (on)"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("spanning-tree"), K("extend"), K("system-id")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("pathcost"), K("method"), Arg("{long|short}")], "Width of the port costs"),
    spec!(
        NoKnob,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("pathcost"), K("method"), Arg("{long|short}")],
        "Return this setting to its default"
    ),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("transmit"), K("hold-count"), Arg("<1-20>")], "BPDUs sent per second at most"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("spanning-tree"), K("transmit"), K("hold-count")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("etherchannel"), K("guard"), K("misconfig")],
        "Warn about a misconfigured EtherChannel (on)"
    ),
    spec!(
        NoKnob,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("etherchannel"), K("guard"), K("misconfig")],
        "Turn this off (it is on by default)"
    ),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("udld"), K("recovery")], "Bring a UDLD-disabled port back on a timer"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("udld"), K("recovery")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("mac"), K("address-table"), K("aging-time"), Arg("<0-1000000>")],
        "Seconds a learned address is kept (0: forever)"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("mac"), K("address-table"), K("aging-time")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("mac-address-table"), K("aging-time"), Arg("<0-1000000>")],
        "Seconds a learned address is kept (0: forever)"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("mac-address-table"), K("aging-time")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("system"), K("mtu"), Arg("<1500-1998>")], "Largest frame on the Fast Ethernet ports"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("system"), K("mtu")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("system"), K("mtu"), K("jumbo"), Arg("<1500-9000>")], "Largest frame on the Gigabit ports"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("system"), K("mtu"), K("jumbo")], "Return this setting to its default"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("system"), K("mtu"), K("routing"), Arg("<1500-1998>")], "Largest routed packet"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("system"), K("mtu"), K("routing")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("load-interval"), Arg("<30-600>")], "Seconds the rate counters average over"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("load-interval")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("carrier-delay"), Rest("<seconds>|msec <ms>")], "Wait before a link change is reported"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("carrier-delay")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("redirects")], "Send ICMP redirects (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("redirects")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("unreachables")], "Send ICMP unreachables (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("unreachables")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("directed-broadcast")], "Forward directed broadcasts to the subnet"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("directed-broadcast")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("mask-reply")], "Answer ICMP mask requests"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("mask-reply")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("route-cache")], "Fast switch the packets of this interface (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("route-cache")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("mroute-cache")], "Fast switch multicast of this interface (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("mroute-cache")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("virtual-reassembly")], "Reassemble fragments before inspecting them"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("virtual-reassembly")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("local-proxy-arp")], "Answer ARP for hosts on the same subnet"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("local-proxy-arp")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("split-horizon")], "Do not advertise a route out of the interface it came from (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("split-horizon")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ipv6"), K("redirects")], "Send ICMPv6 redirects (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ipv6"), K("redirects")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ipv6"), K("unreachables")], "Send ICMPv6 unreachables (on)"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ipv6"), K("unreachables")], "Turn this off (it is on by default)"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ipv6"), K("mtu"), Arg("<1280-65535>")], "Largest IPv6 packet on this interface"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ipv6"), K("mtu")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("negotiation"), K("auto")], "Negotiate speed and flow control"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("negotiation"), K("auto")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("media-type"), Arg("{rj45|sfp|auto-select}")], "Connector in use on a dual-media port"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("media-type"), Arg("{rj45|sfp|auto-select}")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("tx-ring-limit"), Arg("<1-32768>")], "Packets the transmit ring holds"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("tx-ring-limit")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("max-reserved-bandwidth"), Arg("<1-100>")], "Percent of the bandwidth queueing may reserve"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("max-reserved-bandwidth")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("fair-queue")], "Share the link between flows"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("fair-queue")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("random-detect")], "Drop packets early when a queue fills"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("random-detect")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::SWITCH, [K("power"), K("efficient-ethernet")], "Save power when the link is idle"),
    spec!(NoKnob, KNOB_IF, Modes::SWITCH, [K("no"), K("power"), K("efficient-ethernet")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::SWITCH, [K("channel-protocol"), Arg("{lacp|pagp}")], "Protocol that bundles this port"),
    spec!(NoKnob, KNOB_IF, Modes::SWITCH, [K("no"), K("channel-protocol"), Arg("{lacp|pagp}")], "Return this setting to its default"),
    spec!(
        StormLevel,
        KNOB_IF,
        Modes::SWITCH,
        [K("storm-control"), Arg("{broadcast|multicast|unicast}"), K("level"), Rest("{<0.00-100.00>|bps N|pps N} [FALLING]")],
        "Level of this kind of traffic (percent of the link, bits or packets a second) above which the excess is dropped; a second level says when the storm ends"
    ),
    spec!(
        NoStormLevel,
        KNOB_IF,
        Modes::SWITCH,
        [K("no"), K("storm-control"), Arg("{broadcast|multicast|unicast}"), K("level")],
        "No limit for this kind of traffic"
    ),
    spec!(
        StormAction,
        KNOB_IF,
        Modes::SWITCH,
        [K("storm-control"), K("action"), Arg("{shutdown|trap}")],
        "Err-disable the port, or log the storm, when a level is passed"
    ),
    spec!(NoStormAction, KNOB_IF, Modes::SWITCH, [K("no"), K("storm-control"), K("action"), Arg("{shutdown|trap}")], "Only drop the excess"),
    spec!(NoStormAction, KNOB_IF, Modes::SWITCH, [K("no"), K("storm-control"), K("action")], "Only drop the excess"),
    spec!(
        UdldGlobal,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("udld"), Arg("{enable|aggressive}")],
        "Run UDLD on every port that has no setting of its own (aggressive also shuts a port whose neighbour falls silent)"
    ),
    spec!(
        NoUdldGlobal,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("udld"), Arg("{enable|aggressive}")],
        "Stop running UDLD on the ports that have no setting of their own"
    ),
    spec!(
        UdldMessageTime,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("udld"), K("message"), K("time"), Arg("<1-90>")],
        "Seconds between UDLD probes (15 by default)"
    ),
    spec!(UdldReset, Modes::EXEC, Modes::SWITCH, [K("udld"), K("reset")], "Bring back the ports UDLD shut down"),
    spec!(
        UdldPort,
        KNOB_IF,
        Modes::SWITCH,
        [K("udld"), K("port")],
        "Detect one-way links on this port: probes are sent and heard, and a one-way link shuts the port"
    ),
    spec!(
        UdldPortAggressive,
        KNOB_IF,
        Modes::SWITCH,
        [K("udld"), K("port"), K("aggressive")],
        "As `udld port`, and a neighbour that was heard and goes silent shuts the port too"
    ),
    spec!(NoUdldPort, KNOB_IF, Modes::SWITCH, [K("no"), K("udld"), K("port")], "No UDLD on this port, whatever the switch-wide setting says"),
    spec!(
        NoUdldPort,
        KNOB_IF,
        Modes::SWITCH,
        [K("no"), K("udld"), K("port"), K("aggressive")],
        "No UDLD on this port, whatever the switch-wide setting says"
    ),
    spec!(ShowUdld, EXECS, Modes::SWITCH, [K("show"), K("udld")], "Each UDLD port, its neighbour and whether the link works both ways"),
    spec!(ShowUdld, EXECS, Modes::SWITCH, [K("show"), K("udld"), Rest("<interface>")], "One port's UDLD state"),
    spec!(ShowStormControl, EXECS, Modes::SWITCH, [K("show"), K("storm-control")], "Each port's storm-control levels and what it measured"),
    spec!(
        ShowStormControl,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("storm-control"), Rest("<interface>|broadcast|multicast|unicast")],
        "One port's, or one kind of traffic's, storm-control state"
    ),
    spec!(Knob, KNOB_IF, Modes::SWITCH, [K("switchport"), K("protected")], "Do not forward to other protected ports"),
    spec!(NoKnob, KNOB_IF, Modes::SWITCH, [K("no"), K("switchport"), K("protected")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::SWITCH, [K("switchport"), K("block"), Arg("{unicast|multicast}")], "Do not flood unknown traffic out of this port"),
    spec!(NoKnob, KNOB_IF, Modes::SWITCH, [K("no"), K("switchport"), K("block"), Arg("{unicast|multicast}")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("arp"), K("timeout"), Arg("<0-2147483>")], "Seconds an ARP entry lives"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("arp"), K("timeout")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("crc"), Arg("{16|32}")], "Width of the serial checksum"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("crc"), Arg("{16|32}")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("invert-transmit")], "Invert the transmit clock"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("invert-transmit")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("down-when-looped")], "Take the interface down when the line is looped"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("down-when-looped")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("transmit-delay"), Arg("<0-65535>")], "Flag bytes between frames"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("transmit-delay")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("ignore-dcd")], "Ignore the carrier detect signal"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("ignore-dcd")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("nrzi-encoding")], "Use NRZI line coding"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("nrzi-encoding")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("loopback")], "Loop the serial line back on itself"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("loopback")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("modem"), Arg("{inout|in|out}")], "Let a modem or a reverse Telnet use this line (kept, not simulated)"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("modem"), Arg("{inout|in|out}")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("exec")], "Start an EXEC session on this line (on)"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("exec")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("session-timeout"), Arg("<0-35791>")], "Minutes an outgoing session may sit idle before it is closed"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("session-timeout")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("absolute-timeout"), Arg("<0-35791>")], "Minutes after which the line logs out"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("absolute-timeout")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("rotary"), Arg("<1-99>")], "Rotary group of this line"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("rotary")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("location"), Rest("TEXT")], "Where the line leads"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("location")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("autocommand"), Rest("COMMAND")], "Command to run when a user logs in"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("autocommand")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("escape-character"), Arg("CHAR")], "Key that ends a session"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("escape-character")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("terminal-type"), Arg("WORD")], "Terminal type of the line"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("terminal-type")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("stopbits"), Arg("{1|1.5|2}")], "Stop bits of the serial line"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("stopbits"), Arg("{1|1.5|2}")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("databits"), Arg("{5|6|7|8}")], "Data bits of the serial line"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("databits"), Arg("{5|6|7|8}")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("parity"), Arg("{none|even|odd|space|mark}")], "Parity of the serial line"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("parity"), Arg("{none|even|odd|space|mark}")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("flowcontrol"), Arg("{none|hardware|software}")], "Flow control of the serial line"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("flowcontrol"), Arg("{none|hardware|software}")], "Return this setting to its default"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("motd-banner")], "Show the message of the day on this line (on)"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("motd-banner")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("exec-banner")], "Show the EXEC banner on this line (on)"),
    spec!(NoKnob, Modes::LINE, Modes::BOTH, [K("no"), K("exec-banner")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::LINE, Modes::BOTH, [K("transport"), K("output"), Arg("{all|none|telnet|ssh}")], "Protocols the line may open"),
    spec!(
        NoKnob,
        Modes::LINE,
        Modes::BOTH,
        [K("no"), K("transport"), K("output"), Arg("{all|none|telnet|ssh}")],
        "Return this setting to its default"
    ),
    spec!(
        Knob,
        Modes::LINE,
        Modes::BOTH,
        [K("transport"), K("preferred"), Arg("{all|none|telnet|ssh}")],
        "Protocol assumed for a host name typed alone"
    ),
    spec!(
        NoKnob,
        Modes::LINE,
        Modes::BOTH,
        [K("no"), K("transport"), K("preferred"), Arg("{all|none|telnet|ssh}")],
        "Return this setting to its default"
    ),
    spec!(Knob, Modes::RIP, Modes::BOTH, [K("maximum-paths"), Arg("<1-32>")], "Most equal-cost routes RIP installs"),
    spec!(NoKnob, Modes::RIP, Modes::BOTH, [K("no"), K("maximum-paths")], "Return this setting to its default"),
    spec!(Knob, Modes::RIP, Modes::BOTH, [K("distance"), Arg("<1-255>")], "Administrative distance of RIP routes"),
    spec!(NoKnob, Modes::RIP, Modes::BOTH, [K("no"), K("distance")], "Return this setting to its default"),
    spec!(Knob, Modes::RIP, Modes::BOTH, [K("output-delay"), Arg("<8-50>")], "Milliseconds between the packets of an update"),
    spec!(NoKnob, Modes::RIP, Modes::BOTH, [K("no"), K("output-delay")], "Return this setting to its default"),
    spec!(Knob, Modes::RIP, Modes::BOTH, [K("validate-update-source")], "Accept updates only from a neighbour on the same subnet (on)"),
    spec!(NoKnob, Modes::RIP, Modes::BOTH, [K("no"), K("validate-update-source")], "Turn this off (it is on by default)"),
    spec!(Knob, Modes::EIGRP, Modes::BOTH, [K("eigrp"), K("stub")], "Act as a stub router that advertises only what it is told to"),
    spec!(NoKnob, Modes::EIGRP, Modes::BOTH, [K("no"), K("eigrp"), K("stub")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::EIGRP,
        Modes::BOTH,
        [K("eigrp"), K("stub"), Rest("[connected] [static] [summary] [receive-only] [redistributed]")],
        "Act as a stub router that advertises only the routes named"
    ),
    spec!(NoKnob, Modes::EIGRP, Modes::BOTH, [K("no"), K("eigrp"), K("stub")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::EIGRP,
        Modes::BOTH,
        [K("distance"), K("eigrp"), Arg("<1-255>"), Arg("<1-255>")],
        "Administrative distances of internal and external EIGRP routes"
    ),
    spec!(NoKnob, Modes::EIGRP, Modes::BOTH, [K("no"), K("distance"), K("eigrp")], "Return this setting to its default"),
    spec!(Knob, Modes::EIGRP, Modes::BOTH, [K("eigrp"), K("log-neighbor-changes")], "Log the neighbours that come and go"),
    spec!(NoKnob, Modes::EIGRP, Modes::BOTH, [K("no"), K("eigrp"), K("log-neighbor-changes")], "Return this setting to its default"),
    spec!(
        Knob,
        Modes::EIGRP,
        Modes::BOTH,
        [K("metric"), K("weights"), Arg("<0-8>"), Arg("<0-255>"), Arg("<0-255>"), Arg("<0-255>"), Arg("<0-255>"), Arg("<0-255>")],
        "The K values of the metric"
    ),
    spec!(NoKnob, Modes::EIGRP, Modes::BOTH, [K("no"), K("metric"), K("weights")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("ip"), K("rip"), K("send"), K("version"), Rest("{1|2|1 2}")], "RIP versions this interface sends"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("ip"), K("rip"), K("send"), K("version")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("ip"), K("rip"), K("receive"), K("version"), Rest("{1|2|1 2}")], "RIP versions this interface accepts"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("ip"), K("rip"), K("receive"), K("version")], "Return this setting to its default"),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("ip"), K("rip"), K("authentication"), K("mode"), Arg("{md5|text}")],
        "How RIP updates are authenticated here"
    ),
    spec!(
        NoKnob,
        KNOB_IF,
        Modes::ROUTER,
        [K("no"), K("ip"), K("rip"), K("authentication"), K("mode"), Arg("{md5|text}")],
        "Return this setting to its default"
    ),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("ip"), K("rip"), K("authentication"), K("key-chain"), Arg("WORD")],
        "The key chain that authenticates RIP updates here"
    ),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("ip"), K("rip"), K("authentication"), K("key-chain")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("ip"), K("rip"), K("v2-broadcast")], "Send RIP version 2 updates as broadcasts"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("ip"), K("rip"), K("v2-broadcast")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("ip"), K("rip"), K("triggered")], "Send RIP updates only when the table changes"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("ip"), K("rip"), K("triggered")], "Return this setting to its default"),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("ip"), K("bandwidth-percent"), K("eigrp"), Arg("<1-65535>"), Arg("<1-999999>")],
        "Percent of the bandwidth EIGRP may use"
    ),
    spec!(
        NoKnob,
        KNOB_IF,
        Modes::ROUTER,
        [K("no"), K("ip"), K("bandwidth-percent"), K("eigrp"), Arg("<1-65535>")],
        "Return this setting to its default"
    ),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("ip"), K("authentication"), K("mode"), K("eigrp"), Arg("<1-65535>"), K("md5")],
        "Sign EIGRP packets here with MD5"
    ),
    spec!(
        NoKnob,
        KNOB_IF,
        Modes::ROUTER,
        [K("no"), K("ip"), K("authentication"), K("mode"), K("eigrp"), Arg("<1-65535>"), K("md5")],
        "Return this setting to its default"
    ),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("ip"), K("authentication"), K("key-chain"), K("eigrp"), Arg("<1-65535>"), Arg("WORD")],
        "The key chain that signs EIGRP packets here"
    ),
    spec!(
        NoKnob,
        KNOB_IF,
        Modes::ROUTER,
        [K("no"), K("ip"), K("authentication"), K("key-chain"), K("eigrp"), Arg("<1-65535>")],
        "Return this setting to its default"
    ),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("timers"), Arg("<1-254>"), Arg("<1-254>")],
        "HSRP hello and hold times in seconds"
    ),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("timers")], "Return this setting to its default"),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("timers"), K("msec"), Rest("<15-999> msec <50-3000>")],
        "HSRP hello and hold times in milliseconds"
    ),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("timers"), K("msec")], "Return this setting to its default"),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("authentication"), Rest("[text|md5 key-string] KEY")],
        "HSRP authentication string"
    ),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("authentication")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("standby"), Arg("<0-255>"), K("name"), Arg("WORD")], "A name for the HSRP group"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("name")], "Return this setting to its default"),
    spec!(
        Knob,
        KNOB_IF,
        Modes::ROUTER,
        [K("standby"), Arg("<0-255>"), K("preempt"), K("delay"), K("minimum"), Arg("<0-3600>")],
        "Seconds to wait before taking over"
    ),
    spec!(
        NoKnob,
        KNOB_IF,
        Modes::ROUTER,
        [K("no"), K("standby"), Arg("<0-255>"), K("preempt"), K("delay"), K("minimum")],
        "Return this setting to its default"
    ),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("standby"), Arg("<0-255>"), K("mac-address"), Arg("H.H.H")], "The virtual MAC address of the HSRP group"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("mac-address")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("standby"), Arg("<0-255>"), K("follow"), Arg("WORD")], "Follow another HSRP group"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), Arg("<0-255>"), K("follow")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("standby"), K("use-bia")], "Use the interface MAC address as the virtual one"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("standby"), K("use-bia")], "Return this setting to its default"),
    spec!(Knob, KNOB_IF, Modes::ROUTER, [K("vrrp"), Arg("<1-255>"), K("description"), Rest("TEXT")], "A note on the VRRP group"),
    spec!(NoKnob, KNOB_IF, Modes::ROUTER, [K("no"), K("vrrp"), Arg("<1-255>"), K("description")], "Return this setting to its default"),
    spec!(Ipv6AccessList, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("access-list"), Arg("WORD")], "Create or edit an IPv6 access list"),
    spec!(NoIpv6AccessList, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("access-list"), Arg("WORD")], "Delete an IPv6 access list"),
    spec!(Acl6EntryLine, Modes::ACL6, Modes::ROUTER, [K("permit"), Rest("{ipv6|icmp|tcp|udp} <src> [port] <dst> [port]")], "Allow matching packets"),
    spec!(Acl6EntryLine, Modes::ACL6, Modes::ROUTER, [K("deny"), Rest("{ipv6|icmp|tcp|udp} <src> [port] <dst> [port]")], "Drop matching packets"),
    spec!(NoAcl6EntryLine, Modes::ACL6, Modes::ROUTER, [K("no"), Rest("{permit|deny} ...")], "Remove a line"),
    spec!(
        TrafficFilter,
        ANY_IF,
        Modes::BOTH,
        [K("ipv6"), K("traffic-filter"), Arg("WORD"), Arg("{in|out}")],
        "Filter IPv6 packets with an access list"
    ),
    spec!(NoTrafficFilter, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("traffic-filter"), Arg("WORD"), Arg("{in|out}")], "Stop filtering"),
    spec!(
        Ipv6DhcpRelay,
        ANY_IF,
        Modes::BOTH,
        [K("ipv6"), K("dhcp"), K("relay"), K("destination"), Arg("X:X::X")],
        "Pass this interface's DHCPv6 clients on to a server"
    ),
    spec!(
        NoIpv6DhcpRelay,
        ANY_IF,
        Modes::BOTH,
        [K("no"), K("ipv6"), K("dhcp"), K("relay"), K("destination"), Arg("X:X::X")],
        "Stop relaying to that server"
    ),
    spec!(ShowIpv6AccessList, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("access-list")], "IPv6 access lists and their matches"),
    spec!(AccessClass, Modes::LINE, Modes::BOTH, [K("access-class"), Arg("<1-99>|WORD"), K("in")], "Only logins this list permits (vty lines)"),
    spec!(NoAccessClass, Modes::LINE, Modes::BOTH, [K("no"), K("access-class"), Rest("[list in]")], "Remove the login filter"),
    spec!(TransportInput, Modes::LINE, Modes::BOTH, [K("transport"), K("input"), Rest("{ssh|telnet|all|none}")], "Protocols remote logins may use"),
    spec!(LoginLocal, Modes::LINE, Modes::BOTH, [K("login"), K("local")], "Ask for a username and password (username lines)"),
    spec!(AaaNewModel, Modes::CONFIG, Modes::BOTH, [K("aaa"), K("new-model")], "Check logins with AAA method lists"),
    spec!(NoAaaNewModel, Modes::CONFIG, Modes::BOTH, [K("no"), K("aaa"), K("new-model")], "Back to line passwords and login local"),
    spec!(
        AaaLogin,
        Modes::CONFIG,
        Modes::BOTH,
        [K("aaa"), K("authentication"), K("login"), K("default"), Rest("{group radius|local} ...")],
        "How logins are checked, in order"
    ),
    spec!(NoAaaLogin, Modes::CONFIG, Modes::BOTH, [K("no"), K("aaa"), K("authentication"), K("login"), K("default")], "Local users only"),
    spec!(
        RadiusHost,
        Modes::CONFIG,
        Modes::BOTH,
        [K("radius-server"), K("host"), Arg("A.B.C.D"), K("key"), Arg("WORD")],
        "A RADIUS server and the secret shared with it"
    ),
    spec!(NoRadiusHost, Modes::CONFIG, Modes::BOTH, [K("no"), K("radius-server"), K("host"), Arg("A.B.C.D")], "Forget a RADIUS server"),
    spec!(
        TacacsHost,
        Modes::CONFIG,
        Modes::BOTH,
        [K("tacacs-server"), K("host"), Arg("A.B.C.D"), K("key"), Arg("WORD")],
        "A TACACS+ server and the key shared with it"
    ),
    spec!(
        SnmpCommunity,
        Modes::CONFIG,
        Modes::BOTH,
        [K("snmp-server"), K("community"), Arg("WORD"), Arg("{ro|rw}")],
        "Let SNMP managers read (ro) or change (rw) this device"
    ),
    spec!(NoSnmpCommunity, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("community"), Arg("WORD")], "Forget an SNMP community"),
    spec!(SnmpLocation, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("location"), Rest("TEXT")], "Where the device is (sysLocation)"),
    spec!(SnmpContact, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("contact"), Rest("TEXT")], "Who looks after it (sysContact)"),
    spec!(ShowSnmp, EXECS, Modes::BOTH, [K("show"), K("snmp")], "SNMP agent settings"),
    spec!(
        SnmpHost,
        Modes::CONFIG,
        Modes::BOTH,
        [K("snmp-server"), K("host"), Arg("A.B.C.D"), Rest("[version 2c] COMMUNITY")],
        "Send SNMP traps to a manager"
    ),
    spec!(NoSnmpHost, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("host"), Arg("A.B.C.D")], "Stop sending traps to a manager"),
    spec!(
        NoSnmpHost,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("snmp-server"), K("host"), Arg("A.B.C.D"), Rest("...")],
        "Stop sending traps to a manager"
    ),
    spec!(SnmpTraps, Modes::CONFIG, Modes::BOTH, [K("snmp-server"), K("enable"), K("traps")], "Send every supported trap"),
    spec!(
        SnmpTraps,
        Modes::CONFIG,
        Modes::BOTH,
        [K("snmp-server"), K("enable"), K("traps"), Rest("[snmp] [linkdown] [linkup] [coldstart]")],
        "Send these traps"
    ),
    spec!(NoSnmpTraps, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("enable"), K("traps")], "Send no traps"),
    spec!(
        NoSnmpTraps,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("snmp-server"), K("enable"), K("traps"), Rest("[snmp] [linkdown] [linkup] [coldstart]")],
        "Stop sending these traps"
    ),
    spec!(
        SnmpGroup,
        Modes::CONFIG,
        Modes::BOTH,
        [K("snmp-server"), K("group"), Arg("WORD"), K("v3"), Rest("{noauth|auth} [read VIEW] [write VIEW]")],
        "An SNMPv3 group: the security level and whether its users may write"
    ),
    spec!(NoSnmpGroup, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("group"), Arg("WORD")], "Delete an SNMPv3 group"),
    spec!(NoSnmpGroup, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("group"), Arg("WORD"), Rest("...")], "Delete an SNMPv3 group"),
    spec!(
        SnmpUser,
        Modes::CONFIG,
        Modes::BOTH,
        [K("snmp-server"), K("user"), Arg("WORD"), Arg("GROUP"), K("v3")],
        "An SNMPv3 user without authentication"
    ),
    spec!(
        SnmpUser,
        Modes::CONFIG,
        Modes::BOTH,
        [K("snmp-server"), K("user"), Arg("WORD"), Arg("GROUP"), K("v3"), Rest("auth {md5|sha} PASSWORD")],
        "An SNMPv3 user who authenticates with a password"
    ),
    spec!(NoSnmpUser, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("user"), Arg("WORD")], "Delete an SNMPv3 user"),
    spec!(NoSnmpUser, Modes::CONFIG, Modes::BOTH, [K("no"), K("snmp-server"), K("user"), Arg("WORD"), Rest("...")], "Delete an SNMPv3 user"),
    spec!(NoTacacsHost, Modes::CONFIG, Modes::BOTH, [K("no"), K("tacacs-server"), K("host"), Arg("A.B.C.D")], "Forget a TACACS+ server"),
    spec!(LoginAuthentication, Modes::LINE, Modes::BOTH, [K("login"), K("authentication"), Arg("default")], "Use the default AAA method list"),
    spec!(Username, Modes::CONFIG, Modes::BOTH, [K("username"), Arg("WORD"), Rest("{secret|password} PASSWORD")], "Add a local user"),
    spec!(NoUsername, Modes::CONFIG, Modes::BOTH, [K("no"), K("username"), Arg("WORD")], "Delete a local user"),
    spec!(DomainName, Modes::CONFIG, Modes::BOTH, [K("ip"), K("domain-name"), Arg("WORD")], "The domain name (SSH keys need one)"),
    spec!(NoDomainName, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("domain-name")], "Remove the domain name"),
    spec!(CryptoKey, Modes::CONFIG, Modes::BOTH, [K("crypto"), K("key"), K("generate"), K("rsa")], "Generate the SSH keys (asks for the size)"),
    spec!(
        CryptoKey,
        Modes::CONFIG,
        Modes::BOTH,
        [K("crypto"), K("key"), K("generate"), K("rsa"), Rest("[general-keys] [modulus <512-2048>] [label NAME]")],
        "Generate an RSA key pair (the SSH keys when it has the default name)"
    ),
    spec!(CryptoKeyZeroize, Modes::CONFIG, Modes::BOTH, [K("crypto"), K("key"), K("zeroize"), K("rsa")], "Delete every RSA key pair"),
    spec!(CryptoKeyZeroize, Modes::CONFIG, Modes::BOTH, [K("crypto"), K("key"), K("zeroize"), K("rsa"), Rest("LABEL")], "Delete one RSA key pair"),
    spec!(ShowCryptoKeyMypubkey, EXECS, Modes::BOTH, [K("show"), K("crypto"), K("key"), K("mypubkey"), K("rsa")], "This device's RSA public keys"),
    spec!(SshVersion, Modes::CONFIG, Modes::BOTH, [K("ip"), K("ssh"), K("version"), Arg("{1|2}")], "SSH protocol version"),
    spec!(Ipv6UnicastRouting, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("unicast-routing")], "Forward IPv6 and advertise prefixes"),
    spec!(NoIpv6UnicastRouting, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("unicast-routing")], "Stop forwarding IPv6"),
    spec!(
        Ipv6Route,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ipv6"), K("route"), Arg("X:X::X/<0-128>"), Rest("<next hop and/or interface> [distance] [tag <1-4294967295>]")],
        "Add an IPv6 static route (with a distance: a backup route)"
    ),
    spec!(NoIpv6Route, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("route"), Arg("X:X::X/<0-128>")], "Remove IPv6 static routes"),
    spec!(
        NoIpv6Route,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ipv6"), K("route"), Arg("X:X::X/<0-128>"), Rest("<next hop and/or interface>")],
        "Remove an IPv6 static route"
    ),
    spec!(Ipv6Address, ANY_IF, Modes::BOTH, [K("ipv6"), K("address"), Arg("X:X::X/<0-128>")], "Add an IPv6 address"),
    spec!(Ipv6AddressEui, ANY_IF, Modes::BOTH, [K("ipv6"), K("address"), Arg("X:X::/64"), K("eui-64")], "Add an address built from the MAC address"),
    spec!(Ipv6AddressLinkLocal, ANY_IF, Modes::BOTH, [K("ipv6"), K("address"), Arg("FE80::X"), K("link-local")], "Set the link-local address"),
    spec!(NoIpv6Address, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("address")], "Remove every IPv6 address"),
    spec!(NoIpv6Address, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("address"), Rest("<address>")], "Remove one IPv6 address"),
    spec!(Ipv6Enable, ANY_IF, Modes::BOTH, [K("ipv6"), K("enable")], "IPv6 with a link-local address only"),
    spec!(NoIpv6Enable, ANY_IF, Modes::BOTH, [K("no"), K("ipv6"), K("enable")], "Turn link-local-only IPv6 off"),
    spec!(ShowIpv6IntBrief, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("interface"), K("brief")], "IPv6 addresses and status"),
    spec!(ShowIpv6Route, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("route")], "IPv6 routing table"),
    spec!(ShowIpv6Neighbors, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("neighbors")], "IPv6 neighbour cache"),
    spec!(IpRouting, Modes::CONFIG, Modes::SWITCH, [K("ip"), K("routing")], "Route between VLAN interfaces and routed ports"),
    spec!(NoIpRouting, Modes::CONFIG, Modes::SWITCH, [K("no"), K("ip"), K("routing")], "Stop routing"),
    spec!(VtpModeCmd, Modes::CONFIG, Modes::SWITCH, [K("vtp"), K("mode"), Arg("{server|client|transparent}")], "How this switch takes part in VTP"),
    spec!(VtpDomain, Modes::CONFIG, Modes::SWITCH, [K("vtp"), K("domain"), Arg("WORD")], "The VTP domain this switch belongs to"),
    spec!(VtpPassword, Modes::CONFIG, Modes::SWITCH, [K("vtp"), K("password"), Arg("WORD")], "Only switches with the same password share VLANs"),
    spec!(NoVtpPassword, Modes::CONFIG, Modes::SWITCH, [K("no"), K("vtp"), K("password")], "Remove the VTP password"),
    spec!(VtpVersion, Modes::CONFIG, Modes::SWITCH, [K("vtp"), K("version"), Arg("{1|2}")], "VTP version"),
    spec!(ShowVtpStatus, EXECS, Modes::SWITCH, [K("show"), K("vtp"), K("status")], "VTP mode, domain and revision"),
    spec!(ShowVtpPassword, EXECS, Modes::SWITCH, [K("show"), K("vtp"), K("password")], "The VTP password"),
    spec!(
        ChannelGroup,
        Modes::IF,
        Modes::SWITCH,
        [K("channel-group"), Arg("<1-48>"), K("mode"), Arg("{on|active|passive|desirable|auto}")],
        "Bundle this port into an EtherChannel"
    ),
    spec!(NoChannelGroup, Modes::IF, Modes::SWITCH, [K("no"), K("channel-group")], "Take the port out of its EtherChannel"),
    spec!(ShowEtherchannel, EXECS, Modes::SWITCH, [K("show"), K("etherchannel")], "EtherChannels and their ports"),
    spec!(ShowEtherchannel, EXECS, Modes::SWITCH, [K("show"), K("etherchannel"), K("summary")], "EtherChannels and their ports"),
    spec!(PortSecurity, Modes::IF, Modes::SWITCH, [K("switchport"), K("port-security")], "Limit the MAC addresses on this port"),
    spec!(NoPortSecurity, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("port-security")], "Turn port security off"),
    spec!(PortSecMax, Modes::IF, Modes::SWITCH, [K("switchport"), K("port-security"), K("maximum"), Arg("<1-132>")], "Most addresses allowed"),
    spec!(
        PortSecViolation,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("port-security"), K("violation"), Arg("{shutdown|restrict|protect}")],
        "What to do with one address too many"
    ),
    spec!(
        PortSecSticky,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("port-security"), K("mac-address"), K("sticky")],
        "Remember learned addresses in the configuration"
    ),
    spec!(PortSecMac, Modes::IF, Modes::SWITCH, [K("switchport"), K("port-security"), K("mac-address"), Arg("H.H.H")], "Allow this address"),
    spec!(ShowPortSecurity, EXECS, Modes::SWITCH, [K("show"), K("port-security")], "Secured ports"),
    spec!(ShowPortSecurity, EXECS, Modes::SWITCH, [K("show"), K("port-security"), Rest("{interface X | address}")], "Secured ports"),
    spec!(Telnet, EXECS, Modes::BOTH, [K("telnet"), Arg("A.B.C.D|NAME")], "Log in to another device with Telnet, by address or name"),
    spec!(
        TelnetPort,
        EXECS,
        Modes::ROUTER,
        [K("telnet"), Arg("A.B.C.D"), Arg("<port>")],
        "Open a session on a port: 23, or 2000 plus a line of a router's octal card (reverse Telnet to the device behind it)"
    ),
    spec!(
        ClearLine,
        Modes::EXEC,
        Modes::ROUTER,
        [K("clear"), K("line"), Arg("<1-16>")],
        "End the reverse Telnet session held on a line of an octal card"
    ),
    spec!(Ssh, EXECS, Modes::BOTH, [K("ssh"), Rest("-l USER A.B.C.D|NAME")], "Log in to another device with SSH, by address or name"),
    spec!(ShowIpSsh, EXECS, Modes::BOTH, [K("show"), K("ip"), K("ssh")], "SSH status"),
    spec!(ShowSsh, EXECS, Modes::BOTH, [K("show"), K("ssh")], "SSH sessions open to this device"),
    spec!(SshTimeout, Modes::CONFIG, Modes::BOTH, [K("ip"), K("ssh"), K("time-out"), Arg("<1-120>")], "Seconds an SSH login may take"),
    spec!(SshRetries, Modes::CONFIG, Modes::BOTH, [K("ip"), K("ssh"), K("authentication-retries"), Arg("<0-5>")], "Password tries per SSH login"),
    spec!(
        SecurityMinLength,
        Modes::CONFIG,
        Modes::BOTH,
        [K("security"), K("passwords"), K("min-length"), Arg("<0-16>")],
        "Refuse shorter passwords from now on"
    ),
    spec!(NoSecurityMinLength, Modes::CONFIG, Modes::BOTH, [K("no"), K("security"), K("passwords"), K("min-length")], "Any password length"),
    spec!(
        LoginBlockFor,
        Modes::CONFIG,
        Modes::BOTH,
        [K("login"), K("block-for"), Arg("<1-65535>"), K("attempts"), Arg("<1-65535>"), K("within"), Arg("<1-65535>")],
        "After N failed logins in W seconds, refuse logins for S seconds"
    ),
    spec!(NoLoginBlockFor, Modes::CONFIG, Modes::BOTH, [K("no"), K("login"), K("block-for")], "Stop blocking logins"),
    spec!(IfSpeed, Modes::IF, Modes::BOTH, [K("speed"), Arg("{10|100|1000|auto}")], "Fix the port's speed (auto negotiates)"),
    spec!(IfSpeed, Modes::IF, Modes::BOTH, [K("no"), K("speed")], "Negotiate the speed"),
    spec!(IfDuplex, Modes::IF, Modes::BOTH, [K("duplex"), Arg("{full|half|auto}")], "Fix the port's duplex (auto negotiates)"),
    spec!(IfDuplex, Modes::IF, Modes::BOTH, [K("no"), K("duplex")], "Negotiate the duplex"),
    spec!(IfMdix, Modes::IF, Modes::BOTH, [K("mdix"), K("auto")], "Work with straight-through or crossover cables"),
    spec!(IfProxyArp, IFS, Modes::ROUTER, [K("ip"), K("proxy-arp")], "Answer ARP for hosts that are reached through this router"),
    spec!(NoIfProxyArp, IFS, Modes::ROUTER, [K("no"), K("ip"), K("proxy-arp")], "Answer ARP only for this interface's own address"),
    spec!(NoIfMdix, Modes::IF, Modes::BOTH, [K("no"), K("mdix"), K("auto")], "Expect the right cable type"),
    spec!(
        IfTransceiver,
        Modes::IF,
        Modes::BOTH,
        [K("transceiver"), K("type"), Arg("{multi-mode|single-mode}")],
        "The transceiver in a fiber or combo port (both ends of a link need the same)"
    ),
    spec!(IfTransceiver, Modes::IF, Modes::BOTH, [K("no"), K("transceiver"), K("type")], "Put the multi-mode transceiver back"),
    spec!(IfKeepalive, Modes::IF, Modes::BOTH, [K("keepalive")], "Keepalives every 10 seconds again"),
    spec!(
        IfKeepalive,
        Modes::IF,
        Modes::BOTH,
        [K("keepalive"), Arg("<1-32767>")],
        "Seconds between keepalives (shown by `show interfaces`; the simulator sends none)"
    ),
    spec!(NoIfKeepalive, Modes::IF, Modes::BOTH, [K("no"), K("keepalive")], "No keepalives"),
    spec!(ShowProtocols, EXECS, Modes::BOTH, [K("show"), K("protocols")], "Interface status and addresses"),
    spec!(ShowIntDescription, EXECS, Modes::BOTH, [K("show"), K("interfaces"), K("description")], "Interface status and descriptions"),
    spec!(ShowLogin, EXECS, Modes::BOTH, [K("show"), K("login")], "Login blocking state"),
    spec!(ShowPrivilege, EXECS, Modes::BOTH, [K("show"), K("privilege")], "This session's privilege level"),
    spec!(ShowTechSupport, Modes::EXEC, Modes::BOTH, [K("show"), K("tech-support")], "Everything for a support request"),
    spec!(ShowBoot, EXECS, Modes::BOTH, [K("show"), K("boot")], "What the device starts from"),
    spec!(ShowEnv, EXECS, Modes::BOTH, [K("show"), K("environment")], "Power and temperature"),
    spec!(ShowEnv, EXECS, Modes::BOTH, [K("show"), K("environment"), K("all")], "Power and temperature"),
    spec!(ShowEnv, EXECS, Modes::BOTH, [K("show"), K("environment"), K("power")], "Power supplies"),
    spec!(ShowEnv, EXECS, Modes::BOTH, [K("show"), K("environment"), K("temperature")], "Temperatures and fans"),
    spec!(ShowInventory, EXECS, Modes::BOTH, [K("show"), K("inventory")], "Hardware"),
    spec!(DeleteVlanDat, Modes::EXEC, Modes::SWITCH, [K("delete"), Rest("flash:vlan.dat")], "Delete the VLAN database (takes effect at reload)"),
    spec!(ShowIpv6Interface, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("interface"), Rest("<interface>")], "One interface's IPv6 settings"),
    spec!(
        ShowIpv6Route,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ipv6"), K("route"), Arg("{connected|static|ospf|eigrp|bgp}")],
        "Only the IPv6 routes one source gave"
    ),
    spec!(ClearCounters, Modes::EXEC, Modes::BOTH, [K("clear"), K("counters")], "Reset interface counters"),
    spec!(ShowSessions, EXECS, Modes::BOTH, [K("show"), K("sessions")], "Telnet and SSH sessions opened from here"),
    spec!(ShowHosts, EXECS, Modes::BOTH, [K("show"), K("hosts")], "Name lookup settings"),
    spec!(ShowMac, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("mac"), K("address-table"), K("dynamic")], "Learned MAC addresses"),
    spec!(
        ClearMac,
        Modes::EXEC,
        Modes::SWITCH.or(Modes::CARD),
        [K("clear"), K("mac"), K("address-table"), K("dynamic")],
        "Forget learned MAC addresses"
    ),
    spec!(BannerMotd, Modes::CONFIG, Modes::BOTH, [K("banner"), K("motd"), Rest("#message#")], "Message shown before login"),
    spec!(NoBannerMotd, Modes::CONFIG, Modes::BOTH, [K("no"), K("banner"), K("motd")], "Remove the message"),
    spec!(ServicePasswordEncryption, Modes::CONFIG, Modes::BOTH, [K("service"), K("password-encryption")], "Write passwords obscured"),
    spec!(NoServicePasswordEncryption, Modes::CONFIG, Modes::BOTH, [K("no"), K("service"), K("password-encryption")], "Write passwords in clear"),
    spec!(
        IpHost,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("host"), Arg("NAME"), Arg("A.B.C.D")],
        "Give a host name an address this device resolves by itself"
    ),
    spec!(NoIpHost, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("host"), Arg("NAME")], "Forget a host name"),
    spec!(
        IpNameServer,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("name-server"), Rest("A.B.C.D [A.B.C.D ...]")],
        "The DNS servers that resolve host names (the first one is asked)"
    ),
    spec!(NoIpNameServer, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("name-server")], "Use no DNS server"),
    spec!(
        NoIpNameServer,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("name-server"), Rest("A.B.C.D [A.B.C.D ...]")],
        "Stop using these DNS servers"
    ),
    spec!(DomainLookup, Modes::CONFIG, Modes::BOTH, [K("ip"), K("domain-lookup")], "Resolve mistyped commands as host names"),
    spec!(NoDomainLookup, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("domain-lookup")], "Don't resolve mistyped commands"),
    spec!(DhcpPool, Modes::CONFIG, Modes::BOTH, [K("ip"), K("dhcp"), K("pool"), Arg("WORD")], "Create or edit a DHCP pool"),
    spec!(NoDhcpPool, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("dhcp"), K("pool"), Arg("WORD")], "Delete a DHCP pool"),
    spec!(
        DhcpExcluded,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("dhcp"), K("excluded-address"), Rest("A.B.C.D [A.B.C.D]")],
        "Addresses DHCP never hands out"
    ),
    spec!(
        NoDhcpExcluded,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("dhcp"), K("excluded-address"), Rest("A.B.C.D [A.B.C.D]")],
        "Hand those addresses out again"
    ),
    spec!(DhcpNetwork, Modes::DHCP, Modes::BOTH, [K("network"), Arg("A.B.C.D"), Arg("MASK")], "The pool's network"),
    spec!(DhcpDefaultRouter, Modes::DHCP, Modes::BOTH, [K("default-router"), Arg("A.B.C.D")], "Gateway given to clients"),
    spec!(DhcpDns, Modes::DHCP, Modes::BOTH, [K("dns-server"), Arg("A.B.C.D")], "DNS server given to clients"),
    spec!(DhcpLease, Modes::DHCP, Modes::BOTH, [K("lease"), Rest("{<0-365> [<0-23> [<0-59>]] | infinite}")], "How long clients keep an address"),
    spec!(NoDhcpLease, Modes::DHCP, Modes::BOTH, [K("no"), K("lease")], "Back to leases of one day"),
    spec!(DhcpDomain, Modes::DHCP, Modes::BOTH, [K("domain-name"), Arg("NAME")], "Domain name given to clients"),
    spec!(NoDhcpDomain, Modes::DHCP, Modes::BOTH, [K("no"), K("domain-name")], "Give clients no domain name"),
    spec!(ShowDhcpBinding, EXECS, Modes::BOTH, [K("show"), K("ip"), K("dhcp"), K("binding")], "Addresses DHCP handed out"),
    spec!(ShowDhcpPool, EXECS, Modes::BOTH, [K("show"), K("ip"), K("dhcp"), K("pool")], "DHCP pools"),
    spec!(ShowDhcpPool, EXECS, Modes::BOTH, [K("show"), K("ip"), K("dhcp"), K("pool"), Arg("NAME")], "One DHCP pool and how many addresses are left"),
    spec!(ClearDhcpBinding, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("dhcp"), K("binding"), Rest("{* | A.B.C.D}")], "Forget DHCP leases"),
    spec!(ShowDhcpConflict, EXECS, Modes::BOTH, [K("show"), K("ip"), K("dhcp"), K("conflict")], "Pool addresses found in use by others"),
    spec!(ShowDhcpStats, EXECS, Modes::BOTH, [K("show"), K("ip"), K("dhcp"), K("server"), K("statistics")], "DHCP messages counted"),
    spec!(ClearDhcpConflict, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("dhcp"), K("conflict"), Rest("*")], "Forget address conflicts"),
    spec!(ClearDhcpStats, Modes::EXEC, Modes::BOTH, [K("clear"), K("ip"), K("dhcp"), K("server"), K("statistics")], "Reset the DHCP message counts"),
    spec!(
        StpPriority,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("priority"), Arg("<0-61440>")],
        "Bridge priority (multiples of 4096)"
    ),
    spec!(
        NoStpPriority,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("priority")],
        "Back to priority 32768"
    ),
    spec!(
        StpRoot,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("root"), Arg("{primary|secondary}")],
        "Make this switch the root (or the backup root)"
    ),
    spec!(
        StpMode,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("mode"), Arg("{pvst|rapid-pvst|mst}")],
        "Classic (30 s to forward), rapid, or multiple spanning tree"
    ),
    // ---- VRF-lite (exec/vrf.rs) ----
    spec!(IpVrf, Modes::CONFIG, Modes::BOTH, [K("ip"), K("vrf"), Arg("NAME")], "Define a VRF and edit it: its own routing and ARP tables"),
    spec!(NoIpVrf, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("vrf"), Arg("NAME")], "Delete a VRF; its interfaces go back to the global table"),
    spec!(VrfRd, Modes::VRF, Modes::BOTH, [K("rd"), Arg("ASN:NN|A.B.C.D:NN")], "The route distinguisher that makes this VRF's prefixes unique"),
    spec!(NoVrfRd, Modes::VRF, Modes::BOTH, [K("no"), K("rd")], "Remove the route distinguisher"),
    spec!(
        VrfRouteTarget,
        Modes::VRF,
        Modes::BOTH,
        [K("route-target"), Arg("{import|export|both}"), Arg("ASN:NN|A.B.C.D:NN")],
        "A route target this VRF imports or exports: with `address-family vpnv4` it moves routes between the VRFs of provider edge routers"
    ),
    spec!(
        NoVrfRouteTarget,
        Modes::VRF,
        Modes::BOTH,
        [K("no"), K("route-target"), Arg("{import|export|both}"), Arg("ASN:NN|A.B.C.D:NN")],
        "Remove a route target"
    ),
    spec!(VrfDescription, Modes::VRF, Modes::BOTH, [K("description"), Rest("TEXT")], "Describe the VRF"),
    spec!(
        IpVrfForwarding,
        VRF_IFACES,
        Modes::BOTH,
        [K("ip"), K("vrf"), K("forwarding"), Arg("NAME")],
        "Put this interface in a VRF (its IPv4 address is removed)"
    ),
    spec!(
        NoIpVrfForwarding,
        VRF_IFACES,
        Modes::BOTH,
        [K("no"), K("ip"), K("vrf"), K("forwarding")],
        "Back to the global table (its IPv4 address is removed)"
    ),
    spec!(
        IpRouteVrf,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("route"), K("vrf"), Arg("NAME"), Arg("A.B.C.D"), Arg("MASK"), Rest("<next hop or interface> [distance] [tag <1-4294967295>]")],
        "Add a static route to a VRF's table"
    ),
    spec!(
        NoIpRouteVrf,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("route"), K("vrf"), Arg("NAME"), Arg("A.B.C.D"), Arg("MASK"), Rest("<next hop or interface>")],
        "Remove a static route of a VRF"
    ),
    spec!(
        NoIpRouteVrf,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("route"), K("vrf"), Arg("NAME"), Arg("A.B.C.D"), Arg("MASK")],
        "Remove the static routes of a VRF to a network"
    ),
    spec!(ShowIpRouteVrf, EXECS, Modes::BOTH, [K("show"), K("ip"), K("route"), K("vrf"), Arg("NAME")], "A VRF's routing table"),
    spec!(ShowIpVrf, EXECS, Modes::BOTH, [K("show"), K("ip"), K("vrf")], "The VRFs: route distinguisher and interfaces"),
    spec!(ShowIpVrf, EXECS, Modes::BOTH, [K("show"), K("ip"), K("vrf"), K("brief")], "The VRFs: route distinguisher and interfaces"),
    spec!(
        ShowIpVrfDetail,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("vrf"), K("detail")],
        "Every VRF with its route targets, interfaces and protocols"
    ),
    spec!(ShowIpVrfInterfaces, EXECS, Modes::BOTH, [K("show"), K("ip"), K("vrf"), K("interfaces")], "Each VRF interface, its address and VRF"),
    spec!(ShowIpArpVrf, EXECS, Modes::BOTH, [K("show"), K("ip"), K("arp"), K("vrf"), Arg("NAME")], "A VRF's ARP table"),
    spec!(PingVrf, EXECS, Modes::BOTH, [K("ping"), K("vrf"), Arg("NAME"), Arg("A.B.C.D")], "Send echo requests through a VRF"),
    spec!(
        PingVrfRepeat,
        EXECS,
        Modes::BOTH,
        [K("ping"), K("vrf"), Arg("NAME"), Arg("A.B.C.D"), Rest("[repeat <1-1000>] [size <36-18024>] [source A.B.C.D] [timeout <0-3600>]")],
        "Send echo requests through a VRF with options"
    ),
    spec!(
        RouterOspfVrf,
        Modes::CONFIG,
        Modes::BOTH,
        [K("router"), K("ospf"), Arg("<1-65535>"), K("vrf"), Arg("NAME")],
        "Start or configure the OSPF process of a VRF"
    ),
    spec!(
        NoRouterOspfVrf,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("router"), K("ospf"), Arg("<1-65535>"), K("vrf"), Arg("NAME")],
        "Remove the OSPF process of a VRF"
    ),
    spec!(ShowIpBgpVrf, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), K("vrf"), Arg("NAME")], "The BGP table of a VRF"),
    spec!(ShowIpBgpVrfSummary, EXECS, Modes::BOTH, [K("show"), K("ip"), K("bgp"), K("vrf"), Arg("NAME"), K("summary")], "The BGP sessions of a VRF"),
    spec!(
        ShowOspfNeighborVrf,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("ospf"), K("neighbor"), K("vrf"), Arg("NAME")],
        "The OSPF neighbours of a VRF"
    ),
    spec!(BgpAddressFamilyVrf, Modes::BGP, Modes::BOTH, [K("address-family"), K("ipv4"), K("vrf"), Arg("NAME")], "Configure BGP inside a VRF"),
    spec!(DhcpVrf, Modes::DHCP, Modes::BOTH, [K("vrf"), Arg("NAME")], "The pool serves this VRF's interfaces"),
    spec!(NoDhcpVrf, Modes::DHCP, Modes::BOTH, [K("no"), K("vrf")], "The pool serves the global table again"),
    spec!(RipAddressFamilyVrf, Modes::RIP, Modes::BOTH, [K("address-family"), K("ipv4"), K("vrf"), Arg("NAME")], "Configure RIP inside a VRF"),
    spec!(
        EigrpAddressFamilyVrf,
        Modes::EIGRP,
        Modes::BOTH,
        [K("address-family"), K("ipv4"), K("vrf"), Arg("NAME")],
        "Configure EIGRP inside a VRF (same AS as the process)"
    ),
    spec!(
        EigrpAddressFamilyVrfAs,
        Modes::EIGRP,
        Modes::BOTH,
        [K("address-family"), K("ipv4"), K("vrf"), Arg("NAME"), K("autonomous-system"), Arg("<1-65535>")],
        "Configure EIGRP inside a VRF, in its own autonomous system"
    ),
    spec!(
        MstConfiguration,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("mst"), K("configuration")],
        "Edit the multiple spanning tree region: name, revision and which VLANs each instance holds"
    ),
    spec!(
        NoMstConfiguration,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("mst"), K("configuration")],
        "Empty the region's name, revision and instance table"
    ),
    spec!(MstName, Modes::MST, Modes::SWITCH, [K("name"), Arg("NAME")], "Name the region (switches share a region only with the same name)"),
    spec!(MstRevision, Modes::MST, Modes::SWITCH, [K("revision"), Arg("<0-65535>")], "The region's revision number"),
    spec!(
        MstInstanceVlan,
        Modes::MST,
        Modes::SWITCH,
        [K("instance"), Arg("<1-15>"), K("vlan"), Arg("<1-4094>[,-]")],
        "Map VLANs to an instance (each VLAN is in one instance)"
    ),
    spec!(
        NoMstInstance,
        Modes::MST,
        Modes::SWITCH,
        [K("no"), K("instance"), Arg("<1-15>")],
        "Delete an instance; its VLANs go back to the common tree"
    ),
    spec!(
        MstPriority,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("mst"), Arg("<0-15>"), K("priority"), Arg("<0-61440>")],
        "Bridge priority in an instance (multiples of 4096)"
    ),
    spec!(
        NoMstPriority,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("mst"), Arg("<0-15>"), K("priority")],
        "Back to priority 32768 in an instance"
    ),
    spec!(
        MstRoot,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("mst"), Arg("<0-15>"), K("root"), Arg("{primary|secondary}")],
        "Make this switch the root (or the backup root) of an instance"
    ),
    spec!(
        MstCost,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("mst"), Arg("<0-15>"), K("cost"), Arg("<1-200000000>")],
        "Path cost of this port in an instance"
    ),
    spec!(
        NoMstCost,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("mst"), Arg("<0-15>"), K("cost")],
        "Path cost of this port in an instance from its speed again"
    ),
    spec!(
        MstPortPriority,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("mst"), Arg("<0-15>"), K("port-priority"), Arg("<0-240>")],
        "Port priority in an instance (multiples of 16)"
    ),
    spec!(
        NoMstPortPriority,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("mst"), Arg("<0-15>"), K("port-priority")],
        "Port priority back to 128 in an instance"
    ),
    spec!(ShowMst, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("mst")], "Every instance's tree on this switch"),
    spec!(
        ShowMstConfig,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("mst"), K("configuration")],
        "The region's name, revision, digest and instance table"
    ),
    spec!(ShowMstInstance, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("mst"), Arg("<0-15>")], "One instance's tree"),
    spec!(Portfast, Modes::IF, Modes::SWITCH, [K("spanning-tree"), K("portfast")], "An edge port: forward at once"),
    spec!(NoPortfast, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("portfast")], "Not an edge port"),
    spec!(
        IgmpSnooping,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("igmp"), K("snooping")],
        "Listen to IGMP and send multicast only where it is wanted"
    ),
    spec!(NoIgmpSnooping, Modes::CONFIG, Modes::SWITCH, [K("no"), K("ip"), K("igmp"), K("snooping")], "Flood multicast again"),
    spec!(
        IgmpSnoopingVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("igmp"), K("snooping"), K("vlan"), Arg("<1-4094>[,-]")],
        "Snoop these VLANs (all of them are snooped unless turned off)"
    ),
    spec!(
        NoIgmpSnoopingVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("ip"), K("igmp"), K("snooping"), K("vlan"), Arg("<1-4094>[,-]")],
        "Do not snoop these VLANs: multicast floods in them"
    ),
    spec!(
        IgmpQuerier,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("igmp"), K("snooping"), K("querier")],
        "Send an IGMP general query every minute in each snooped VLAN"
    ),
    spec!(NoIgmpQuerier, Modes::CONFIG, Modes::SWITCH, [K("no"), K("ip"), K("igmp"), K("snooping"), K("querier")], "Stop sending queries"),
    spec!(
        IgmpQuerierAddress,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("igmp"), K("snooping"), K("querier"), K("address"), Arg("A.B.C.D")],
        "Source address of the queries in a VLAN that has no interface address"
    ),
    spec!(
        NoIgmpQuerierAddress,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("ip"), K("igmp"), K("snooping"), K("querier"), K("address")],
        "No query source address"
    ),
    spec!(ShowIgmpSnooping, EXECS, Modes::SWITCH, [K("show"), K("ip"), K("igmp"), K("snooping")], "IGMP snooping settings and the VLANs it watches"),
    spec!(
        ShowIgmpGroups,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("ip"), K("igmp"), K("snooping"), K("groups")],
        "The groups learned and the ports that joined them"
    ),
    spec!(
        ShowIgmpMrouter,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("ip"), K("igmp"), K("snooping"), K("mrouter")],
        "Ports that lead to a multicast router"
    ),
    spec!(ShowIgmpQuerier, EXECS, Modes::SWITCH, [K("show"), K("ip"), K("igmp"), K("snooping"), K("querier")], "The queries this switch sends"),
    spec!(
        ClearIgmpSnooping,
        Modes::EXEC,
        Modes::SWITCH,
        [K("clear"), K("ip"), K("igmp"), K("snooping")],
        "Forget the groups and router ports learned"
    ),
    spec!(
        IpSgOn,
        Modes::IF,
        Modes::SWITCH,
        [K("ip"), K("verify"), K("source")],
        "IP source guard: only addresses with a binding on this port may send"
    ),
    spec!(
        IpSgPortSecurity,
        Modes::IF,
        Modes::SWITCH,
        [K("ip"), K("verify"), K("source"), K("port-security")],
        "IP source guard that also checks the source MAC address against the binding"
    ),
    spec!(IpSgOff, Modes::IF, Modes::SWITCH, [K("no"), K("ip"), K("verify"), K("source")], "No IP source guard on this port"),
    spec!(
        IpSgBinding,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("source"), K("binding"), Arg("H.H.H"), K("vlan"), Arg("<1-4094>"), Arg("A.B.C.D"), K("interface"), Rest("<interface>")],
        "A binding typed by hand, for a host that does not use DHCP"
    ),
    spec!(
        IpSgNoBinding,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("ip"), K("source"), K("binding"), Arg("H.H.H"), K("vlan"), Arg("<1-4094>")],
        "Remove a binding typed by hand"
    ),
    spec!(
        IpSgShowVerify,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("ip"), K("verify"), K("source")],
        "Ports with IP source guard and the addresses each lets through"
    ),
    spec!(
        IpSgShowBinding,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("ip"), K("source"), K("binding")],
        "Every binding: learned with DHCP snooping, or typed"
    ),
    // ---- switch edge protection and tuning (exec/l2sec.rs) ----
    spec!(L2Snooping, Modes::CONFIG, Modes::SWITCH, [K("ip"), K("dhcp"), K("snooping")], "Turn DHCP snooping on (then name its VLANs)"),
    spec!(L2NoSnooping, Modes::CONFIG, Modes::SWITCH, [K("no"), K("ip"), K("dhcp"), K("snooping")], "Turn DHCP snooping off"),
    spec!(
        L2SnoopingVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("dhcp"), K("snooping"), K("vlan"), Arg("<1-4094>[,-]")],
        "VLANs DHCP snooping watches"
    ),
    spec!(
        L2NoSnoopingVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("ip"), K("dhcp"), K("snooping"), K("vlan"), Arg("<1-4094>[,-]")],
        "Stop watching these VLANs"
    ),
    spec!(
        L2SnoopingOpt82,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("dhcp"), K("snooping"), K("information"), K("option")],
        "Add relay information (option 82) to client requests"
    ),
    spec!(
        L2NoSnoopingOpt82,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("ip"), K("dhcp"), K("snooping"), K("information"), K("option")],
        "Leave client requests as they are (no option 82)"
    ),
    spec!(L2SnoopingTrust, Modes::IF, Modes::SWITCH, [K("ip"), K("dhcp"), K("snooping"), K("trust")], "DHCP servers may answer through this port"),
    spec!(
        L2NoSnoopingTrust,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("ip"), K("dhcp"), K("snooping"), K("trust")],
        "Untrusted: server answers arriving here are dropped"
    ),
    spec!(
        L2SnoopingRate,
        Modes::IF,
        Modes::SWITCH,
        [K("ip"), K("dhcp"), K("snooping"), K("limit"), K("rate"), Arg("<1-2048>")],
        "Most DHCP messages a second; more err-disables the port"
    ),
    spec!(
        L2NoSnoopingRate,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("ip"), K("dhcp"), K("snooping"), K("limit"), K("rate")],
        "No DHCP rate limit on this port"
    ),
    spec!(L2ShowSnooping, EXECS, Modes::SWITCH, [K("show"), K("ip"), K("dhcp"), K("snooping")], "DHCP snooping settings and trusted ports"),
    spec!(
        L2ShowSnoopingBinding,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("ip"), K("dhcp"), K("snooping"), K("binding")],
        "Clients, their addresses and ports"
    ),
    spec!(
        L2ClearSnoopingBinding,
        Modes::EXEC,
        Modes::SWITCH,
        [K("clear"), K("ip"), K("dhcp"), K("snooping"), K("binding")],
        "Forget the snooping bindings"
    ),
    spec!(
        L2DaiVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("arp"), K("inspection"), K("vlan"), Arg("<1-4094>[,-]")],
        "Check ARP in these VLANs against the snooping bindings"
    ),
    spec!(
        L2NoDaiVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("ip"), K("arp"), K("inspection"), K("vlan"), Arg("<1-4094>[,-]")],
        "Stop checking ARP in these VLANs"
    ),
    spec!(
        L2DaiValidate,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("ip"), K("arp"), K("inspection"), K("validate"), Rest("{src-mac|dst-mac|ip}…")],
        "Extra checks on ARP messages"
    ),
    spec!(L2NoDaiValidate, Modes::CONFIG, Modes::SWITCH, [K("no"), K("ip"), K("arp"), K("inspection"), K("validate")], "No extra ARP checks"),
    spec!(L2DaiTrust, Modes::IF, Modes::SWITCH, [K("ip"), K("arp"), K("inspection"), K("trust")], "ARP through this port is not checked"),
    spec!(L2NoDaiTrust, Modes::IF, Modes::SWITCH, [K("no"), K("ip"), K("arp"), K("inspection"), K("trust")], "Check ARP arriving on this port"),
    spec!(
        L2DaiRate,
        Modes::IF,
        Modes::SWITCH,
        [K("ip"), K("arp"), K("inspection"), K("limit"), K("rate"), Arg("<1-2048>")],
        "Most ARP messages a second; more err-disables the port"
    ),
    spec!(
        L2NoDaiRate,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("ip"), K("arp"), K("inspection"), K("limit"), K("rate")],
        "No ARP rate limit on this port"
    ),
    spec!(L2ShowDai, EXECS, Modes::SWITCH, [K("show"), K("ip"), K("arp"), K("inspection")], "ARP inspection settings and counts"),
    spec!(L2PortfastDefault, Modes::CONFIG, Modes::SWITCH, [K("spanning-tree"), K("portfast"), K("default")], "Every access port is an edge port"),
    spec!(L2NoPortfastDefault, Modes::CONFIG, Modes::SWITCH, [K("no"), K("spanning-tree"), K("portfast"), K("default")], "Edge ports only where set"),
    spec!(
        L2BpduguardDefault,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("portfast"), K("bpduguard"), K("default")],
        "BPDU guard on every edge port"
    ),
    spec!(
        L2NoBpduguardDefault,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("portfast"), K("bpduguard"), K("default")],
        "No BPDU guard unless set on the port"
    ),
    spec!(
        L2Bpduguard,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("bpduguard"), Arg("{enable|disable}")],
        "Err-disable the port when a BPDU arrives"
    ),
    spec!(L2NoBpduguard, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("bpduguard")], "BPDU guard as the switch default says"),
    spec!(
        L2Guard,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("guard"), Arg("{root|loop|none}")],
        "Root guard (no better root in through this port) or loop guard (block if BPDUs stop)"
    ),
    spec!(L2NoGuard, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("guard")], "No root guard"),
    spec!(L2LinkType, Modes::IF, Modes::SWITCH, [K("spanning-tree"), K("link-type"), Arg("{point-to-point|shared}")], "What the port is cabled to"),
    spec!(L2NoLinkType, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("link-type")], "Link type from the duplex"),
    spec!(L2StpCost, Modes::IF, Modes::SWITCH, [K("spanning-tree"), K("cost"), Arg("<1-200000000>")], "Path cost of this port in every VLAN"),
    spec!(L2NoStpCost, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("cost")], "Path cost from the port speed"),
    spec!(
        L2StpVlanCost,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("cost"), Arg("<1-200000000>")],
        "Path cost in these VLANs"
    ),
    spec!(
        L2NoStpVlanCost,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("cost")],
        "Path cost from the speed in these VLANs"
    ),
    spec!(
        L2StpPortPriority,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("port-priority"), Arg("<0-240>")],
        "Port priority (multiple of 16) in every VLAN"
    ),
    spec!(L2NoStpPortPriority, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("port-priority")], "Port priority back to 128"),
    spec!(
        L2StpVlanPortPriority,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("port-priority"), Arg("<0-240>")],
        "Port priority in these VLANs"
    ),
    spec!(
        L2NoStpVlanPortPriority,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("vlan"), Arg("<1-4094>[,-]"), K("port-priority")],
        "Port priority back to 128 in these VLANs"
    ),
    spec!(L2ShowStpSummary, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("summary")], "Spanning-tree settings and port states per VLAN"),
    spec!(
        L2ShowStpSummaryTotals,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("summary"), K("totals")],
        "The settings and one total row of port states, without a row per VLAN"
    ),
    spec!(
        L2ShowStpDetail,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("vlan"), Arg("<1-4094>"), K("detail")],
        "One VLAN's tree, port by port"
    ),
    spec!(
        L2ShowStpVlanBrief,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("vlan"), Arg("<1-4094>"), K("brief")],
        "One VLAN's line: the root, its cost, the root port and how many ports forward, learn or block"
    ),
    spec!(
        L2ShowStpBrief,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("brief")],
        "One line per VLAN: the root, its cost, the root port and how many ports forward, learn or block"
    ),
    spec!(L2ShowStpDetailAll, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("detail")], "Every VLAN's tree, port by port"),
    spec!(
        L2ShowStpInterface,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("interface"), Rest("<interface>")],
        "One port's role and state in every VLAN, and its protection settings (`detail` after the port: each VLAN in full)"
    ),
    spec!(
        L2RecoveryCause,
        Modes::CONFIG,
        Modes::SWITCH,
        [
            K("errdisable"),
            K("recovery"),
            K("cause"),
            Arg("{bpduguard|psecure-violation|dhcp-rate-limit|arp-inspection|storm-control|udld|security-violation|all}")
        ],
        "Bring ports shut for this reason back by themselves"
    ),
    spec!(
        L2NoRecoveryCause,
        Modes::CONFIG,
        Modes::SWITCH,
        [
            K("no"),
            K("errdisable"),
            K("recovery"),
            K("cause"),
            Arg("{bpduguard|psecure-violation|dhcp-rate-limit|arp-inspection|storm-control|udld|security-violation|all}")
        ],
        "Ports shut for this reason wait for shutdown / no shutdown"
    ),
    spec!(
        L2RecoveryInterval,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("errdisable"), K("recovery"), K("interval"), Arg("<30-86400>")],
        "Seconds before an err-disabled port comes back"
    ),
    spec!(L2NoRecoveryInterval, Modes::CONFIG, Modes::SWITCH, [K("no"), K("errdisable"), K("recovery"), K("interval")], "Back to 300 seconds"),
    spec!(L2ShowErrDisabled, EXECS, Modes::SWITCH, [K("show"), K("interfaces"), K("status"), K("err-disabled")], "Err-disabled ports and why"),
    spec!(L2ShowRecovery, EXECS, Modes::SWITCH, [K("show"), K("errdisable"), K("recovery")], "Which causes recover by themselves, and when"),
    spec!(
        L2DetectCause,
        Modes::CONFIG,
        Modes::SWITCH,
        [
            K("errdisable"),
            K("detect"),
            K("cause"),
            Arg("{bpduguard|psecure-violation|dhcp-rate-limit|arp-inspection|storm-control|udld|security-violation|all}")
        ],
        "Shut ports for this cause again (detection is on unless turned off)"
    ),
    spec!(
        L2NoDetectCause,
        Modes::CONFIG,
        Modes::SWITCH,
        [
            K("no"),
            K("errdisable"),
            K("detect"),
            K("cause"),
            Arg("{bpduguard|psecure-violation|dhcp-rate-limit|arp-inspection|storm-control|udld|security-violation|all}")
        ],
        "Stop shutting ports for this cause: the frame is still dropped, the port stays up"
    ),
    spec!(L2ShowErrDetect, EXECS, Modes::SWITCH, [K("show"), K("errdisable"), K("detect")], "Which causes shut a port"),
    spec!(
        MonitorSource,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("monitor"), K("session"), Arg("<1-66>"), K("source"), K("interface"), Rest("<interfaces> [both|rx|tx]")],
        "Copy the frames that enter or leave these ports (ranges such as `fa0/1 - 3, fa0/5` work) to the session's destination"
    ),
    spec!(
        MonitorSourceVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("monitor"), K("session"), Arg("<1-66>"), K("source"), K("vlan"), Rest("<1-4094>[,-] [both|rx|tx]")],
        "Copy the frames of these VLANs, on every port, to the session's destination"
    ),
    spec!(
        MonitorDestination,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("monitor"), K("session"), Arg("<1-66>"), K("destination"), K("interface"), Arg("<interface>")],
        "The port that receives the copies: it forwards no other traffic"
    ),
    spec!(
        NoMonitorSession,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("monitor"), K("session"), Arg("{<1-66>|all|local}")],
        "Delete one monitor session, or every one"
    ),
    spec!(
        NoMonitorSource,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("monitor"), K("session"), Arg("<1-66>"), K("source"), K("interface"), Rest("<interfaces>")],
        "Stop copying these ports"
    ),
    spec!(
        NoMonitorSourceVlan,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("monitor"), K("session"), Arg("<1-66>"), K("source"), K("vlan"), Rest("<1-4094>[,-]")],
        "Stop copying these VLANs"
    ),
    spec!(
        NoMonitorDestination,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("monitor"), K("session"), Arg("<1-66>"), K("destination"), K("interface"), Arg("<interface>")],
        "The port goes back to forwarding normal traffic"
    ),
    spec!(ShowMonitor, EXECS, Modes::SWITCH, [K("show"), K("monitor")], "Every monitor session: its sources, its destination and whether it copies"),
    spec!(
        ShowMonitorSession,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("monitor"), K("session"), Arg("{<1-66>|all}")],
        "One monitor session, or all of them"
    ),
    spec!(
        L2PsecAgingTime,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("port-security"), K("aging"), K("time"), Arg("<0-1440>")],
        "Minutes before a learned address is forgotten"
    ),
    spec!(
        L2NoPsecAgingTime,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("switchport"), K("port-security"), K("aging"), K("time")],
        "Learned addresses never age"
    ),
    spec!(
        L2PsecAgingType,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("port-security"), K("aging"), K("type"), Arg("{absolute|inactivity}")],
        "Age from learning, or from the last frame"
    ),
    spec!(
        L2NoPsecAgingType,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("switchport"), K("port-security"), K("aging"), K("type")],
        "Age from learning (absolute)"
    ),
    spec!(
        L2LoadBalance,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("port-channel"), K("load-balance"), Arg("{src-mac|dst-mac|src-dst-mac|src-ip|dst-ip|src-dst-ip}")],
        "What picks an EtherChannel member for a frame"
    ),
    spec!(L2NoLoadBalance, Modes::CONFIG, Modes::SWITCH, [K("no"), K("port-channel"), K("load-balance")], "Back to src-mac"),
    spec!(L2ShowLoadBalance, EXECS, Modes::SWITCH, [K("show"), K("etherchannel"), K("load-balance")], "How EtherChannels spread traffic"),
    spec!(L2ShowPortChannel, EXECS, Modes::SWITCH, [K("show"), K("etherchannel"), K("port-channel")], "Each port channel and its members"),
    spec!(
        L2LacpPriority,
        Modes::IF,
        Modes::SWITCH,
        [K("lacp"), K("port-priority"), Arg("<1-65535>")],
        "LACP priority of this port (lower is preferred)"
    ),
    spec!(L2NoLacpPriority, Modes::IF, Modes::SWITCH, [K("no"), K("lacp"), K("port-priority")], "LACP priority back to 32768"),
    spec!(L2ShowLacpNeighbor, EXECS, Modes::SWITCH, [K("show"), K("lacp"), K("neighbor")], "What LACP hears from the other end"),
    spec!(L2ShowVlanId, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("vlan"), K("id"), Arg("<1-4094>")], "One VLAN and its ports"),
    spec!(L2ShowVlanSummary, EXECS, Modes::SWITCH.or(Modes::CARD), [K("show"), K("vlan"), K("summary")], "How many VLANs exist"),
    spec!(L2ShowDtp, EXECS, Modes::SWITCH, [K("show"), K("dtp")], "Trunk negotiation on each port"),
    spec!(L2ShowCounters, EXECS, Modes::BOTH, [K("show"), K("interfaces"), K("counters")], "Frames and bytes in and out of each port"),
    spec!(
        L2ShowCountersErrors,
        EXECS,
        Modes::BOTH,
        [K("show"), K("interfaces"), K("counters"), K("errors")],
        "Frames each port could not read, and frames it or the device dropped"
    ),
    spec!(
        L2ClearStpCounters,
        Modes::EXEC,
        Modes::SWITCH,
        [K("clear"), K("spanning-tree"), K("counters")],
        "Zero the BPDU counts and the topology-change counts"
    ),
    spec!(
        L2TrunkEncap,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("trunk"), K("encapsulation"), Arg("{dot1q|isl|negotiate}")],
        "Trunk tagging (multilayer switches)"
    ),
    spec!(L2NoTrunkEncap, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("trunk"), K("encapsulation")], "Trunk tagging back to the default"),
    spec!(
        L2SdmPrefer,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("sdm"), K("prefer"), Rest("{default|dual-ipv4-and-ipv6 default|lanbase-routing|vlan|advanced}")],
        "Memory template, used from the next reload"
    ),
    spec!(L2NoSdmPrefer, Modes::CONFIG, Modes::SWITCH, [K("no"), K("sdm"), K("prefer")], "Default template from the next reload"),
    spec!(L2ShowSdm, EXECS, Modes::SWITCH, [K("show"), K("sdm"), K("prefer")], "Memory template now and after reload"),
    spec!(L2MlsQos, Modes::CONFIG, Modes::SWITCH, [K("mls"), K("qos")], "Classify on arrival: untrusted ports lose their markings"),
    spec!(L2NoMlsQos, Modes::CONFIG, Modes::SWITCH, [K("no"), K("mls"), K("qos")], "Pass every marking through untouched"),
    spec!(L2MlsTrust, Modes::IF, Modes::SWITCH, [K("mls"), K("qos"), K("trust"), Arg("{dscp|cos}")], "Keep the marking that arrives on this port"),
    spec!(L2NoMlsTrust, Modes::IF, Modes::SWITCH, [K("no"), K("mls"), K("qos"), K("trust")], "Rewrite markings arriving here to 0"),
    spec!(L2NoMlsTrust, Modes::IF, Modes::SWITCH, [K("no"), K("mls"), K("qos"), K("trust"), Rest("...")], "Rewrite markings arriving here to 0"),
    spec!(L2ShowMlsQos, EXECS, Modes::SWITCH, [K("show"), K("mls"), K("qos")], "Whether the switch classifies on arrival"),
    spec!(L2ShowMlsQosIf, EXECS, Modes::SWITCH, [K("show"), K("mls"), K("qos"), K("interface")], "Trust and markings per port"),
    spec!(L2ShowMlsQosIf, EXECS, Modes::SWITCH, [K("show"), K("mls"), K("qos"), K("interface"), Rest("INTERFACE")], "Trust and markings of one port"),
    spec!(
        L2LoopguardDefault,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("spanning-tree"), K("loopguard"), K("default")],
        "Loop guard on every switch-to-switch port"
    ),
    spec!(
        L2NoLoopguardDefault,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("no"), K("spanning-tree"), K("loopguard"), K("default")],
        "Loop guard only where set on the port"
    ),
    spec!(
        L2Bpdufilter,
        Modes::IF,
        Modes::SWITCH,
        [K("spanning-tree"), K("bpdufilter"), Arg("{enable|disable}")],
        "Send and take no BPDUs on this port"
    ),
    spec!(L2NoBpdufilter, Modes::IF, Modes::SWITCH, [K("no"), K("spanning-tree"), K("bpdufilter")], "BPDUs as usual on this port"),
    spec!(
        L2ShowStpInconsistent,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("spanning-tree"), K("inconsistentports")],
        "Ports blocked by root guard or loop guard"
    ),
    spec!(
        L2RelayTrustAll,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("dhcp"), K("relay"), K("information"), K("trust-all")],
        "Take DHCP requests with relay information but no relay address on every interface"
    ),
    spec!(
        L2NoRelayTrustAll,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("dhcp"), K("relay"), K("information"), K("trust-all")],
        "Drop DHCP requests with relay information but no relay address"
    ),
    spec!(
        L2RelayTrusted,
        Modes::IF.or(Modes::SUBIF),
        Modes::BOTH,
        [K("ip"), K("dhcp"), K("relay"), K("information"), K("trusted")],
        "Take DHCP requests with relay information but no relay address here"
    ),
    spec!(
        L2NoRelayTrusted,
        Modes::IF.or(Modes::SUBIF),
        Modes::BOTH,
        [K("no"), K("ip"), K("dhcp"), K("relay"), K("information"), K("trusted")],
        "Drop DHCP requests with relay information but no relay address here"
    ),
    spec!(ShowStp, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree")], "Spanning trees of every VLAN"),
    spec!(ShowStpRoot, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("root")], "Who the root is in each VLAN, and the way to it"),
    spec!(ShowStpBridge, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("bridge")], "This switch's own bridge ID in each VLAN"),
    spec!(ShowStpBlocked, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("blockedports")], "Ports that are not forwarding, per VLAN"),
    spec!(ShowStpVlan, EXECS, Modes::SWITCH, [K("show"), K("spanning-tree"), K("vlan"), Arg("<1-4094>")], "One VLAN's spanning tree"),
    // ---- the firewall appliance ----
    spec!(FwNameif, IFS, FW, [K("nameif"), Arg("NAME")], "Name the interface (rules, routes and NAT refer to it by this name)"),
    spec!(FwNoNameif, IFS, FW, [K("no"), K("nameif")], "Take the name away: the interface stops passing traffic"),
    spec!(FwSecurityLevel, IFS, FW, [K("security-level"), Arg("<0-100>")], "How trusted the interface is (100 most, 0 least)"),
    spec!(FwNoSecurityLevel, IFS, FW, [K("no"), K("security-level")], "Back to level 0"),
    spec!(Encapsulation, Modes::SUBIF, FW, [K("vlan"), Arg("<1-4094>")], "The 802.1Q VLAN the subinterface sends and accepts"),
    spec!(NoInterface, Modes::CONFIG, FW, [K("no"), K("interface"), Rest("<subinterface>")], "Delete a subinterface"),
    spec!(
        FwRoute,
        Modes::CONFIG,
        FW,
        [K("route"), Arg("IFNAME"), Arg("A.B.C.D"), Arg("MASK"), Arg("GATEWAY")],
        "A static route out of a named interface"
    ),
    spec!(
        FwRoute,
        Modes::CONFIG,
        FW,
        [K("route"), Arg("IFNAME"), Arg("A.B.C.D"), Arg("MASK"), Arg("GATEWAY"), Arg("<1-255>")],
        "A static route out of a named interface, with a distance"
    ),
    spec!(FwNoRoute, Modes::CONFIG, FW, [K("no"), K("route"), Arg("IFNAME"), Arg("A.B.C.D"), Arg("MASK"), Arg("GATEWAY")], "Remove a static route"),
    spec!(
        FwNoRoute,
        Modes::CONFIG,
        FW,
        [K("no"), K("route"), Arg("IFNAME"), Arg("A.B.C.D"), Arg("MASK"), Arg("GATEWAY"), Arg("<1-255>")],
        "Remove a static route"
    ),
    spec!(
        FwAccessList,
        Modes::CONFIG,
        FW,
        [K("access-list"), Arg("NAME"), K("extended"), Rest("{permit|deny} PROTOCOL SOURCE [PORT] DESTINATION [PORT]")],
        "Add a rule to an access list (addresses: any, host A.B.C.D, A.B.C.D MASK, object NAME)"
    ),
    spec!(FwNoAccessList, Modes::CONFIG, FW, [K("no"), K("access-list"), Arg("NAME")], "Delete an access list"),
    spec!(
        FwNoAccessListEntry,
        Modes::CONFIG,
        FW,
        [K("no"), K("access-list"), Arg("NAME"), K("extended"), Rest("{permit|deny} RULE")],
        "Delete one rule of an access list"
    ),
    spec!(
        FwAccessGroup,
        Modes::CONFIG,
        FW,
        [K("access-group"), Arg("ACL"), K("in"), K("interface"), Arg("IFNAME")],
        "Check traffic arriving on an interface against an access list"
    ),
    spec!(
        FwNoAccessGroup,
        Modes::CONFIG,
        FW,
        [K("no"), K("access-group"), Arg("ACL"), K("in"), K("interface"), Arg("IFNAME")],
        "Stop checking an interface against the list"
    ),
    spec!(FwObjectNetwork, Modes::CONFIG, FW, [K("object"), K("network"), Arg("NAME")], "Create or edit a network object"),
    spec!(FwNoObjectNetwork, Modes::CONFIG, FW, [K("no"), K("object"), K("network"), Arg("NAME")], "Delete a network object"),
    spec!(FwObjHost, Modes::OBJECT, FW, [K("host"), Arg("A.B.C.D")], "The object is one address"),
    spec!(FwObjSubnet, Modes::OBJECT, FW, [K("subnet"), Arg("A.B.C.D"), Arg("MASK")], "The object is a subnet"),
    spec!(
        FwObjNat,
        Modes::OBJECT,
        FW,
        [K("nat"), Arg("(REAL,MAPPED)"), K("dynamic"), Arg("{interface|A.B.C.D}")],
        "Share one address among the object's hosts (port translation)"
    ),
    spec!(FwObjNat, Modes::OBJECT, FW, [K("nat"), Arg("(REAL,MAPPED)"), K("static"), Arg("A.B.C.D")], "Give the object a fixed outside address"),
    spec!(FwObjNoNat, Modes::OBJECT, FW, [K("no"), K("nat")], "Stop translating the object"),
    spec!(
        FwSameSecurity,
        Modes::CONFIG,
        FW,
        [K("same-security-traffic"), K("permit"), K("inter-interface")],
        "Let traffic pass between interfaces of equal security level"
    ),
    spec!(
        FwNoSameSecurity,
        Modes::CONFIG,
        FW,
        [K("no"), K("same-security-traffic"), K("permit"), K("inter-interface")],
        "Interfaces of equal level don't talk unless a rule says so"
    ),
    spec!(
        FwDhcpdAddress,
        Modes::CONFIG,
        FW,
        [K("dhcpd"), K("address"), Arg("A.B.C.D-A.B.C.D"), Arg("IFNAME")],
        "Addresses the DHCP server hands out on an interface"
    ),
    spec!(FwNoDhcpdAddress, Modes::CONFIG, FW, [K("no"), K("dhcpd"), K("address"), Arg("A.B.C.D-A.B.C.D"), Arg("IFNAME")], "Remove a DHCP range"),
    spec!(FwDhcpdEnable, Modes::CONFIG, FW, [K("dhcpd"), K("enable"), Arg("IFNAME")], "Run the DHCP server on an interface"),
    spec!(FwNoDhcpdEnable, Modes::CONFIG, FW, [K("no"), K("dhcpd"), K("enable"), Arg("IFNAME")], "Stop the DHCP server on an interface"),
    spec!(FwDhcpdDns, Modes::CONFIG, FW, [K("dhcpd"), K("dns"), Arg("A.B.C.D")], "The DNS server DHCP clients are told about"),
    spec!(FwNoDhcpdDns, Modes::CONFIG, FW, [K("no"), K("dhcpd"), K("dns")], "Tell DHCP clients no DNS server"),
    spec!(FwTimeout, Modes::CONFIG, FW, [K("timeout"), Arg("{conn|udp|icmp}"), Arg("H:MM:SS")], "How long an idle connection is kept"),
    spec!(FwShowNat, EXECS, FW, [K("show"), K("nat")], "NAT rules and how often each was used"),
    spec!(FwShowXlate, EXECS, FW, [K("show"), K("xlate")], "Address translations in use"),
    spec!(FwShowConn, EXECS, FW, [K("show"), K("conn")], "Connections the firewall is tracking"),
    spec!(FwShowAccessList, EXECS, FW, [K("show"), K("access-list")], "Access lists with hit counts"),
    spec!(FwShowAccessList, EXECS, FW, [K("show"), K("access-list"), Arg("NAME")], "One access list with hit counts"),
    spec!(FwShowIntIpBrief, EXECS, FW, [K("show"), K("interfaces"), K("ip"), K("brief")], "Interface addresses and status"),
    spec!(FwShowRoute, EXECS, FW, [K("show"), K("route")], "Routing table"),
    spec!(FwShowNameif, EXECS, FW, [K("show"), K("nameif")], "Interface names and security levels"),
    spec!(FwShowDhcpdBinding, EXECS, FW, [K("show"), K("dhcpd"), K("binding")], "Addresses the DHCP server handed out"),
    spec!(FwShowObjects, EXECS, FW, [K("show"), K("object")], "Network objects"),
    spec!(FwClearConn, Modes::EXEC, FW, [K("clear"), K("conn")], "Forget every tracked connection"),
    spec!(FwClearXlate, Modes::EXEC, FW, [K("clear"), K("xlate")], "Forget the dynamic translations"),
    spec!(FwClearAclCounters, Modes::EXEC, FW, [K("clear"), K("access-list"), K("counters")], "Reset access-list hit counts"),
    spec!(
        FwSameSecurity,
        Modes::CONFIG,
        FW,
        [K("same-security-traffic"), K("permit"), K("intra-interface")],
        "Let traffic leave by the interface it came in on (hairpin)"
    ),
    spec!(
        FwNoSameSecurity,
        Modes::CONFIG,
        FW,
        [K("no"), K("same-security-traffic"), K("permit"), K("intra-interface")],
        "Traffic never leaves by the interface it came in on"
    ),
    spec!(
        FwAccessGroup,
        Modes::CONFIG,
        FW,
        [K("access-group"), Arg("ACL"), K("out"), K("interface"), Arg("IFNAME")],
        "Check traffic leaving by an interface against an access list"
    ),
    spec!(
        FwNoAccessGroup,
        Modes::CONFIG,
        FW,
        [K("no"), K("access-group"), Arg("ACL"), K("out"), K("interface"), Arg("IFNAME")],
        "Stop checking traffic leaving by the interface"
    ),
    spec!(FwAclRemark, Modes::CONFIG, FW, [K("access-list"), Arg("NAME"), K("remark"), Rest("TEXT")], "A note shown before the list's next rule"),
    spec!(FwNoAclRemark, Modes::CONFIG, FW, [K("no"), K("access-list"), Arg("NAME"), K("remark"), Rest("TEXT")], "Delete a note from an access list"),
    spec!(FwObjectGroup, Modes::CONFIG, FW, [K("object-group"), K("network"), Arg("NAME")], "Create or edit a group of addresses"),
    spec!(FwObjectGroup, Modes::CONFIG, FW, [K("object-group"), K("service"), Arg("NAME")], "Create or edit a group of services"),
    spec!(
        FwObjectGroup,
        Modes::CONFIG,
        FW,
        [K("object-group"), K("service"), Arg("NAME"), Arg("{tcp|udp|tcp-udp}")],
        "Create or edit a group of ports for TCP, UDP or both"
    ),
    spec!(FwNoObjectGroup, Modes::CONFIG, FW, [K("no"), K("object-group"), K("network"), Arg("NAME")], "Delete a group of addresses"),
    spec!(FwNoObjectGroup, Modes::CONFIG, FW, [K("no"), K("object-group"), K("service"), Arg("NAME")], "Delete a group of services"),
    spec!(
        FwGrpMember,
        Modes::OBJECT,
        FW,
        [K("network-object"), Rest("{host A.B.C.D|A.B.C.D MASK|object NAME}")],
        "Add addresses to the network group"
    ),
    spec!(FwGrpMember, Modes::OBJECT, FW, [K("group-object"), Arg("NAME")], "Add another group of the same kind"),
    spec!(FwGrpMember, Modes::OBJECT, FW, [K("port-object"), Rest("{eq PORT|range PORT PORT}")], "Add ports to the service group"),
    spec!(
        FwGrpMember,
        Modes::OBJECT,
        FW,
        [K("service-object"), Rest("{ip|icmp|tcp|udp} [destination {eq PORT|range PORT PORT}]")],
        "Add a service to the service group"
    ),
    spec!(FwGrpNoMember, Modes::OBJECT, FW, [K("no"), K("network-object"), Rest("…")], "Remove addresses from the group"),
    spec!(FwGrpNoMember, Modes::OBJECT, FW, [K("no"), K("group-object"), Arg("NAME")], "Remove a nested group"),
    spec!(FwGrpNoMember, Modes::OBJECT, FW, [K("no"), K("port-object"), Rest("…")], "Remove ports from the group"),
    spec!(FwGrpNoMember, Modes::OBJECT, FW, [K("no"), K("service-object"), Rest("…")], "Remove a service from the group"),
    spec!(
        FwIcmp,
        Modes::CONFIG,
        FW,
        [K("icmp"), Arg("{permit|deny}"), Rest("{any|host A.B.C.D|A.B.C.D MASK} [TYPE] IFNAME")],
        "Which ICMP the firewall answers on an interface (to its own address)"
    ),
    spec!(FwNoIcmp, Modes::CONFIG, FW, [K("no"), K("icmp"), Arg("{permit|deny}"), Rest("SOURCE [TYPE] IFNAME")], "Remove an icmp rule"),
    spec!(
        FwTwiceNat,
        Modes::CONFIG,
        FW,
        [
            K("nat"),
            Arg("(REAL,MAPPED)"),
            K("source"),
            Rest("{static|dynamic} REAL-OBJ {MAPPED-OBJ|interface} [destination static MAPPED-OBJ REAL-OBJ]")
        ],
        "Twice NAT: translate the source, and the destination too, by rule"
    ),
    spec!(FwNoTwiceNat, Modes::CONFIG, FW, [K("no"), K("nat"), Arg("(REAL,MAPPED)"), K("source"), Rest("…")], "Remove a twice NAT rule"),
    spec!(FwShowNatDetail, EXECS, FW, [K("show"), K("nat"), K("detail")], "NAT rules in order, with what each translates and its counters"),
    spec!(FwShowObjectGroup, EXECS, FW, [K("show"), K("object-group")], "Network and service object groups"),
    spec!(FwClassMap, Modes::CONFIG, FW, [K("class-map"), Arg("NAME")], "Create or edit a traffic class for the global policy"),
    spec!(FwNoClassMap, Modes::CONFIG, FW, [K("no"), K("class-map"), Arg("NAME")], "Delete a traffic class"),
    spec!(FwClassMatch, Modes::CLASS_MAP, FW, [K("match"), K("default-inspection-traffic")], "The traffic the inspections usually look at"),
    spec!(FwClassMatch, Modes::CLASS_MAP, FW, [K("match"), K("any")], "Every packet"),
    spec!(FwNoClassMatch, Modes::CLASS_MAP, FW, [K("no"), K("match"), Rest("CRITERION")], "Remove the match line"),
    spec!(FwPolicyMap, Modes::CONFIG, FW, [K("policy-map"), Arg("NAME")], "Create or edit a policy (what to do with each class)"),
    spec!(FwNoPolicyMap, Modes::CONFIG, FW, [K("no"), K("policy-map"), Arg("NAME")], "Delete a policy"),
    spec!(FwPolicyClass, Modes::POLICY_MAP.or(Modes::POLICY_CLASS), FW, [K("class"), Arg("NAME")], "Say what to do with a class (or class-default)"),
    spec!(FwNoPolicyClass, Modes::POLICY_MAP.or(Modes::POLICY_CLASS), FW, [K("no"), K("class"), Arg("NAME")], "Remove a class from the policy"),
    spec!(
        FwPolicyAction,
        Modes::POLICY_CLASS,
        FW,
        [K("inspect"), Rest("icmp [error]")],
        "Track ICMP like a connection (echo replies come back by themselves)"
    ),
    spec!(
        FwPolicyAction,
        Modes::POLICY_CLASS,
        FW,
        [K("set"), K("connection"), K("decrement-ttl")],
        "Count the firewall as a hop (lower TTL, answer traceroute)"
    ),
    spec!(FwNoPolicyAction, Modes::POLICY_CLASS, FW, [K("no"), K("inspect"), Rest("icmp [error]")], "Stop the inspection"),
    spec!(FwNoPolicyAction, Modes::POLICY_CLASS, FW, [K("no"), K("set"), K("connection"), K("decrement-ttl")], "Leave TTL alone again"),
    spec!(FwServicePolicy, Modes::CONFIG, FW, [K("service-policy"), Arg("NAME"), K("global")], "Apply a policy to every interface"),
    spec!(FwNoServicePolicy, Modes::CONFIG, FW, [K("no"), K("service-policy"), Arg("NAME"), K("global")], "Stop applying the global policy"),
    spec!(FwShowServicePolicy, EXECS, FW, [K("show"), K("service-policy")], "The global policy and what its inspections saw"),
    // Voice: call control on routers, voice VLANs on switch ports.
    spec!(VoiceTelephonyService, Modes::CONFIG, Modes::ROUTER, [K("telephony-service")], "Set up call control for IP phones"),
    spec!(VoiceNoTelephonyService, Modes::CONFIG, Modes::ROUTER, [K("no"), K("telephony-service")], "Turn call control off"),
    spec!(VoiceMaxEphones, Modes::TELEPHONY, Modes::ROUTER, [K("max-ephones"), Arg("<1-256>")], "How many phones may register"),
    spec!(VoiceMaxDn, Modes::TELEPHONY, Modes::ROUTER, [K("max-dn"), Arg("<1-256>")], "How many directory numbers may be defined"),
    spec!(VoiceSourceAddress, Modes::TELEPHONY, Modes::ROUTER, [K("ip"), K("source-address"), Arg("A.B.C.D")], "The address phones register at"),
    spec!(
        VoiceSourceAddress,
        Modes::TELEPHONY,
        Modes::ROUTER,
        [K("ip"), K("source-address"), Arg("A.B.C.D"), K("port"), Arg("<1-65535>")],
        "The address and UDP port phones register at"
    ),
    spec!(VoiceNoSourceAddress, Modes::TELEPHONY, Modes::ROUTER, [K("no"), K("ip"), K("source-address")], "Phones register at any address"),
    spec!(
        VoiceAutoAssign,
        Modes::TELEPHONY,
        Modes::ROUTER,
        [K("auto"), K("assign"), Arg("<1-1000>"), K("to"), Arg("<1-1000>")],
        "Hand these directory numbers to phones with no ephone entry"
    ),
    spec!(VoiceNoAutoAssign, Modes::TELEPHONY, Modes::ROUTER, [K("no"), K("auto"), K("assign")], "Stop handing out numbers"),
    spec!(VoiceEphoneDn, Modes::CONFIG, Modes::ROUTER, [K("ephone-dn"), Arg("<1-1000>")], "Define or edit a directory number"),
    spec!(VoiceNoEphoneDn, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ephone-dn"), Arg("<1-1000>")], "Delete a directory number"),
    spec!(VoiceNumber, Modes::EPHONE, Modes::ROUTER, [K("number"), Arg("DIGITS")], "The number (under ephone-dn)"),
    spec!(VoiceNoNumber, Modes::EPHONE, Modes::ROUTER, [K("no"), K("number")], "Remove the number (under ephone-dn)"),
    spec!(VoiceEphone, Modes::CONFIG, Modes::ROUTER, [K("ephone"), Arg("<1-1000>")], "Define or edit a phone"),
    spec!(VoiceNoEphone, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ephone"), Arg("<1-1000>")], "Delete a phone"),
    spec!(VoiceMacAddress, Modes::EPHONE, Modes::ROUTER, [K("mac-address"), Arg("H.H.H")], "The phone's MAC address (under ephone)"),
    spec!(VoiceButton, Modes::EPHONE, Modes::ROUTER, [K("button"), Arg("BUTTON:DN")], "Put a directory number on a line button (under ephone)"),
    spec!(VoiceNoButton, Modes::EPHONE, Modes::ROUTER, [K("no"), K("button")], "Clear the line buttons (under ephone)"),
    spec!(
        VoiceDhcpOption150,
        Modes::DHCP,
        Modes::ROUTER,
        [K("option"), K("150"), K("ip"), Arg("A.B.C.D")],
        "Tell IP phones the TFTP server (where they register)"
    ),
    spec!(VoiceNoDhcpOption150, Modes::DHCP, Modes::ROUTER, [K("no"), K("option"), K("150")], "Stop telling phones a TFTP server"),
    spec!(
        SwVoiceVlan,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("voice"), K("vlan"), Arg("<1-4094>")],
        "Phones on this access port send their traffic tagged in this VLAN"
    ),
    spec!(NoSwVoiceVlan, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("voice"), K("vlan")], "No voice VLAN on this port"),
    spec!(ShowEphone, EXECS, Modes::ROUTER, [K("show"), K("ephone")], "Phones: configured and registered"),
    spec!(ShowEphoneDn, EXECS, Modes::ROUTER, [K("show"), K("ephone-dn")], "Directory numbers and their state"),
    spec!(ShowTelephony, EXECS, Modes::ROUTER, [K("show"), K("telephony-service")], "Call control settings and counts"),
    // Automation (RESTCONF, NETCONF).
    spec!(IpHttpServer, Modes::CONFIG, Modes::ROUTER, [K("ip"), K("http"), K("server")], "Run the web server on port 80"),
    spec!(NoIpHttpServer, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ip"), K("http"), K("server")], "Stop the web server on port 80"),
    spec!(IpHttpSecureServer, Modes::CONFIG, Modes::ROUTER, [K("ip"), K("http"), K("secure-server")], "Run the web server on port 443 (HTTPS)"),
    spec!(NoIpHttpSecureServer, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ip"), K("http"), K("secure-server")], "Stop the web server on port 443"),
    spec!(
        IpHttpSecureTrustpoint,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("http"), K("secure-trustpoint"), Arg("NAME")],
        "The trustpoint whose certificate the HTTPS server shows"
    ),
    spec!(
        NoIpHttpSecureTrustpoint,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("ip"), K("http"), K("secure-trustpoint")],
        "Show no certificate (anonymous TLS)"
    ),
    spec!(
        IpHttpAuthLocal,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("http"), K("authentication"), K("local")],
        "Web requests log in with the local usernames"
    ),
    spec!(NoIpHttpAuthLocal, Modes::CONFIG, Modes::ROUTER, [K("no"), K("ip"), K("http"), K("authentication")], "Default web authentication"),
    spec!(Restconf, Modes::CONFIG, Modes::ROUTER, [K("restconf")], "Answer RESTCONF requests (RFC 8040) on the web server"),
    spec!(NoRestconf, Modes::CONFIG, Modes::ROUTER, [K("no"), K("restconf")], "Stop answering RESTCONF requests"),
    spec!(NetconfYang, Modes::CONFIG, Modes::ROUTER, [K("netconf-yang")], "Answer NETCONF sessions (RFC 6241) on port 830"),
    spec!(NoNetconfYang, Modes::CONFIG, Modes::ROUTER, [K("no"), K("netconf-yang")], "Stop answering NETCONF sessions"),
    spec!(
        ShowIpHttpServerStatus,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("ip"), K("http"), K("server"), K("status")],
        "Web server, RESTCONF and NETCONF settings"
    ),
    spec!(ShowNetconfYang, EXECS, Modes::ROUTER, [K("show"), K("netconf-yang"), K("sessions")], "NETCONF sessions served"),
    // Zone-based policy firewall and classic inspection (routers).
    spec!(ZoneSecurity, Modes::CONFIG, Modes::ROUTER, [K("zone"), K("security"), Arg("NAME")], "Create or edit a security zone"),
    spec!(NoZoneSecurity, Modes::CONFIG, Modes::ROUTER, [K("no"), K("zone"), K("security"), Arg("NAME")], "Delete a security zone"),
    spec!(ZoneDescription, Modes::ZONE.or(Modes::ZONE_PAIR), Modes::ROUTER, [K("description"), Rest("LINE")], "A note about this zone or zone pair"),
    spec!(NoZoneDescription, Modes::ZONE.or(Modes::ZONE_PAIR), Modes::ROUTER, [K("no"), K("description")], "Remove the note"),
    spec!(
        InspectClassMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("class-map"), K("type"), K("inspect"), Rest("[match-any|match-all] NAME")],
        "Create or edit a class of traffic for the zone firewall"
    ),
    spec!(
        NoInspectClassMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("class-map"), K("type"), K("inspect"), Rest("[match-any|match-all] NAME")],
        "Delete an inspect class"
    ),
    spec!(
        InspectMatchProtocol,
        Modes::INSPECT_CLASS,
        Modes::ROUTER,
        [K("match"), K("protocol"), Arg("{tcp|udp|icmp|http|https|dns|ftp|…}")],
        "Traffic of this protocol"
    ),
    spec!(
        InspectMatchAcl,
        Modes::INSPECT_CLASS,
        Modes::ROUTER,
        [K("match"), K("access-group"), Arg("<1-2699>")],
        "Traffic a numbered access list permits"
    ),
    spec!(
        InspectMatchAcl,
        Modes::INSPECT_CLASS,
        Modes::ROUTER,
        [K("match"), K("access-group"), K("name"), Arg("NAME")],
        "Traffic a named access list permits"
    ),
    spec!(InspectMatchClass, Modes::INSPECT_CLASS, Modes::ROUTER, [K("match"), K("class-map"), Arg("NAME")], "Traffic another inspect class takes"),
    spec!(NoInspectMatch, Modes::INSPECT_CLASS, Modes::ROUTER, [K("no"), K("match"), Rest("CRITERION")], "Remove a match line"),
    spec!(
        InspectPolicyMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("policy-map"), K("type"), K("inspect"), Arg("NAME")],
        "Create or edit what the zone firewall does with each class"
    ),
    spec!(
        NoInspectPolicyMap,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("policy-map"), K("type"), K("inspect"), Arg("NAME")],
        "Delete an inspect policy"
    ),
    spec!(
        InspectPolicyClass,
        Modes::INSPECT_POLICY.or(Modes::INSPECT_PCLASS),
        Modes::ROUTER,
        [K("class"), K("type"), K("inspect"), Arg("NAME")],
        "Say what to do with an inspect class"
    ),
    spec!(
        InspectPolicyClass,
        Modes::INSPECT_POLICY.or(Modes::INSPECT_PCLASS),
        Modes::ROUTER,
        [K("class"), K("class-default")],
        "Say what to do with everything else"
    ),
    spec!(
        NoInspectPolicyClass,
        Modes::INSPECT_POLICY.or(Modes::INSPECT_PCLASS),
        Modes::ROUTER,
        [K("no"), K("class"), K("type"), K("inspect"), Arg("NAME")],
        "Remove a class from the policy"
    ),
    spec!(
        NoInspectPolicyClass,
        Modes::INSPECT_POLICY.or(Modes::INSPECT_PCLASS),
        Modes::ROUTER,
        [K("no"), K("class"), K("class-default")],
        "Back to dropping everything else"
    ),
    spec!(InspectActionInspect, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("inspect")], "Let it through and let its replies back"),
    spec!(InspectActionPass, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("pass")], "Let it through, this way only"),
    spec!(InspectActionPassLog, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("pass"), K("log")], "Let it through, this way only, and log each packet"),
    spec!(InspectActionDrop, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("drop")], "Throw it away"),
    spec!(InspectActionDropLog, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("drop"), K("log")], "Throw it away and log each packet"),
    spec!(NoInspectAction, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("no"), K("inspect")], "Remove the action (the class drops)"),
    spec!(NoInspectAction, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("no"), K("pass"), Rest("[log]")], "Remove the action (the class drops)"),
    spec!(NoInspectAction, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("no"), K("pass")], "Remove the action (the class drops)"),
    spec!(NoInspectAction, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("no"), K("drop"), Rest("[log]")], "Remove the action (the class drops)"),
    spec!(NoInspectAction, Modes::INSPECT_PCLASS, Modes::ROUTER, [K("no"), K("drop")], "Remove the action (the class drops)"),
    spec!(
        ZonePairSecurity,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("zone-pair"), K("security"), Arg("NAME"), K("source"), Arg("ZONE"), K("destination"), Arg("ZONE")],
        "Create a zone pair: traffic from one zone to another"
    ),
    spec!(NoZonePairSecurity, Modes::CONFIG, Modes::ROUTER, [K("no"), K("zone-pair"), K("security"), Arg("NAME")], "Delete a zone pair"),
    spec!(
        ZonePairServicePolicy,
        Modes::ZONE_PAIR,
        Modes::ROUTER,
        [K("service-policy"), K("type"), K("inspect"), Arg("NAME")],
        "The inspect policy for this zone pair"
    ),
    spec!(NoZonePairServicePolicy, Modes::ZONE_PAIR, Modes::ROUTER, [K("no"), K("service-policy"), K("type"), K("inspect")], "Remove the policy"),
    spec!(
        NoZonePairServicePolicy,
        Modes::ZONE_PAIR,
        Modes::ROUTER,
        [K("no"), K("service-policy"), K("type"), K("inspect"), Arg("NAME")],
        "Remove the policy"
    ),
    spec!(ZoneMember, SEC_IFS, Modes::ROUTER, [K("zone-member"), K("security"), Arg("NAME")], "Put this interface in a security zone"),
    spec!(NoZoneMember, SEC_IFS, Modes::ROUTER, [K("no"), K("zone-member"), K("security")], "Take this interface out of its zone"),
    spec!(NoZoneMember, SEC_IFS, Modes::ROUTER, [K("no"), K("zone-member"), K("security"), Arg("NAME")], "Take this interface out of its zone"),
    spec!(ShowZoneSecurity, EXECS, Modes::ROUTER, [K("show"), K("zone"), K("security")], "Security zones and their interfaces"),
    spec!(ShowZoneSecurity, EXECS, Modes::ROUTER, [K("show"), K("zone"), K("security"), Arg("NAME")], "One security zone"),
    spec!(ShowZonePairSecurity, EXECS, Modes::ROUTER, [K("show"), K("zone-pair"), K("security")], "Zone pairs and their policies"),
    spec!(
        ShowInspectSessions,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("policy-map"), K("type"), K("inspect"), K("zone-pair"), K("sessions")],
        "Sessions the zone firewall inspected"
    ),
    spec!(
        ShowInspectZonePair,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("policy-map"), K("type"), K("inspect"), K("zone-pair")],
        "Each zone pair's classes, packet counts and sessions"
    ),
    spec!(ShowInspectPolicyMaps, EXECS, Modes::ROUTER, [K("show"), K("policy-map"), K("type"), K("inspect")], "Inspect policies"),
    spec!(ShowInspectClassMaps, EXECS, Modes::ROUTER, [K("show"), K("class-map"), K("type"), K("inspect")], "Inspect classes"),
    spec!(
        ClearInspectSessions,
        Modes::EXEC,
        Modes::ROUTER,
        [K("clear"), K("zone-pair"), K("inspect"), K("sessions")],
        "Forget the zone firewall's sessions"
    ),
    spec!(
        IpInspectName,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("ip"), K("inspect"), K("name"), Arg("NAME"), Arg("{tcp|udp|icmp|http|…}")],
        "Add a protocol to an inspection rule"
    ),
    spec!(
        NoIpInspectName,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("ip"), K("inspect"), K("name"), Arg("NAME"), Arg("PROTOCOL")],
        "Remove a protocol from an inspection rule"
    ),
    spec!(
        NoIpInspectName,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("ip"), K("inspect"), K("name"), Arg("NAME")],
        "Remove the whole inspection rule"
    ),
    spec!(IpInspectIf, SEC_IFS, Modes::ROUTER, [K("ip"), K("inspect"), Arg("NAME"), Arg("{in|out}")], "Inspect sessions crossing this interface"),
    spec!(NoIpInspectIf, SEC_IFS, Modes::ROUTER, [K("no"), K("ip"), K("inspect"), Arg("NAME"), Arg("{in|out}")], "Stop inspecting here"),
    spec!(ShowIpInspectSessions, EXECS, Modes::ROUTER, [K("show"), K("ip"), K("inspect"), K("sessions")], "Sessions classic inspection opened"),
    spec!(ShowIpInspectAll, EXECS, Modes::ROUTER, [K("show"), K("ip"), K("inspect"), K("all")], "Inspection rules, where they apply, and sessions"),
    spec!(
        ClearInspectSessions,
        Modes::EXEC,
        Modes::ROUTER,
        [K("clear"), K("ip"), K("inspect"), K("sessions")],
        "Forget classic inspection's sessions"
    ),
    spec!(IpMtu, SEC_IFS, Modes::ROUTER, [K("ip"), K("mtu"), Arg("<68-9216>")], "Largest IPv4 packet sent here (larger ones are fragmented)"),
    spec!(NoIpMtu, SEC_IFS, Modes::ROUTER, [K("no"), K("ip"), K("mtu")], "No IP MTU limit of its own"),
    spec!(NoIpMtu, SEC_IFS, Modes::ROUTER, [K("no"), K("ip"), K("mtu"), Arg("<68-9216>")], "No IP MTU limit of its own"),
    spec!(
        TcpAdjustMss,
        SEC_IFS,
        Modes::ROUTER,
        [K("ip"), K("tcp"), K("adjust-mss"), Arg("<500-1460>")],
        "Lower the MSS TCP SYNs crossing this interface announce"
    ),
    spec!(NoTcpAdjustMss, SEC_IFS, Modes::ROUTER, [K("no"), K("ip"), K("tcp"), K("adjust-mss")], "Leave TCP SYNs alone"),
    spec!(NoTcpAdjustMss, SEC_IFS, Modes::ROUTER, [K("no"), K("ip"), K("tcp"), K("adjust-mss"), Arg("<500-1460>")], "Leave TCP SYNs alone"),
    // IKEv2.
    spec!(Ikev2Proposal, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("ikev2"), K("proposal"), Arg("NAME")], "Define or edit an IKEv2 proposal"),
    spec!(NoIkev2Proposal, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("ikev2"), K("proposal"), Arg("NAME")], "Delete an IKEv2 proposal"),
    spec!(Ikev2Policy, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("ikev2"), K("policy"), Arg("NAME")], "Define or edit an IKEv2 policy"),
    spec!(NoIkev2Policy, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("ikev2"), K("policy"), Arg("NAME")], "Delete an IKEv2 policy"),
    spec!(Ikev2Keyring, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("ikev2"), K("keyring"), Arg("NAME")], "Define or edit an IKEv2 keyring"),
    spec!(NoIkev2Keyring, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("ikev2"), K("keyring"), Arg("NAME")], "Delete an IKEv2 keyring"),
    spec!(Ikev2Profile, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("ikev2"), K("profile"), Arg("NAME")], "Define or edit an IKEv2 profile"),
    spec!(NoIkev2Profile, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("ikev2"), K("profile"), Arg("NAME")], "Delete an IKEv2 profile"),
    spec!(
        Ikev2Encryption,
        Modes::IKEV2_PROPOSAL,
        Modes::ROUTER,
        [K("encryption"), Rest("{aes-cbc-128|aes-cbc-192|aes-cbc-256|3des} …")],
        "Ciphers the proposal offers"
    ),
    spec!(
        Ikev2Integrity,
        Modes::IKEV2_PROPOSAL,
        Modes::ROUTER,
        [K("integrity"), Rest("{sha1|sha256|md5} …")],
        "Integrity algorithms the proposal offers"
    ),
    spec!(
        Ikev2Group,
        Modes::IKEV2_PROPOSAL,
        Modes::ROUTER,
        [K("group"), Rest("{2|5|14|15|16|19|20} …")],
        "Diffie-Hellman groups the proposal offers"
    ),
    spec!(Ikev2PolicyProposal, Modes::IKEV2_POLICY, Modes::ROUTER, [K("proposal"), Arg("NAME")], "Offer this proposal"),
    spec!(
        Ikev2PolicyMatchLocal,
        Modes::IKEV2_POLICY,
        Modes::ROUTER,
        [K("match"), K("address"), K("local"), Arg("A.B.C.D")],
        "Use the policy for this local address only"
    ),
    spec!(Ikev2Peer, Modes::IKEV2_KEYRING.or(Modes::IKEV2_PEER), Modes::ROUTER, [K("peer"), Arg("NAME")], "Define or edit a peer's key"),
    spec!(
        NoIkev2Peer,
        Modes::IKEV2_KEYRING.or(Modes::IKEV2_PEER),
        Modes::ROUTER,
        [K("no"), K("peer"), Arg("NAME")],
        "Delete a peer from the keyring"
    ),
    spec!(Ikev2PeerAddress, Modes::IKEV2_PEER, Modes::ROUTER, [K("address"), Arg("A.B.C.D")], "The peer's address"),
    spec!(Ikev2PeerKey, Modes::IKEV2_PEER, Modes::ROUTER, [K("pre-shared-key"), Rest("[local|remote] KEY")], "The key shared with the peer"),
    spec!(
        Ikev2MatchRemote,
        Modes::IKEV2_PROFILE,
        Modes::ROUTER,
        [K("match"), K("identity"), K("remote"), K("address"), Rest("A.B.C.D [MASK]")],
        "Peers this profile is for"
    ),
    spec!(
        Ikev2IdentityLocal,
        Modes::IKEV2_PROFILE,
        Modes::ROUTER,
        [K("identity"), K("local"), K("address"), Arg("A.B.C.D")],
        "The identity this router presents"
    ),
    spec!(
        Ikev2AuthLocal,
        Modes::IKEV2_PROFILE,
        Modes::ROUTER,
        [K("authentication"), K("local"), Arg("{pre-share|rsa-sig}")],
        "How this router proves who it is"
    ),
    spec!(
        Ikev2AuthRemote,
        Modes::IKEV2_PROFILE,
        Modes::ROUTER,
        [K("authentication"), K("remote"), Arg("{pre-share|rsa-sig}")],
        "How the peer proves who it is"
    ),
    spec!(
        Ikev2ProfilePki,
        Modes::IKEV2_PROFILE,
        Modes::ROUTER,
        [K("pki"), K("trustpoint"), Arg("NAME")],
        "The trustpoint whose certificate signs this router's IKE_AUTH"
    ),
    spec!(Ikev2ProfileKeyring, Modes::IKEV2_PROFILE, Modes::ROUTER, [K("keyring"), K("local"), Arg("NAME")], "The keyring holding the keys"),
    spec!(Ikev2ProfileLifetime, Modes::IKEV2_PROFILE, Modes::ROUTER, [K("lifetime"), Arg("<120-86400>")], "Seconds before the IKE SA is replaced"),
    spec!(NoIkev2ProfileLifetime, Modes::IKEV2_PROFILE, Modes::ROUTER, [K("no"), K("lifetime")], "Back to the default IKE SA lifetime"),
    spec!(CryptoSetIkev2Profile, MAP_OR_PROFILE, Modes::ROUTER, [K("set"), K("ikev2-profile"), Arg("NAME")], "Negotiate this entry with IKEv2"),
    spec!(NoCryptoSetIkev2Profile, MAP_OR_PROFILE, Modes::ROUTER, [K("no"), K("set"), K("ikev2-profile")], "Back to IKEv1"),
    spec!(ShowCryptoIkev2Sa, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("ikev2"), K("sa")], "IKEv2 security associations"),
    spec!(CryptoPkiTrustpoint, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("pki"), K("trustpoint"), Arg("NAME")], "Define or edit a trustpoint"),
    spec!(NoCryptoPkiTrustpoint, Modes::CONFIG, Modes::ROUTER, [K("no"), K("crypto"), K("pki"), K("trustpoint"), Arg("NAME")], "Delete a trustpoint"),
    spec!(CryptoPkiEnroll, Modes::CONFIG, Modes::ROUTER, [K("crypto"), K("pki"), K("enroll"), Arg("NAME")], "Get a certificate for a trustpoint"),
    spec!(
        CryptoPkiAuthenticate,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("authenticate"), Arg("NAME")],
        "Fetch and trust the CA's certificate"
    ),
    spec!(
        CryptoPkiServer,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("server"), Arg("NAME")],
        "Define or edit the certificate authority"
    ),
    spec!(
        NoCryptoPkiServer,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("crypto"), K("pki"), K("server"), Arg("NAME")],
        "Delete the certificate authority"
    ),
    spec!(
        CryptoPkiImportCertificate,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("import"), Arg("NAME"), K("certificate")],
        "Paste the certificate a CA signed for a trustpoint"
    ),
    spec!(
        CryptoPkiImportCrl,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("import"), Arg("NAME"), K("crl")],
        "Paste the revocation list of a trustpoint's CA"
    ),
    spec!(
        CryptoPkiCrlRequest,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("crl"), K("request"), Arg("NAME")],
        "Fetch the revocation list of a trustpoint's CA"
    ),
    spec!(
        CryptoPkiServerRequest,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("server"), Arg("NAME"), K("request"), K("pkcs10"), K("terminal")],
        "Paste a certificate request to the certificate authority"
    ),
    spec!(
        CryptoPkiServerGrantRequest,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("server"), Arg("NAME"), K("grant"), Arg("{ID|all}")],
        "Sign a pending certificate request"
    ),
    spec!(
        CryptoPkiServerReject,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("server"), Arg("NAME"), K("reject"), Arg("{ID|all}")],
        "Refuse a pending certificate request"
    ),
    spec!(
        CryptoPkiServerRevoke,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("crypto"), K("pki"), K("server"), Arg("NAME"), K("revoke"), Arg("SERIAL")],
        "Revoke a certificate the authority signed"
    ),
    spec!(
        PkiEnrollment,
        Modes::PKI_TRUSTPOINT,
        Modes::ROUTER,
        [K("enrollment"), Rest("{selfsigned|terminal|url http://A.B.C.D[:PORT]}")],
        "Where the certificate comes from"
    ),
    spec!(
        PkiSubjectName,
        Modes::PKI_TRUSTPOINT,
        Modes::ROUTER,
        [K("subject-name"), Rest("CN=NAME[, O=ORG][, OU=UNIT][, C=XX]")],
        "The name in the certificate"
    ),
    spec!(PkiRsakeypair, Modes::PKI_TRUSTPOINT, Modes::ROUTER, [K("rsakeypair"), Arg("LABEL")], "The key pair the certificate is for"),
    spec!(
        PkiRevocationCheck,
        Modes::PKI_TRUSTPOINT,
        Modes::ROUTER,
        [K("revocation-check"), Rest("{none|crl [none]}")],
        "How revoked certificates are found"
    ),
    spec!(PkiFqdn, Modes::PKI_TRUSTPOINT, Modes::ROUTER, [K("fqdn"), Arg("NAME")], "A DNS name the certificate is also for"),
    spec!(PkiIpAddress, Modes::PKI_TRUSTPOINT, Modes::ROUTER, [K("ip-address"), Arg("A.B.C.D")], "An address the certificate is also for"),
    spec!(PkiServerIssuer, Modes::PKI_SERVER, Modes::ROUTER, [K("issuer-name"), Rest("CN=NAME[, O=ORG]")], "The CA's name"),
    spec!(PkiServerGrant, Modes::PKI_SERVER, Modes::ROUTER, [K("grant"), Arg("auto")], "Sign requests as they arrive"),
    spec!(PkiServerNoGrant, Modes::PKI_SERVER, Modes::ROUTER, [K("no"), K("grant"), K("auto")], "Hold requests until an administrator grants them"),
    spec!(PkiServerLifetime, Modes::PKI_SERVER, Modes::ROUTER, [K("lifetime"), K("certificate"), Arg("DAYS")], "How long issued certificates last"),
    spec!(
        PkiServerLifetimeCrl,
        Modes::PKI_SERVER,
        Modes::ROUTER,
        [K("lifetime"), K("crl"), Arg("HOURS")],
        "How long a published revocation list is good for"
    ),
    spec!(PkiServerShutdown, Modes::PKI_SERVER, Modes::ROUTER, [K("shutdown")], "Stop the certificate authority"),
    spec!(NoPkiServerShutdown, Modes::PKI_SERVER, Modes::ROUTER, [K("no"), K("shutdown")], "Start the certificate authority"),
    spec!(
        ShowCryptoPkiTrustpoints,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("crypto"), K("pki"), K("trustpoints")],
        "Trustpoints and their certificates' state"
    ),
    spec!(
        ShowCryptoPkiCertificates,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("crypto"), K("pki"), K("certificates")],
        "The certificates this router holds"
    ),
    spec!(ShowCryptoPkiServer, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("pki"), K("server")], "The certificate authority"),
    spec!(
        ShowCryptoPkiCrls,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("crypto"), K("pki"), K("crls")],
        "The revocation lists this router holds or publishes"
    ),
    spec!(ShowCryptoIkev2Proposal, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("ikev2"), K("proposal")], "IKEv2 proposals"),
    spec!(ShowCryptoIkev2Profile, EXECS, Modes::ROUTER, [K("show"), K("crypto"), K("ikev2"), K("profile")], "IKEv2 profiles"),
    spec!(PowerInline, Modes::IF, Modes::SWITCH, [K("power"), K("inline"), Arg("{auto|never}")], "Power over Ethernet on this port (PoE switches)"),
    spec!(ShowPowerInline, EXECS, Modes::SWITCH, [K("show"), K("power"), K("inline")], "Power over Ethernet: budget and what each port powers"),
    spec!(VoiceRegGlobal, Modes::CONFIG, Modes::ROUTER, [K("voice"), K("register"), K("global")], "SIP call control for SIP phones"),
    spec!(VoiceNoRegGlobal, Modes::CONFIG, Modes::ROUTER, [K("no"), K("voice"), K("register"), K("global")], "Turn SIP call control off"),
    spec!(VoiceRegDn, Modes::CONFIG, Modes::ROUTER, [K("voice"), K("register"), K("dn"), Arg("<1-1000>")], "Define or edit a SIP directory number"),
    spec!(
        VoiceNoRegDn,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("voice"), K("register"), K("dn"), Arg("<1-1000>")],
        "Delete a SIP directory number"
    ),
    spec!(VoiceRegPool, Modes::CONFIG, Modes::ROUTER, [K("voice"), K("register"), K("pool"), Arg("<1-1000>")], "Define or edit a SIP phone"),
    spec!(VoiceNoRegPool, Modes::CONFIG, Modes::ROUTER, [K("no"), K("voice"), K("register"), K("pool"), Arg("<1-1000>")], "Delete a SIP phone"),
    spec!(VoiceRegMode, Modes::TELEPHONY, Modes::ROUTER, [K("mode"), K("cme")], "Run as the phones' call manager (under voice register global)"),
    spec!(
        VoiceRegSource,
        Modes::TELEPHONY,
        Modes::ROUTER,
        [K("source-address"), Arg("A.B.C.D"), K("port"), Arg("<1-65535>")],
        "Where SIP phones register (under voice register global)"
    ),
    spec!(VoiceRegSource, Modes::TELEPHONY, Modes::ROUTER, [K("source-address"), Arg("A.B.C.D")], "Where SIP phones register (port 5060)"),
    spec!(VoiceRegMaxPool, Modes::TELEPHONY, Modes::ROUTER, [K("max-pool"), Arg("<1-256>")], "How many SIP phones may register"),
    spec!(VoiceRegIdMac, Modes::EPHONE, Modes::ROUTER, [K("id"), K("mac"), Arg("H.H.H")], "The SIP phone's MAC address (under voice register pool)"),
    spec!(
        VoiceRegNumberDn,
        Modes::EPHONE,
        Modes::ROUTER,
        [K("number"), Arg("<1-8>"), K("dn"), Arg("<1-1000>")],
        "Put a SIP directory number on a line (under voice register pool)"
    ),
    spec!(
        ShowVoiceRegister,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("voice"), K("register"), K("all")],
        "SIP call control: numbers, phones, registrations and calls"
    ),
    // ---- Switching and routing leftovers: CoS ----
    spec!(
        SrCosDscpMap,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("mls"), K("qos"), K("map"), K("cos-dscp"), Rest("<0-63> x8")],
        "The DSCP each CoS 0-7 becomes on ports that trust CoS"
    ),
    spec!(SrNoCosDscpMap, Modes::CONFIG, Modes::SWITCH, [K("no"), K("mls"), K("qos"), K("map"), K("cos-dscp")], "CoS x 8 again"),
    spec!(SrMlsQosCos, Modes::IF, Modes::SWITCH, [K("mls"), K("qos"), K("cos"), Arg("<0-7>")], "The CoS untagged frames arriving here count as"),
    spec!(SrNoMlsQosCos, Modes::IF, Modes::SWITCH, [K("no"), K("mls"), K("qos"), K("cos")], "Untagged frames count as CoS 0"),
    spec!(
        SrPriorityExtend,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("priority"), K("extend"), K("cos"), Arg("<0-7>")],
        "The CoS the IP phone here gives its PC's frames"
    ),
    spec!(SrNoPriorityExtend, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("priority"), K("extend")], "The PC's frames get the port's CoS"),
    spec!(SrShowMlsQosMaps, EXECS, Modes::SWITCH, [K("show"), K("mls"), K("qos"), K("maps")], "The CoS-to-DSCP and DSCP-to-CoS maps"),
    spec!(SrShowMlsQosMaps, EXECS, Modes::SWITCH, [K("show"), K("mls"), K("qos"), K("maps"), Arg("{cos-dscp|dscp-cos}")], "One QoS map"),
    // ---- Switching and routing leftovers: VRRP timers, tracking and IPv6 ----
    spec!(
        SrVrrpTimers,
        ANY_IF,
        Modes::BOTH,
        [K("vrrp"), Arg("<1-255>"), K("timers"), K("advertise"), Arg("<1-40>")],
        "Seconds between the master's advertisements"
    ),
    spec!(
        SrVrrpTimersMsec,
        ANY_IF,
        Modes::BOTH,
        [K("vrrp"), Arg("<1-255>"), K("timers"), K("advertise"), K("msec"), Arg("<10-40950>")],
        "Milliseconds between advertisements (VRRP version 3)"
    ),
    spec!(SrNoVrrpTimers, ANY_IF, Modes::BOTH, [K("no"), K("vrrp"), Arg("<1-255>"), K("timers"), K("advertise")], "Advertise every second again"),
    spec!(
        SrVrrpTrack,
        ANY_IF,
        Modes::BOTH,
        [K("vrrp"), Arg("<1-255>"), K("track"), Arg("INTERFACE")],
        "Lower the priority by 10 while that interface is down"
    ),
    spec!(
        SrVrrpTrack,
        ANY_IF,
        Modes::BOTH,
        [K("vrrp"), Arg("<1-255>"), K("track"), Arg("INTERFACE"), K("decrement"), Arg("<1-254>")],
        "Lower the priority by this much while that interface is down"
    ),
    spec!(SrNoVrrpTrack, ANY_IF, Modes::BOTH, [K("no"), K("vrrp"), Arg("<1-255>"), K("track"), Arg("INTERFACE")], "Stop tracking an interface"),
    spec!(
        SrVrrpIpv6,
        ANY_IF,
        Modes::BOTH,
        [K("vrrp"), Arg("<1-255>"), K("ipv6"), Arg("FE80::X")],
        "Share this IPv6 link-local gateway address (VRRP version 3)"
    ),
    spec!(SrNoVrrpIpv6, ANY_IF, Modes::BOTH, [K("no"), K("vrrp"), Arg("<1-255>"), K("ipv6")], "Remove the group's IPv6 address"),
    // ---- Switching and routing leftovers: EIGRP summaries ----
    spec!(
        SrIpSummaryEigrp,
        ANY_IF,
        Modes::BOTH,
        [K("ip"), K("summary-address"), K("eigrp"), Arg("<1-65535>"), Arg("A.B.C.D"), Arg("A.B.C.D")],
        "Advertise one summary instead of the routes it covers"
    ),
    spec!(
        SrNoIpSummaryEigrp,
        ANY_IF,
        Modes::BOTH,
        [K("no"), K("ip"), K("summary-address"), K("eigrp"), Arg("<1-65535>"), Arg("A.B.C.D"), Arg("A.B.C.D")],
        "Advertise the covered routes again"
    ),
    spec!(
        SrIpv6SummaryEigrp,
        ANY_IF,
        Modes::BOTH,
        [K("ipv6"), K("summary-address"), K("eigrp"), Arg("<1-65535>"), Arg("X:X::X/N")],
        "Advertise one IPv6 summary instead of the prefixes it covers"
    ),
    spec!(
        SrNoIpv6SummaryEigrp,
        ANY_IF,
        Modes::BOTH,
        [K("no"), K("ipv6"), K("summary-address"), K("eigrp"), Arg("<1-65535>"), Arg("X:X::X/N")],
        "Advertise the covered IPv6 prefixes again"
    ),
    // ---- Switching and routing leftovers: RIP timers and RIPng ----
    spec!(
        SrRipTimers,
        Modes::RIP,
        Modes::BOTH,
        [K("timers"), K("basic"), Arg("<1-65535>"), Arg("<1-65535>"), Arg("<0-65535>"), Arg("<1-65535>")],
        "Update, invalid, hold-down and flush times (seconds)"
    ),
    spec!(SrNoRipTimers, Modes::RIP, Modes::BOTH, [K("no"), K("timers"), K("basic")], "The default timers again"),
    spec!(SrIpv6RouterRip, Modes::CONFIG, Modes::BOTH, [K("ipv6"), K("router"), K("rip"), Arg("WORD")], "Start or configure RIPng"),
    spec!(SrNoIpv6RouterRip, Modes::CONFIG, Modes::BOTH, [K("no"), K("ipv6"), K("router"), K("rip"), Arg("WORD")], "Stop RIPng"),
    spec!(
        SrIpv6RipEnable,
        ANY_IF.or(Modes::LOOPBACK),
        Modes::BOTH,
        [K("ipv6"), K("rip"), Arg("WORD"), K("enable")],
        "Run this RIPng process on the interface"
    ),
    spec!(SrNoIpv6RipEnable, ANY_IF.or(Modes::LOOPBACK), Modes::BOTH, [K("no"), K("ipv6"), K("rip"), Arg("WORD"), K("enable")], "Stop RIPng here"),
    spec!(SrShowIpv6Rip, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("rip")], "RIPng: process, interfaces and neighbours"),
    spec!(SrShowIpv6RipDatabase, EXECS, Modes::BOTH, [K("show"), K("ipv6"), K("rip"), K("database")], "Prefixes RIPng knows"),
    // ---- Switching and routing leftovers: VTP pruning ----
    spec!(SrVtpPruning, Modes::CONFIG, Modes::SWITCH, [K("vtp"), K("pruning")], "Stop flooding VLANs towards switches that don't need them"),
    spec!(SrNoVtpPruning, Modes::CONFIG, Modes::SWITCH, [K("no"), K("vtp"), K("pruning")], "Flood every VLAN on every trunk again"),
    spec!(
        SrTrunkPruning,
        Modes::IF,
        Modes::SWITCH,
        [K("switchport"), K("trunk"), K("pruning"), K("vlan"), Rest("{VLANS|add VLANS|remove VLANS|except VLANS|none}")],
        "The VLANs VTP pruning may stop on this trunk"
    ),
    spec!(SrNoTrunkPruning, Modes::IF, Modes::SWITCH, [K("no"), K("switchport"), K("trunk"), K("pruning"), K("vlan")], "VLANs 2-1001 eligible again"),
    // ---- PPPoE on routers: the access concentrator and the client ----
    spec!(BbaGroup, Modes::CONFIG, Modes::ROUTER, [K("bba-group"), K("pppoe"), Arg("NAME")], "Define or edit a group of PPPoE concentrator settings"),
    spec!(NoBbaGroup, Modes::CONFIG, Modes::ROUTER, [K("no"), K("bba-group"), K("pppoe"), Arg("NAME")], "Delete a PPPoE group"),
    spec!(
        BbaTemplate,
        Modes::BBA_GROUP,
        Modes::ROUTER,
        [K("virtual-template"), Arg("<0-255>")],
        "The virtual template this group builds its sessions from"
    ),
    spec!(NoBbaTemplate, Modes::BBA_GROUP, Modes::ROUTER, [K("no"), K("virtual-template")], "The group has no template"),
    spec!(
        VtIpAddress,
        Modes::VTEMPLATE,
        Modes::ROUTER,
        [K("ip"), K("address"), Arg("A.B.C.D"), Arg("MASK")],
        "The concentrator's own address on every session"
    ),
    spec!(VtNoIpAddress, Modes::VTEMPLATE, Modes::ROUTER, [K("no"), K("ip"), K("address")], "Remove the template's address"),
    spec!(VtIpUnnumbered, Modes::VTEMPLATE, Modes::ROUTER, [K("ip"), K("unnumbered"), Rest("INTERFACE")], "Use the address of another interface"),
    spec!(VtNoIpUnnumbered, Modes::VTEMPLATE, Modes::ROUTER, [K("no"), K("ip"), K("unnumbered")], "Stop borrowing an interface's address"),
    spec!(
        VtPeerPool,
        Modes::VTEMPLATE,
        Modes::ROUTER,
        [K("peer"), K("default"), K("ip"), K("address"), K("pool"), Arg("NAME")],
        "The local pool the callers' addresses come from"
    ),
    spec!(
        VtNoPeerPool,
        Modes::VTEMPLATE,
        Modes::ROUTER,
        [K("no"), K("peer"), K("default"), K("ip"), K("address"), K("pool")],
        "Hand out no addresses"
    ),
    spec!(VtPppAuth, Modes::VTEMPLATE, Modes::ROUTER, [K("ppp"), K("authentication"), Arg("{pap|chap}")], "What a caller must prove"),
    spec!(VtNoPppAuth, Modes::VTEMPLATE, Modes::ROUTER, [K("no"), K("ppp"), K("authentication")], "Ask callers for no proof"),
    spec!(VtMtu, Modes::VTEMPLATE, Modes::ROUTER, [K("mtu"), Arg("<576-1492>")], "The largest packet of a session"),
    spec!(VtNoMtu, Modes::VTEMPLATE, Modes::ROUTER, [K("no"), K("mtu")], "The largest packet is 1492 again"),
    spec!(VtDescription, Modes::VTEMPLATE, Modes::ROUTER, [K("description"), Rest("LINE")], "Describe the template"),
    spec!(VtNoDescription, Modes::VTEMPLATE, Modes::ROUTER, [K("no"), K("description")], "Remove the description"),
    spec!(DlEncapsulation, Modes::DIALER, Modes::ROUTER, [K("encapsulation"), K("ppp")], "Run PPP on this dialer"),
    spec!(DlNoEncapsulation, Modes::DIALER, Modes::ROUTER, [K("no"), K("encapsulation")], "Stop running PPP on this dialer"),
    spec!(DlIpNegotiated, Modes::DIALER, Modes::ROUTER, [K("ip"), K("address"), K("negotiated")], "Take the address the concentrator gives"),
    spec!(DlNoIpAddress, Modes::DIALER, Modes::ROUTER, [K("no"), K("ip"), K("address")], "Take no address from the concentrator"),
    spec!(
        DlChapHostname,
        Modes::DIALER,
        Modes::ROUTER,
        [K("ppp"), K("chap"), K("hostname"), Arg("NAME")],
        "The name this dialer answers a CHAP challenge with"
    ),
    spec!(DlNoChapHostname, Modes::DIALER, Modes::ROUTER, [K("no"), K("ppp"), K("chap"), K("hostname")], "Answer with the router's own name"),
    spec!(
        DlChapPassword,
        Modes::DIALER,
        Modes::ROUTER,
        [K("ppp"), K("chap"), K("password"), Arg("SECRET")],
        "The secret this dialer answers a CHAP challenge with"
    ),
    spec!(DlNoChapPassword, Modes::DIALER, Modes::ROUTER, [K("no"), K("ppp"), K("chap"), K("password")], "Forget the CHAP secret"),
    spec!(
        DlPapSent,
        Modes::DIALER,
        Modes::ROUTER,
        [K("ppp"), K("pap"), K("sent-username"), Arg("NAME"), K("password"), Arg("SECRET")],
        "The name and secret this dialer sends when the concentrator asks for PAP"
    ),
    spec!(DlNoPapSent, Modes::DIALER, Modes::ROUTER, [K("no"), K("ppp"), K("pap"), K("sent-username")], "Send no PAP name"),
    spec!(DlPool, Modes::DIALER, Modes::ROUTER, [K("dialer"), K("pool"), Arg("<1-255>")], "The pool of ports this dialer dials from"),
    spec!(DlNoPool, Modes::DIALER, Modes::ROUTER, [K("no"), K("dialer"), K("pool")], "Dial from no pool"),
    spec!(DlMtu, Modes::DIALER, Modes::ROUTER, [K("mtu"), Arg("<576-1492>")], "The largest packet of the session"),
    spec!(DlNoMtu, Modes::DIALER, Modes::ROUTER, [K("no"), K("mtu")], "The largest packet is 1492 again"),
    spec!(DlDescription, Modes::DIALER, Modes::ROUTER, [K("description"), Rest("LINE")], "Describe the dialer"),
    spec!(DlNoDescription, Modes::DIALER, Modes::ROUTER, [K("no"), K("description")], "Remove the description"),
    spec!(DlShutdown, Modes::DIALER, Modes::ROUTER, [K("shutdown")], "Take the dialer down: it ends its session"),
    spec!(DlNoShutdown, Modes::DIALER, Modes::ROUTER, [K("no"), K("shutdown")], "Bring the dialer up: it dials"),
    spec!(PppoeEnable, Modes::IF, Modes::ROUTER, [K("pppoe"), K("enable")], "Answer PPPoE on this port with the global group"),
    spec!(PppoeEnable, Modes::IF, Modes::ROUTER, [K("pppoe"), K("enable"), K("group"), Arg("NAME")], "Answer PPPoE on this port with a group"),
    spec!(NoPppoeEnable, Modes::IF, Modes::ROUTER, [K("no"), K("pppoe"), K("enable")], "Stop answering PPPoE on this port"),
    spec!(NoPppoeEnable, Modes::IF, Modes::ROUTER, [K("no"), K("pppoe"), K("enable"), K("group"), Arg("NAME")], "Stop answering PPPoE on this port"),
    spec!(ModemInout, Modes::IF, Modes::ROUTER, [K("modem"), K("inout")], "Answer calls on this modem line with the global group"),
    spec!(ModemInout, Modes::IF, Modes::ROUTER, [K("modem"), K("inout"), K("group"), Arg("NAME")], "Answer calls on this modem line with a group"),
    spec!(NoModemInout, Modes::IF, Modes::ROUTER, [K("no"), K("modem"), K("inout")], "Stop answering calls on this modem line"),
    spec!(
        PppoeClientDial,
        Modes::IF,
        Modes::ROUTER,
        [K("pppoe-client"), K("dial-pool-number"), Arg("<1-255>")],
        "Dial PPPoE from this port for the dialers of a pool"
    ),
    spec!(NoPppoeClientDial, Modes::IF, Modes::ROUTER, [K("no"), K("pppoe-client"), K("dial-pool-number")], "Stop dialing from this port"),
    spec!(
        ShowPppoeSession,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("pppoe"), K("session")],
        "PPPoE sessions: the ones this router dialed and the ones it serves"
    ),
    spec!(
        ShowPppoeSession,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("pppoe"), K("session"), K("all")],
        "PPPoE sessions: the ones this router dialed and the ones it serves"
    ),
    spec!(ShowPppoeSummary, EXECS, Modes::ROUTER, [K("show"), K("pppoe"), K("summary")], "PPPoE totals and the ports that answer or dial"),
    spec!(ClearPppoeAll, Modes::EXEC, Modes::ROUTER, [K("clear"), K("pppoe"), K("all")], "End every PPPoE session of this router"),
    spec!(Knob, Modes::CONFIG, Modes::SWITCH, [K("dot1x"), K("system-auth-control")], "Turn on 802.1X port access control"),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("dot1x"), K("system-auth-control")], "Turn 802.1X port access control off"),
    spec!(
        Knob,
        Modes::CONFIG,
        Modes::SWITCH,
        [K("aaa"), K("authentication"), K("dot1x"), K("default"), Rest("group radius")],
        "The servers that check 802.1X logins"
    ),
    spec!(NoKnob, Modes::CONFIG, Modes::SWITCH, [K("no"), K("aaa"), K("authentication"), K("dot1x"), K("default")], "No method for 802.1X logins"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("port-control"), Arg("{auto|force-authorized|force-unauthorized}")],
        "Whether the host on this port has to log in"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("port-control")], "The port asks for no login"),
    spec!(Knob, Modes::IF, Modes::SWITCH, [K("dot1x"), K("pae"), K("authenticator")], "This port is the authenticator of the host on it"),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("dot1x"), K("pae"), K("authenticator")], "Not an authenticator port"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("event"), K("no-response"), K("action"), K("authorize"), K("vlan"), Arg("<1-4094>")],
        "The guest VLAN for a host that never answers"
    ),
    spec!(
        NoKnob,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("authentication"), K("event"), K("no-response"), K("action"), K("authorize"), K("vlan")],
        "No guest VLAN"
    ),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("event"), K("fail"), K("action"), K("authorize"), K("vlan"), Arg("<1-4094>")],
        "The VLAN for a host the server refused"
    ),
    spec!(
        NoKnob,
        Modes::IF,
        Modes::SWITCH,
        [K("no"), K("authentication"), K("event"), K("fail"), K("action"), K("authorize"), K("vlan")],
        "No auth-fail VLAN"
    ),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("dot1x"), K("timeout"), K("tx-period"), Arg("<1-65535>")],
        "Seconds between the switch's identity requests"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("dot1x"), K("timeout"), K("tx-period")], "Back to 30 seconds"),
    spec!(Knob, Modes::IF, Modes::SWITCH, [K("authentication"), K("open")], "Let traffic through this port before the host has logged in"),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("open")], "Closed access: nothing but EAPOL until the login"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("host-mode"), Arg("{single-host|multi-host|multi-auth|multi-domain}")],
        "How many hosts the port serves and how each is checked"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("host-mode")], "One host on the port again"),
    spec!(Knob, Modes::IF, Modes::SWITCH, [K("authentication"), K("order"), Rest("{dot1x|mab} ...")], "The methods tried on this port, in order"),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("order")], "The default order of methods"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("priority"), Rest("{dot1x|mab} ...")],
        "Which method wins when more than one has accepted the host"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("priority")], "The default priority of methods"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("violation"), Arg("{shutdown|restrict|protect|replace}")],
        "What the port does when a second host appears on a single-host port"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("violation")], "Shut the port down again"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("dot1x"), K("timeout"), K("quiet-period"), Arg("<1-65535>")],
        "Seconds the switch waits after a failed login before it asks again"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("dot1x"), K("timeout"), K("quiet-period")], "Back to 60 seconds"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("dot1x"), K("timeout"), K("supp-timeout"), Arg("<1-65535>")],
        "Seconds the switch waits for the host to answer a request"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("dot1x"), K("timeout"), K("supp-timeout")], "Back to 30 seconds"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("dot1x"), K("timeout"), K("server-timeout"), Arg("<1-65535>")],
        "Seconds the switch waits for the RADIUS server to answer"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("dot1x"), K("timeout"), K("server-timeout")], "Back to 30 seconds"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("dot1x"), K("timeout"), K("reauth-period"), Arg("<1-65535>")],
        "Seconds before an accepted host logs in again (with authentication periodic)"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("dot1x"), K("timeout"), K("reauth-period")], "Back to 3600 seconds"),
    spec!(
        Knob,
        Modes::IF,
        Modes::SWITCH,
        [K("authentication"), K("periodic")],
        "Hosts that were accepted log in again after the re-authentication period"
    ),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("authentication"), K("periodic")], "An accepted host stays accepted"),
    spec!(Knob, Modes::IF, Modes::SWITCH, [K("mab")], "Check a host that has no supplicant by its MAC address (MAC authentication bypass)"),
    spec!(NoKnob, Modes::IF, Modes::SWITCH, [K("no"), K("mab")], "No MAC authentication bypass on this port"),
    spec!(ShowDot1x, EXECS, Modes::SWITCH, [K("show"), K("dot1x")], "Whether 802.1X is on and how many ports it controls"),
    spec!(ShowDot1xAll, EXECS, Modes::SWITCH, [K("show"), K("dot1x"), K("all")], "Every port 802.1X controls and who is logged in on it"),
    spec!(ShowDot1xInterface, EXECS, Modes::SWITCH, [K("show"), K("dot1x"), K("interface"), Rest("<interface>")], "One port's 802.1X state"),
    spec!(
        Dot1xReauth,
        Modes::EXEC,
        Modes::SWITCH,
        [K("dot1x"), K("re-authenticate"), K("interface"), Rest("<interface>")],
        "Make the host on a port log in again"
    ),
    spec!(
        ShowAuthSessions,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("authentication"), K("sessions")],
        "One line for each port that 802.1X controls: host, method and status"
    ),
    spec!(
        ShowAuthSessionsInterface,
        EXECS,
        Modes::SWITCH,
        [K("show"), K("authentication"), K("sessions"), K("interface"), Rest("<interface>")],
        "The session of one port in detail"
    ),
    spec!(
        AaaAuthzExec,
        Modes::CONFIG,
        Modes::BOTH,
        [K("aaa"), K("authorization"), K("exec"), K("default"), Rest("{group tacacs+|local|if-authenticated|none} ...")],
        "Where a login gets its privilege level from"
    ),
    spec!(
        NoAaaAuthzExec,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("aaa"), K("authorization"), K("exec"), K("default")],
        "Logins get the privilege of the user"
    ),
    spec!(
        AaaAuthzCommands,
        Modes::CONFIG,
        Modes::BOTH,
        [K("aaa"), K("authorization"), K("commands"), Arg("<0-15>"), K("default"), Rest("{group tacacs+|local|if-authenticated|none} ...")],
        "Who may run the commands of a privilege level"
    ),
    spec!(
        NoAaaAuthzCommands,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("aaa"), K("authorization"), K("commands"), Arg("<0-15>"), K("default")],
        "Commands of that level need no authorization"
    ),
    spec!(
        AaaAcctExec,
        Modes::CONFIG,
        Modes::BOTH,
        [K("aaa"), K("accounting"), K("exec"), K("default"), Rest("{start-stop|stop-only|none} [group tacacs+] [group radius]")],
        "Record logins and logouts"
    ),
    spec!(NoAaaAcctExec, Modes::CONFIG, Modes::BOTH, [K("no"), K("aaa"), K("accounting"), K("exec"), K("default")], "Stop recording logins"),
    spec!(
        AaaAcctCommands,
        Modes::CONFIG,
        Modes::BOTH,
        [K("aaa"), K("accounting"), K("commands"), Arg("<0-15>"), K("default"), Rest("{start-stop|stop-only|none} [group tacacs+] [group radius]")],
        "Record the commands of a privilege level"
    ),
    spec!(
        NoAaaAcctCommands,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("aaa"), K("accounting"), K("commands"), Arg("<0-15>"), K("default")],
        "Stop recording the commands of that level"
    ),
    spec!(
        AaaAcctConnection,
        Modes::CONFIG,
        Modes::BOTH,
        [K("aaa"), K("accounting"), K("connection"), K("default"), Rest("{start-stop|stop-only|none} [group tacacs+] [group radius]")],
        "Record outgoing Telnet and SSH sessions"
    ),
    spec!(
        NoAaaAcctConnection,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("aaa"), K("accounting"), K("connection"), K("default")],
        "Stop recording outgoing sessions"
    ),
    spec!(
        Privilege,
        Modes::CONFIG,
        Modes::BOTH,
        [K("privilege"), Arg("{exec|configure|interface|line|router}"), K("level"), Arg("<0-15>"), Rest("<command>")],
        "Move a command to a privilege level"
    ),
    spec!(
        NoPrivilege,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("privilege"), Arg("{exec|configure|interface|line|router}"), K("level"), Arg("<0-15>"), Rest("<command>")],
        "Put a command back at its own level"
    ),
    spec!(EnableLevel, EXECS, BOTH_FW, [K("enable"), Arg("<1-15>")], "Turn on the commands of a privilege level"),
    spec!(
        EnableSecretLevel,
        Modes::CONFIG,
        Modes::BOTH,
        [K("enable"), K("secret"), K("level"), Arg("<1-15>"), Rest("[0|5] PASSWORD")],
        "Protect a privilege level with a hashed password"
    ),
    spec!(
        NoEnableSecretLevel,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("enable"), K("secret"), K("level"), Arg("<1-15>")],
        "Remove the secret of a privilege level"
    ),
    spec!(ShowAaa, EXECS, Modes::BOTH, [K("show"), K("aaa")], "AAA settings: login methods, servers, privilege rules"),
    spec!(ShowAaaAuthorization, EXECS, Modes::BOTH, [K("show"), K("aaa"), K("authorization")], "The authorization lists"),
    spec!(ShowAaaAccounting, EXECS, Modes::BOTH, [K("show"), K("aaa"), K("accounting")], "The accounting lists and the records sent"),
    // ---- Multicast routing and PIM ----
    spec!(McRouting, Modes::CONFIG, Modes::BOTH, [K("ip"), K("multicast-routing")], "Route IPv4 multicast between the interfaces that run PIM"),
    spec!(NoMcRouting, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("multicast-routing")], "Stop routing IPv4 multicast"),
    spec!(McRpAddress, Modes::CONFIG, Modes::BOTH, [K("ip"), K("pim"), K("rp-address"), Arg("A.B.C.D")], "The rendezvous point for every group"),
    spec!(
        McRpAddress,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("rp-address"), Arg("A.B.C.D"), Arg("ACL")],
        "The rendezvous point for the groups a standard access list permits"
    ),
    spec!(NoMcRpAddress, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("rp-address"), Arg("A.B.C.D")], "Remove a rendezvous point"),
    spec!(
        NoMcRpAddress,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("pim"), K("rp-address"), Arg("A.B.C.D"), Arg("ACL")],
        "Remove the rendezvous point of one access list"
    ),
    spec!(
        McPimSparse,
        KNOB_IF,
        Modes::BOTH,
        [K("ip"), K("pim"), K("sparse-mode")],
        "Run PIM here: trees are built only where a receiver asked for them"
    ),
    spec!(McPimDense, KNOB_IF, Modes::BOTH, [K("ip"), K("pim"), K("dense-mode")], "Run PIM here: flood every group, then prune where nobody listens"),
    spec!(
        McPimSparseDense,
        KNOB_IF,
        Modes::BOTH,
        [K("ip"), K("pim"), K("sparse-dense-mode")],
        "Run PIM here: sparse for groups with a rendezvous point, dense for the rest"
    ),
    spec!(NoMcPim, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("sparse-mode")], "Stop PIM on this interface"),
    spec!(NoMcPim, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("dense-mode")], "Stop PIM on this interface"),
    spec!(NoMcPim, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("sparse-dense-mode")], "Stop PIM on this interface"),
    spec!(
        McDrPriority,
        KNOB_IF,
        Modes::BOTH,
        [K("ip"), K("pim"), K("dr-priority"), Arg("<0-4294967294>")],
        "Priority in the designated router election of the link (higher wins)"
    ),
    spec!(NoMcDrPriority, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("dr-priority")], "Priority 1 again"),
    spec!(Knob, KNOB_IF, Modes::BOTH, [K("ip"), K("pim"), K("query-interval"), Arg("<1-65535>")], "Seconds between this interface's PIM hellos"),
    spec!(NoKnob, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("query-interval")], "Back to 30 seconds"),
    spec!(
        McJoinGroup,
        KNOB_IF,
        Modes::BOTH,
        [K("ip"), K("igmp"), K("join-group"), Arg("A.B.C.D")],
        "Make this interface a member of a group: the router receives its packets and asks for them"
    ),
    spec!(NoMcJoinGroup, KNOB_IF, Modes::BOTH, [K("no"), K("ip"), K("igmp"), K("join-group"), Arg("A.B.C.D")], "Leave the group"),
    spec!(
        ClearMroute,
        Modes::EXEC,
        Modes::BOTH,
        [K("clear"), K("ip"), K("mroute"), Arg("*")],
        "Forget the sources and counters of the multicast table"
    ),
    spec!(ShowMroute, EXECS, Modes::BOTH, [K("show"), K("ip"), K("mroute")], "The multicast routing table"),
    spec!(ShowMrouteCount, EXECS, Modes::BOTH, [K("show"), K("ip"), K("mroute"), K("count")], "Packets forwarded for each source and group"),
    spec!(ShowMrouteSummary, EXECS, Modes::BOTH, [K("show"), K("ip"), K("mroute"), K("summary")], "One line for each entry of the multicast table"),
    spec!(ShowMrouteGroup, EXECS, Modes::BOTH, [K("show"), K("ip"), K("mroute"), Arg("A.B.C.D")], "The entries of one group"),
    spec!(ShowPimNeighbor, EXECS, Modes::BOTH, [K("show"), K("ip"), K("pim"), K("neighbor")], "Routers heard on the interfaces that run PIM"),
    spec!(
        ShowPimInterface,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("pim"), K("interface")],
        "Interfaces that run PIM, their mode and designated router"
    ),
    spec!(ShowPimRp, EXECS, Modes::BOTH, [K("show"), K("ip"), K("pim"), K("rp"), K("mapping")], "Which rendezvous point serves which groups"),
    spec!(ShowPimRp, EXECS, Modes::BOTH, [K("show"), K("ip"), K("pim"), K("rp")], "Which rendezvous point serves which groups"),
    spec!(ShowRouterIgmpGroups, EXECS, Modes::BOTH, [K("show"), K("ip"), K("igmp"), K("groups")], "Groups with a member on each interface"),
    spec!(ShowRouterIgmpInterface, EXECS, Modes::BOTH, [K("show"), K("ip"), K("igmp"), K("interface")], "IGMP on each interface that runs PIM"),
    spec!(
        McTtlThreshold,
        KNOB_IF,
        Modes::BOTH,
        [K("ip"), K("multicast"), K("ttl-threshold"), Arg("<0-255>")],
        "Send out of this interface only multicast packets whose TTL is above this"
    ),
    spec!(
        NoMcTtlThreshold,
        KNOB_IF,
        Modes::BOTH,
        [K("no"), K("ip"), K("multicast"), K("ttl-threshold")],
        "No TTL limit on multicast sent out of this interface"
    ),
    spec!(
        ShowRpf,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("rpf"), Arg("A.B.C.D")],
        "The interface and neighbour multicast from an address has to come in by"
    ),
    spec!(
        MplsIp,
        ANY_IF,
        Modes::ROUTER,
        [K("mpls"), K("ip")],
        "Run label distribution here: labels are bound to the routes of the routing table and swapped with the neighbour that runs it too"
    ),
    spec!(NoMplsIp, ANY_IF, Modes::ROUTER, [K("no"), K("mpls"), K("ip")], "Stop label distribution on this interface"),
    spec!(
        MplsLdpRouterId,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("mpls"), K("ldp"), K("router-id"), Arg("A.B.C.D|Loopback<N>")],
        "The identifier this router uses for label distribution"
    ),
    spec!(
        MplsLdpRouterId,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("mpls"), K("ldp"), K("router-id"), Arg("A.B.C.D|Loopback<N>"), K("force")],
        "The identifier this router uses for label distribution"
    ),
    spec!(
        NoMplsLdpRouterId,
        Modes::CONFIG,
        Modes::ROUTER,
        [K("no"), K("mpls"), K("ldp"), K("router-id")],
        "The highest loopback address is the identifier again"
    ),
    spec!(
        BgpAddressFamilyVpnv4,
        Modes::BGP,
        Modes::ROUTER,
        [K("address-family"), K("vpnv4")],
        "Configure the VPN-IPv4 address family: which neighbours exchange the routes of VRFs, with their route targets"
    ),
    spec!(
        BgpAddressFamilyVpnv4,
        Modes::BGP,
        Modes::ROUTER,
        [K("address-family"), K("vpnv4"), K("unicast")],
        "Configure the VPN-IPv4 address family: which neighbours exchange the routes of VRFs, with their route targets"
    ),
    spec!(
        ShowIpBgpVpnv4All,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("ip"), K("bgp"), K("vpnv4"), K("all")],
        "The VPN routes this router exports and imports, by route distinguisher"
    ),
    spec!(ShowIpBgpVpnv4Vrf, EXECS, Modes::ROUTER, [K("show"), K("ip"), K("bgp"), K("vpnv4"), K("vrf"), Arg("NAME")], "The VPN routes of one VRF"),
    spec!(ShowMplsInterfaces, EXECS, Modes::ROUTER, [K("show"), K("mpls"), K("interfaces")], "The interfaces that run label distribution"),
    spec!(
        ShowMplsLdpNeighbor,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("mpls"), K("ldp"), K("neighbor")],
        "The routers on the other end of an interface that runs MPLS"
    ),
    spec!(
        ShowMplsLdpBindings,
        EXECS,
        Modes::ROUTER,
        [K("show"), K("mpls"), K("ldp"), K("bindings")],
        "The label each prefix has here and at each neighbour"
    ),
    spec!(ShowMplsForwarding, EXECS, Modes::ROUTER, [K("show"), K("mpls"), K("forwarding-table")], "What this router does with each incoming label"),
    spec!(
        McRpAddressOverride,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("rp-address"), Arg("A.B.C.D"), K("override")],
        "The rendezvous point for every group, even when the bootstrap router announces another"
    ),
    spec!(
        McRpAddressOverride,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("rp-address"), Arg("A.B.C.D"), Arg("ACL"), K("override")],
        "The rendezvous point for the groups a standard access list permits, even when the bootstrap router announces another"
    ),
    spec!(
        McBsrCandidate,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("bsr-candidate"), Rest("<interface> [<0-32> [<0-255>]]")],
        "Stand for bootstrap router with the address of an interface, a hash mask length and a priority (the higher wins)"
    ),
    spec!(NoMcBsrCandidate, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("bsr-candidate")], "No longer stand for bootstrap router"),
    spec!(
        NoMcBsrCandidate,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("pim"), K("bsr-candidate"), Rest("<interface>")],
        "No longer stand for bootstrap router"
    ),
    spec!(
        McRpCandidate,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("rp-candidate"), Rest("<interface> [group-list ACL] [priority <0-255>]")],
        "Offer the address of an interface to the bootstrap router as a rendezvous point (the lower priority wins)"
    ),
    spec!(NoMcRpCandidate, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("rp-candidate")], "Stop offering a rendezvous point"),
    spec!(
        NoMcRpCandidate,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("pim"), K("rp-candidate"), Rest("<interface>")],
        "Stop offering a rendezvous point"
    ),
    spec!(
        McSsmDefault,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("ssm"), K("default")],
        "Source-specific multicast for 232.0.0.0/8: no rendezvous point, trees towards the source only"
    ),
    spec!(
        McSsmRange,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("ssm"), K("range"), Arg("ACL")],
        "Source-specific multicast for the groups a standard access list permits"
    ),
    spec!(NoMcSsm, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("ssm")], "No source-specific range"),
    spec!(NoMcSsm, Modes::CONFIG, Modes::BOTH, [K("no"), K("ip"), K("pim"), K("ssm"), Rest("[default|range ACL]")], "No source-specific range"),
    spec!(
        McSptThreshold,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("spt-threshold"), K("infinity")],
        "Last-hop routers stay on the shared tree (kept: the simulator switches at the first packet)"
    ),
    spec!(
        McSptThreshold,
        Modes::CONFIG,
        Modes::BOTH,
        [K("ip"), K("pim"), K("spt-threshold"), K("infinity"), K("group-list"), Arg("ACL")],
        "Last-hop routers stay on the shared tree for the groups a list permits (kept: the simulator switches at the first packet)"
    ),
    spec!(
        NoMcSptThreshold,
        Modes::CONFIG,
        Modes::BOTH,
        [K("no"), K("ip"), K("pim"), K("spt-threshold")],
        "Switch to the shortest-path tree at the first packet"
    ),
    spec!(
        ShowPimBsr,
        EXECS,
        Modes::BOTH,
        [K("show"), K("ip"), K("pim"), K("bsr-router")],
        "The bootstrap router and the rendezvous points it announces"
    ),
];

/// Why a line didn't parse. Positions are word indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Unknown(usize),
    Ambiguous(usize, Vec<&'static str>),
    Incomplete,
}

/// The commands available in a mode on a device.
pub fn available(mode: Modes, device: Modes) -> impl Iterator<Item = &'static Spec> {
    SPECS.iter().filter(move |s| s.modes.has(mode) && s.devices.has(device))
}

/// Matches words to a command; returns it with its argument words (a `Rest` joins the rest).
pub fn resolve(words: &[&str], mode: Modes, device: Modes) -> Result<(&'static Spec, Vec<String>), ParseError> {
    let mut cands: Vec<&'static Spec> = available(mode, device).collect();
    let mut finished: Vec<(&'static Spec, usize)> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        let lw = w.to_ascii_lowercase();
        let kw_at = |s: &Spec| match s.path.get(i) {
            Some(K(k)) => Some(*k),
            _ => None,
        };
        let exact: Vec<&'static str> = cands.iter().filter_map(|s| kw_at(s)).filter(|k| k.eq_ignore_ascii_case(&lw)).collect();
        let mut prefix: Vec<&'static str> = cands.iter().filter_map(|s| kw_at(s)).filter(|k| k.to_ascii_lowercase().starts_with(&lw)).collect();
        prefix.sort_unstable();
        prefix.dedup();
        let chosen = if let Some(k) = exact.first() {
            Some(*k)
        } else if prefix.len() == 1 {
            prefix.first().copied()
        } else if prefix.len() > 1 {
            return Err(ParseError::Ambiguous(i, prefix));
        } else {
            None
        };
        // A keyword match beats free-form arguments at the same position.
        match chosen {
            Some(k) => cands.retain(|s| kw_at(s) == Some(k)),
            None => {
                for s in cands.iter().filter(|s| matches!(s.path.get(i), Some(Rest(_)))) {
                    finished.push((s, i));
                }
                cands.retain(|s| matches!(s.path.get(i), Some(Arg(_))));
            }
        }
        if cands.is_empty() {
            break;
        }
    }
    // A full keyword/argument match first, then a command whose free text took the tail.
    if let Some(s) = cands.iter().find(|s| s.path.len() == words.len()) {
        return Ok((s, args(s, words, None)));
    }
    if let Some((s, at)) = finished.into_iter().max_by_key(|(_, at)| *at) {
        return Ok((s, args(s, words, Some(at))));
    }
    if !cands.is_empty() {
        return Err(ParseError::Incomplete);
    }
    Err(ParseError::Unknown(last_known(words, mode, device)))
}

fn args(s: &Spec, words: &[&str], rest_at: Option<usize>) -> Vec<String> {
    let mut out = Vec::new();
    for (i, t) in s.path.iter().enumerate() {
        match t {
            Arg(_) => out.push(words.get(i).map(|w| w.to_string()).unwrap_or_default()),
            Rest(_) if rest_at == Some(i) => out.push(words.get(i..).map(|w| w.join(" ")).unwrap_or_default()),
            _ => {}
        }
    }
    out
}

/// The first word that stops matching anything (for the `^` marker).
fn last_known(words: &[&str], mode: Modes, device: Modes) -> usize {
    (1..=words.len()).find(|&n| words.get(..n).is_some_and(|w| matches!(resolve_prefix(w, mode, device), PrefixState::Dead))).map_or(0, |n| n - 1)
}

enum PrefixState {
    Alive(Vec<&'static Spec>),
    Dead,
}

fn resolve_prefix(words: &[&str], mode: Modes, device: Modes) -> PrefixState {
    let mut cands: Vec<&'static Spec> = available(mode, device).collect();
    for (i, w) in words.iter().enumerate() {
        let lw = w.to_ascii_lowercase();
        if cands.iter().any(|s| matches!(s.path.get(i), Some(Rest(_))))
            && !cands.iter().any(|s| matches!(s.path.get(i), Some(K(k)) if k.starts_with(&lw)))
        {
            return PrefixState::Alive(cands.into_iter().filter(|s| matches!(s.path.get(i), Some(Rest(_)))).collect());
        }
        let exact = cands.iter().any(|s| matches!(s.path.get(i), Some(K(k)) if k.eq_ignore_ascii_case(&lw)));
        cands.retain(|s| match s.path.get(i) {
            Some(K(k)) if exact => k.eq_ignore_ascii_case(&lw),
            Some(K(k)) => k.to_ascii_lowercase().starts_with(&lw),
            Some(Arg(_)) | Some(Rest(_)) => !exact,
            None => false,
        });
        if cands.is_empty() {
            return PrefixState::Dead;
        }
    }
    PrefixState::Alive(cands)
}

/// `?` help: the possible next words after `words` (when `partial` is empty) or the keywords
/// that complete `partial`, with their help text.
pub fn help(words: &[&str], partial: &str, mode: Modes, device: Modes) -> Vec<(String, &'static str)> {
    let PrefixState::Alive(cands) = resolve_prefix(words, mode, device) else { return Vec::new() };
    let i = words.len();
    let lp = partial.to_ascii_lowercase();
    let mut out: Vec<(String, &'static str)> = Vec::new();
    for s in &cands {
        let s = *s;
        let item = match s.path.get(i) {
            Some(K(k)) if k.starts_with(&lp) => Some((k.to_string(), keyword_help(&cands, i, k, s))),
            Some(Arg(a)) | Some(Rest(a)) if partial.is_empty() => Some((a.to_string(), s.help)),
            None if partial.is_empty() && s.path.len() == i => Some(("<cr>".to_string(), "")),
            _ => None,
        };
        if let Some(item) = item
            && !out.iter().any(|(w, _)| *w == item.0)
        {
            out.push(item);
        }
    }
    out
}

/// The help for keyword `k` at position `i`: the command's own text when `k` ends it or every
/// command under `k` says the same; otherwise a summary of what the word leads to.
fn keyword_help(cands: &[&'static Spec], i: usize, k: &str, first: &'static Spec) -> &'static str {
    let under: Vec<&'static Spec> = cands.iter().copied().filter(|s| matches!(s.path.get(i), Some(K(x)) if *x == k)).collect();
    if let Some(s) = under.iter().find(|s| s.path.len() == i + 1) {
        return s.help;
    }
    // Past the first word the first command's text describes the word well enough.
    if i > 0 || under.iter().all(|s| s.help == first.help) {
        return first.help;
    }
    match k {
        "show" => "Look at the device's state and configuration",
        "ip" => "IPv4 settings",
        "ipv6" => "IPv6 settings",
        "no" => "Undo a setting (or put back its default)",
        "clear" => "Empty tables and reset counters",
        "debug" => "Report events as they happen",
        "undebug" => "Stop reporting events",
        "copy" => "Copy configurations and files",
        "interface" => "Configure interfaces",
        "router" => "Configure a routing protocol",
        "spanning-tree" => "Spanning-tree settings",
        "switchport" => "How this switch port carries VLANs",
        "service" => "Device-wide services",
        "logging" => "Where log messages go",
        "ntp" => "Time from NTP servers",
        "standby" => "HSRP gateway redundancy",
        "crypto" => "Keys and VPN protection",
        "access-list" => "Numbered access lists",
        "line" => "Console and remote-access lines",
        "ping" => "Send echo requests",
        "terminal" => "Settings of this session",
        "write" => "Save the configuration",
        _ => "Several commands start here (type the word and ? for them)",
    }
}

/// Tab completion of the last word: the keyword it uniquely starts, if any.
pub fn complete(words: &[&str], partial: &str, mode: Modes, device: Modes) -> Option<&'static str> {
    if partial.is_empty() {
        return None;
    }
    let PrefixState::Alive(cands) = resolve_prefix(words, mode, device) else { return None };
    let lp = partial.to_ascii_lowercase();
    let mut kws: Vec<&'static str> = cands
        .iter()
        .filter_map(|s| match s.path.get(words.len()) {
            Some(K(k)) if k.starts_with(&lp) => Some(*k),
            _ => None,
        })
        .collect();
    kws.sort_unstable();
    kws.dedup();
    if kws.len() == 1 { kws.first().copied() } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: Modes = Modes::ROUTER;
    const S: Modes = Modes::SWITCH;

    #[test]
    fn abbreviations_resolve() {
        let (s, _) = resolve(&["conf", "t"], Modes::EXEC, R).unwrap();
        assert_eq!(s.id, Id::ConfigureTerminal);
        let (s, _) = resolve(&["sh", "ip", "int", "br"], Modes::EXEC, R).unwrap();
        assert_eq!(s.id, Id::ShowIpIntBrief);
        let (s, a) = resolve(&["int", "g0/0.10"], Modes::CONFIG, R).unwrap();
        assert_eq!((s.id, a), (Id::Interface, vec!["g0/0.10".to_string()]));
        let (s, a) = resolve(&["int", "ra", "f0/1", "-", "4"], Modes::CONFIG, S).unwrap();
        assert_eq!((s.id, a), (Id::InterfaceRange, vec!["f0/1 - 4".to_string()]));
        let (s, a) = resolve(&["ip", "route", "0.0.0.0", "0.0.0.0", "10.0.0.1"], Modes::CONFIG, R).unwrap();
        assert_eq!((s.id, a.len()), (Id::IpRoute, 3));
        let (s, _) = resolve(&["sh", "int", "trunk"], Modes::EXEC, S).unwrap();
        assert_eq!(s.id, Id::ShowIntTrunk);
        let (s, a) = resolve(&["sh", "int", "fa0/1"], Modes::EXEC, S).unwrap();
        assert_eq!((s.id, a), (Id::ShowInterface, vec!["fa0/1".to_string()]));
        let (s, _) = resolve(&["wr"], Modes::EXEC, R).unwrap();
        assert_eq!(s.id, Id::WriteMemory);
        let (s, a) = resolve(&["ping", "1.2.3.4", "rep", "3"], Modes::USER, R).unwrap();
        assert_eq!((s.id, a), (Id::PingRepeat, vec!["1.2.3.4".to_string(), "rep 3".to_string()]));
    }

    #[test]
    fn errors() {
        assert!(matches!(resolve(&["c"], Modes::EXEC, R), Err(ParseError::Ambiguous(0, _))));
        assert_eq!(resolve(&["configure"], Modes::EXEC, R).unwrap_err(), ParseError::Incomplete);
        assert_eq!(resolve(&["show", "bogus"], Modes::EXEC, R).unwrap_err(), ParseError::Unknown(1));
        assert_eq!(resolve(&["frobnicate"], Modes::EXEC, R).unwrap_err(), ParseError::Unknown(0));
        // Mode and device gate commands.
        assert!(resolve(&["configure", "terminal"], Modes::USER, R).is_err());
        assert!(resolve(&["vlan", "10"], Modes::CONFIG, R).is_err());
        assert!(resolve(&["no", "interface", "g0/0.1"], Modes::CONFIG, S).is_err());
    }

    #[test]
    fn help_and_completion() {
        let h = help(&["show"], "", Modes::EXEC, R);
        assert!(h.iter().any(|(w, _)| w == "running-config") && h.iter().any(|(w, _)| w == "ip"));
        assert!(!h.iter().any(|(w, _)| w == "vlan"));
        let h = help(&[], "con", Modes::EXEC, R);
        assert_eq!(h.iter().map(|(w, _)| w.as_str()).collect::<Vec<_>>(), ["configure"]);
        assert_eq!(complete(&["show"], "run", Modes::EXEC, R), Some("running-config"));
        assert_eq!(complete(&[], "c", Modes::EXEC, R), None);
        assert!(help(&["show", "ip", "route"], "", Modes::EXEC, R).iter().any(|(w, _)| w == "<cr>"));
    }

    #[test]
    fn every_spec_is_reachable_by_its_full_words() {
        for s in SPECS {
            let words: Vec<&str> = s
                .path
                .iter()
                .map(|t| match t {
                    K(k) => *k,
                    Arg(_) | Rest(_) => "1",
                })
                .collect();
            let mode = [
                Modes::USER,
                Modes::EXEC,
                Modes::CONFIG,
                Modes::IF,
                Modes::SUBIF,
                Modes::VLAN,
                Modes::LINE,
                Modes::DHCP,
                Modes::SVI,
                Modes::OSPF,
                Modes::ACL,
                Modes::RIP,
                Modes::ACL6,
                Modes::DHCP6,
                Modes::OSPF6,
                Modes::EIGRP,
                Modes::TUNNEL,
                Modes::LOOPBACK,
                Modes::ISAKMP,
                Modes::CRYPTO_MAP,
                Modes::IPSEC_PROFILE,
                Modes::ISAKMP_PROFILE,
                Modes::KEYRING,
                Modes::TRANSFORM,
                Modes::CLASS_MAP,
                Modes::POLICY_MAP,
                Modes::POLICY_CLASS,
                Modes::OBJECT,
                Modes::TELEPHONY,
                Modes::EPHONE,
                Modes::ZONE,
                Modes::INSPECT_CLASS,
                Modes::INSPECT_POLICY,
                Modes::INSPECT_PCLASS,
                Modes::ZONE_PAIR,
                Modes::IKEV2_PROPOSAL,
                Modes::IKEV2_POLICY,
                Modes::IKEV2_KEYRING,
                Modes::IKEV2_PEER,
                Modes::IKEV2_PROFILE,
                Modes::PKI_TRUSTPOINT,
                Modes::PKI_SERVER,
                Modes::BGP,
                Modes::ROUTE_MAP,
                Modes::TRACK,
                Modes::CLIENT_GROUP,
                Modes::BBA_GROUP,
                Modes::VTEMPLATE,
                Modes::DIALER,
                Modes::KEYCHAIN,
                Modes::KEYCHAIN_KEY,
                Modes::ARCHIVE,
                Modes::MST,
                Modes::VRF,
            ]
            .into_iter()
            .find(|m| s.modes.has(*m))
            .unwrap();
            let dev = if s.devices.has(R) {
                R
            } else if s.devices.has(S) {
                S
            } else {
                Modes::FIREWALL
            };
            let got = resolve(&words, mode, dev).unwrap_or_else(|e| panic!("{:?}: {e:?}", s.path));
            assert_eq!(got.0.id, s.id, "{:?}", s.path);
        }
    }
}
