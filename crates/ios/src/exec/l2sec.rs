//! Switch edge protection and tuning: DHCP snooping, dynamic ARP inspection, BPDU guard, root
//! guard, errdisable recovery, port-security aging, spanning-tree cost and port priority,
//! EtherChannel load balancing and LACP views, and a few small switch reports (`show vlan id`,
//! `show vlan summary`, `show dtp`, `show interfaces counters`, `show sdm prefer`).

use std::fmt::Write as _;

use netlabcraft_core::{VlanId, VlanSet};
use netlabcraft_model::l2sec::{
    ArpValidate, ERRDISABLE_INTERVAL, ErrCause, LinkType, LoadBalance, PortL2, QosTrust, SDM_TEMPLATES, StormAction, StormKind, StormLevel, UdldMode,
    vlan_list,
};
use netlabcraft_model::{Device, DeviceKind, End, Topology, ifname};
use netlabcraft_sim::stp::Role;
use netlabcraft_sim::{Sim, port_up};

use super::{Ctx, R};
use crate::grammar::Id;

fn number(text: &str, lo: u32, hi: u32, what: &str) -> Result<u32, String> {
    text.trim().parse::<u32>().ok().filter(|n| (lo..=hi).contains(n)).ok_or_else(|| format!("% {what} is a number from {lo} to {hi}"))
}

fn vlans(text: &str) -> Result<VlanSet, String> {
    VlanSet::parse_list(text).map_err(|e| format!("% {e}"))
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn short(d: &Device, port: usize) -> String {
    d.ports.get(port).map_or_else(|| "?".to_string(), |p| ifname::short(&p.name))
}

/// Runs one of this module's commands.
pub(super) fn command(c: &mut Ctx, id: Id, args: &[String]) -> R {
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    use Id::*;
    match id {
        // ---- DHCP snooping ----
        L2Snooping | L2NoSnooping => {
            let on = id == L2Snooping;
            let d = c.dm()?;
            d.l2.snooping = on;
            Ok(if on && d.l2.snooping_vlans.is_empty() {
                "DHCP snooping is on; name the VLANs it watches with `ip dhcp snooping vlan N`.".into()
            } else {
                String::new()
            })
        }
        L2SnoopingVlan | L2NoSnoopingVlan => {
            let set = vlans(arg(0))?;
            let d = c.dm()?;
            for v in set.iter() {
                if id == L2SnoopingVlan {
                    d.l2.snooping_vlans.insert(v);
                } else {
                    d.l2.snooping_vlans.remove(&v);
                }
            }
            Ok(if id == L2SnoopingVlan && !d.l2.snooping {
                "Saved; snooping acts once `ip dhcp snooping` turns it on.".into()
            } else {
                String::new()
            })
        }
        L2SnoopingOpt82 | L2NoSnoopingOpt82 => {
            c.dm()?.l2.option82 = id == L2SnoopingOpt82;
            Ok(String::new())
        }
        L2SnoopingTrust | L2NoSnoopingTrust => {
            let on = id == L2SnoopingTrust;
            c.each_if(|p, _| {
                p.l2.snoop_trust = on;
                Ok(())
            })
        }
        L2SnoopingRate | L2NoSnoopingRate => {
            let rate = if id == L2SnoopingRate { Some(number(arg(0), 1, 2048, "The rate")?) } else { None };
            c.each_if(|p, _| {
                p.l2.snoop_rate = rate;
                Ok(())
            })
        }
        L2ShowSnooping => Ok(show_snooping(c.sim, c.d()?)),
        L2ShowSnoopingBinding => Ok(show_bindings(c.sim, c.d()?)),
        L2ClearSnoopingBinding => {
            c.sim.clear_snooping(c.dev);
            Ok(String::new())
        }
        // ---- ARP inspection ----
        L2DaiVlan | L2NoDaiVlan => {
            let set = vlans(arg(0))?;
            let d = c.dm()?;
            for v in set.iter() {
                if id == L2DaiVlan {
                    d.l2.dai_vlans.insert(v);
                } else {
                    d.l2.dai_vlans.remove(&v);
                }
            }
            Ok(String::new())
        }
        L2DaiValidate => {
            let mut v = ArpValidate::default();
            for w in arg(0).split_whitespace() {
                match w.to_ascii_lowercase().as_str() {
                    "src-mac" => v.src_mac = true,
                    "dst-mac" => v.dst_mac = true,
                    "ip" => v.ip = true,
                    other => return Err(format!("% `{other}` is not a check: src-mac, dst-mac or ip")),
                }
            }
            if !v.any() {
                return Err("% Name at least one check: src-mac, dst-mac or ip".into());
            }
            c.dm()?.l2.dai_validate = v;
            Ok(String::new())
        }
        L2NoDaiValidate => {
            c.dm()?.l2.dai_validate = ArpValidate::default();
            Ok(String::new())
        }
        L2DaiTrust | L2NoDaiTrust => {
            let on = id == L2DaiTrust;
            c.each_if(|p, _| {
                p.l2.dai_trust = on;
                Ok(())
            })
        }
        L2DaiRate | L2NoDaiRate => {
            let rate = if id == L2DaiRate { Some(number(arg(0), 1, 2048, "The rate")?) } else { None };
            c.each_if(|p, _| {
                p.l2.dai_rate = rate;
                Ok(())
            })
        }
        L2ShowDai => Ok(show_dai(c.sim, c.d()?)),
        // ---- spanning-tree edge protection ----
        L2PortfastDefault | L2NoPortfastDefault => {
            let on = id == L2PortfastDefault;
            c.dm()?.l2.portfast_default = on;
            Ok(if on {
                "Every access port is now an edge port; trunks are not. Keep switches off access ports, or add BPDU guard.".into()
            } else {
                String::new()
            })
        }
        L2BpduguardDefault | L2NoBpduguardDefault => {
            c.dm()?.l2.bpduguard_default = id == L2BpduguardDefault;
            Ok(String::new())
        }
        L2Bpduguard => {
            let on = match arg(0).to_ascii_lowercase().as_str() {
                "enable" => true,
                "disable" => false,
                _ => return Err("% `enable` or `disable`".into()),
            };
            c.each_if(|p, _| {
                p.l2.bpduguard = Some(on);
                Ok(())
            })
        }
        L2NoBpduguard => c.each_if(|p, _| {
            p.l2.bpduguard = None;
            Ok(())
        }),
        L2Guard | L2NoGuard => {
            let (root, lp) = if id == L2NoGuard {
                (false, false)
            } else {
                match arg(0).to_ascii_lowercase().as_str() {
                    "root" => (true, false),
                    "loop" => (false, true),
                    "none" => (false, false),
                    _ => return Err("% `root`, `loop` or `none`".into()),
                }
            };
            c.each_if(|p, _| {
                p.l2.root_guard = root;
                p.l2.loop_guard = lp;
                Ok(())
            })
        }
        L2LoopguardDefault | L2NoLoopguardDefault => {
            c.dm()?.l2.loopguard_default = id == L2LoopguardDefault;
            Ok(String::new())
        }
        L2Bpdufilter | L2NoBpdufilter => {
            let v = if id == L2NoBpdufilter {
                None
            } else {
                Some(match arg(0).to_ascii_lowercase().as_str() {
                    "enable" => true,
                    "disable" => false,
                    _ => return Err("% `enable` or `disable`".into()),
                })
            };
            c.each_if(|p, _| {
                p.l2.bpdufilter = v;
                Ok(())
            })?;
            Ok(if v == Some(true) {
                "BPDUs stop on this port at both ends of its link: a loop through it is not caught (add loop guard at the far end).".into()
            } else {
                String::new()
            })
        }
        L2ShowStpInconsistent => Ok(show_inconsistent(c)),
        // ---- QoS trust ----
        L2MlsQos | L2NoMlsQos => {
            let on = id == L2MlsQos;
            c.dm()?.l2.mls_qos = on;
            Ok(if on { "QoS is on: ports without `mls qos trust` now rewrite arriving markings to 0.".into() } else { String::new() })
        }
        L2MlsTrust | L2NoMlsTrust => {
            let trust = if id == L2MlsTrust {
                Some(match arg(0).to_ascii_lowercase().as_str() {
                    "dscp" => QosTrust::Dscp,
                    "cos" => QosTrust::Cos,
                    _ => return Err("% `dscp` or `cos`".into()),
                })
            } else {
                None
            };
            c.each_if(|p, _| {
                p.l2.qos_trust = trust;
                Ok(())
            })?;
            Ok(if trust.is_some() && !c.d()?.l2.mls_qos {
                "Saved; trust acts once `mls qos` turns QoS on (until then every marking passes).".into()
            } else {
                String::new()
            })
        }
        L2ShowMlsQos => {
            let d = c.d()?;
            Ok(if d.l2.mls_qos {
                "QoS is enabled: markings are kept on trusted ports and rewritten to 0 on the others.".into()
            } else {
                "QoS is disabled: every marking passes through untouched.".into()
            })
        }
        L2ShowMlsQosIf => show_mls_qos_if(c.sim, c.d()?, arg(0)),
        // ---- DHCP relay information (RFC 3046) ----
        L2RelayTrustAll | L2NoRelayTrustAll => {
            c.dm()?.l2.relay_trust_all = id == L2RelayTrustAll;
            Ok(String::new())
        }
        L2RelayTrusted | L2NoRelayTrusted => {
            let on = id == L2RelayTrusted;
            c.each_if(|p, _| {
                p.l2.relay_trusted = on;
                Ok(())
            })
        }
        L2LinkType | L2NoLinkType => {
            let lt = if id == L2LinkType {
                Some(match arg(0).to_ascii_lowercase().as_str() {
                    "point-to-point" => LinkType::PointToPoint,
                    "shared" => LinkType::Shared,
                    _ => return Err("% `point-to-point` or `shared`".into()),
                })
            } else {
                None
            };
            c.each_if(|p, _| {
                p.l2.link_type = lt;
                Ok(())
            })
        }
        // ---- errdisable ----
        L2RecoveryCause | L2NoRecoveryCause => {
            let causes: Vec<ErrCause> = if arg(0).eq_ignore_ascii_case("all") {
                ErrCause::ALL.to_vec()
            } else {
                vec![ErrCause::parse(arg(0)).ok_or_else(|| {
                    format!(
                        "% `{}` is not a cause: bpduguard, psecure-violation, dhcp-rate-limit, arp-inspection, storm-control, udld, security-violation or all",
                        arg(0)
                    )
                })?]
            };
            let d = c.dm()?;
            for cause in causes {
                if id == L2RecoveryCause {
                    d.l2.recovery.insert(cause);
                } else {
                    d.l2.recovery.remove(&cause);
                }
            }
            Ok(String::new())
        }
        L2DetectCause | L2NoDetectCause => {
            let causes: Vec<ErrCause> = if arg(0).eq_ignore_ascii_case("all") {
                ErrCause::ALL.to_vec()
            } else {
                vec![ErrCause::parse(arg(0)).ok_or_else(|| {
                    format!(
                        "% `{}` is not a cause: bpduguard, psecure-violation, dhcp-rate-limit, arp-inspection, storm-control, udld, security-violation or all",
                        arg(0)
                    )
                })?]
            };
            let d = c.dm()?;
            for cause in causes {
                if id == L2NoDetectCause {
                    d.l2.detect_off.insert(cause);
                } else {
                    d.l2.detect_off.remove(&cause);
                }
            }
            Ok(String::new())
        }
        L2ShowErrDetect => {
            let l = &c.d()?.l2;
            let mut s = format!("{:<20} Shuts the port\n", "Cause");
            for cause in ErrCause::ALL {
                let _ = writeln!(s, "{:<20} {}", cause.name(), if l.detect_off.contains(&cause) { "no" } else { "yes" });
            }
            Ok(s.trim_end().to_string())
        }
        L2RecoveryInterval | L2NoRecoveryInterval => {
            let n = if id == L2RecoveryInterval { number(arg(0), 30, 86_400, "The interval (seconds)")? } else { ERRDISABLE_INTERVAL };
            c.dm()?.l2.recovery_interval = n;
            Ok(String::new())
        }
        // ---- storm control ----
        StormLevel | NoStormLevel => {
            let kind = StormKind::parse(arg(0)).ok_or("% Say one of: broadcast, multicast, unicast")?;
            let level = if id == StormLevel {
                let words: Vec<&str> = arg(1).split_whitespace().collect();
                Some(self::StormLevel::parse(&words).map_err(|e| format!("% {e}"))?)
            } else {
                None
            };
            c.each_if(|p, _| {
                p.l2.storm.set(kind, level);
                Ok(())
            })
        }
        StormAction | NoStormAction => {
            let action = if id == StormAction {
                match arg(0).to_ascii_lowercase().as_str() {
                    "shutdown" => self::StormAction::Shutdown,
                    "trap" => self::StormAction::Trap,
                    _ => return Err("% Say one of: shutdown, trap".into()),
                }
            } else {
                self::StormAction::Filter
            };
            c.each_if(|p, _| {
                p.l2.storm.action = action;
                Ok(())
            })
        }
        ShowStormControl => show_storm(c.t, c.sim, c.d()?, arg(0)),
        // ---- UDLD ----
        UdldGlobal | NoUdldGlobal => {
            let aggressive = arg(0).eq_ignore_ascii_case("aggressive");
            if !aggressive && !arg(0).eq_ignore_ascii_case("enable") {
                return Err("% Say one of: enable, aggressive".into());
            }
            let d = c.dm()?;
            d.l2.udld = if id == UdldGlobal { Some(if aggressive { UdldMode::Aggressive } else { UdldMode::Normal }) } else { None };
            Ok(String::new())
        }
        UdldMessageTime => {
            c.dm()?.l2.udld_interval = number(arg(0), 1, 90, "The message time (seconds)")?;
            Ok(String::new())
        }
        UdldReset => {
            let d = c.dm()?;
            let mut n = 0;
            for p in d.ports.iter_mut().filter(|p| p.err_disabled && p.l2.err_cause == Some(ErrCause::Udld)) {
                p.err_disabled = false;
                p.l2.err_cause = None;
                n += 1;
            }
            c.sim.udld_forget(c.dev);
            Ok(format!("{n} port{} brought back.", if n == 1 { "" } else { "s" }))
        }
        UdldPort | UdldPortAggressive | NoUdldPort => {
            let mode = match id {
                UdldPort => UdldMode::Normal,
                UdldPortAggressive => UdldMode::Aggressive,
                _ => UdldMode::Off,
            };
            c.each_if(|p, _| {
                p.l2.udld = Some(mode);
                Ok(())
            })
        }
        ShowUdld => show_udld(c.t, c.sim, c.d()?, arg(0)),
        L2ShowErrDisabled => Ok(show_err_disabled(c.d()?)),
        L2ShowRecovery => Ok(show_recovery(c.sim, c.d()?)),
        // ---- port security aging ----
        L2PsecAgingTime | L2NoPsecAgingTime => {
            let n = if id == L2PsecAgingTime { number(arg(0), 0, 1440, "The aging time (minutes)")? } else { 0 };
            c.each_if(|p, _| {
                let name = p.name.clone();
                let ps = p.port_security.as_mut().ok_or_else(|| format!("% {name} has no port security: `switchport port-security` first"))?;
                ps.aging_time = n;
                Ok(())
            })
        }
        L2PsecAgingType | L2NoPsecAgingType => {
            let kind = if id == L2PsecAgingType {
                match arg(0).to_ascii_lowercase().as_str() {
                    "absolute" => netlabcraft_model::l2sec::AgingType::Absolute,
                    "inactivity" => netlabcraft_model::l2sec::AgingType::Inactivity,
                    _ => return Err("% `absolute` or `inactivity`".into()),
                }
            } else {
                netlabcraft_model::l2sec::AgingType::Absolute
            };
            c.each_if(|p, _| {
                let name = p.name.clone();
                let ps = p.port_security.as_mut().ok_or_else(|| format!("% {name} has no port security: `switchport port-security` first"))?;
                ps.aging_type = kind;
                Ok(())
            })
        }
        // ---- spanning-tree cost and priority ----
        L2StpCost
        | L2NoStpCost
        | L2StpVlanCost
        | L2NoStpVlanCost
        | L2StpPortPriority
        | L2NoStpPortPriority
        | L2StpVlanPortPriority
        | L2NoStpVlanPortPriority => {
            let per_vlan = matches!(id, L2StpVlanCost | L2NoStpVlanCost | L2StpVlanPortPriority | L2NoStpVlanPortPriority);
            let keys: Vec<u16> = if per_vlan { vlans(arg(0))?.iter().map(VlanId::get).collect() } else { vec![0] };
            let value_at = usize::from(per_vlan);
            let cost = matches!(id, L2StpCost | L2NoStpCost | L2StpVlanCost | L2NoStpVlanCost);
            let set = matches!(id, L2StpCost | L2StpVlanCost | L2StpPortPriority | L2StpVlanPortPriority);
            let value = if !set {
                None
            } else if cost {
                Some(number(arg(value_at), 1, 200_000_000, "The cost")?)
            } else {
                let p = number(arg(value_at), 0, 240, "The port priority")?;
                if p % 16 != 0 {
                    return Err("% The port priority is a multiple of 16 from 0 to 240".into());
                }
                Some(p)
            };
            c.each_if(|p, _| {
                let map = if cost { &mut p.l2.stp_cost } else { &mut p.l2.stp_priority };
                for k in &keys {
                    match value {
                        Some(v) => {
                            map.insert(*k, v);
                        }
                        None => {
                            map.remove(k);
                        }
                    }
                }
                Ok(())
            })
        }
        L2ShowStpSummary | L2ShowStpSummaryTotals => {
            let d = c.d()?.clone();
            let mut trees = Vec::new();
            for v in d.vlans.keys().copied() {
                let tree = c.sim.spanning_tree(c.t, v).clone();
                if tree.bridges.contains_key(&d.id) {
                    trees.push((v, tree));
                }
            }
            Ok(show_stp_summary(c.t, c.sim, &d, &trees, id == L2ShowStpSummaryTotals))
        }
        L2ShowStpBrief | L2ShowStpDetailAll => {
            let d = c.d()?.clone();
            let mut trees = Vec::new();
            for v in d.vlans.keys().copied() {
                let tree = c.sim.spanning_tree(c.t, v).clone();
                if tree.bridges.contains_key(&d.id) {
                    trees.push((v, tree));
                }
            }
            if trees.is_empty() {
                return Ok("No VLAN has a port in a spanning tree yet.".into());
            }
            if id == L2ShowStpBrief {
                return Ok(show_stp_brief(c.t, c.sim, &d, &trees));
            }
            let all: Vec<String> = trees.iter().map(|(v, tree)| show_stp_detail(c.t, c.sim, &d, *v, tree)).collect();
            Ok(all.join("\n\n"))
        }
        L2ShowStpVlanBrief => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let d = c.d()?.clone();
            if !d.vlans.contains_key(&v) {
                return Err(format!("% VLAN {v} does not exist on this switch"));
            }
            let tree = c.sim.spanning_tree(c.t, v).clone();
            if !tree.bridges.contains_key(&d.id) {
                return Ok(format!("VLAN{:04}: this switch has no port in the tree", v.get()));
            }
            Ok(show_stp_brief(c.t, c.sim, &d, &[(v, tree)]))
        }
        L2ShowStpInterface => {
            let d = c.d()?.clone();
            // `show spanning-tree interface g0/1 detail`: each VLAN in full.
            let line = arg(0).trim();
            let (name, detail) = match line.rsplit_once(char::is_whitespace) {
                Some((n, w)) if w.eq_ignore_ascii_case("detail") && !n.trim().is_empty() => (n.trim(), true),
                _ => (line, false),
            };
            let r = c.iface_ref(name)?;
            if r.sub.is_some() || !d.is_switchport(r.port) {
                return Err("% That is not a switch port: it takes no part in spanning tree".into());
            }
            let mut trees = Vec::new();
            for v in d.vlans.keys().copied() {
                let tree = c.sim.spanning_tree(c.t, v).clone();
                if tree.bridges.contains_key(&d.id) {
                    trees.push((v, tree));
                }
            }
            if detail {
                return Ok(show_stp_interface_detail(c.t, c.sim, &d, r.port, &trees));
            }
            Ok(show_stp_interface(c.t, c.sim, &d, r.port, &trees))
        }
        L2ShowStpDetail => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            let d = c.d()?.clone();
            if !d.vlans.contains_key(&v) {
                return Err(format!("% VLAN {v} does not exist on this switch"));
            }
            let tree = c.sim.spanning_tree(c.t, v).clone();
            Ok(show_stp_detail(c.t, c.sim, &d, v, &tree))
        }
        // ---- EtherChannel ----
        L2LoadBalance | L2NoLoadBalance => {
            let lb = if id == L2LoadBalance {
                LoadBalance::parse(arg(0))
                    .ok_or_else(|| format!("% `{}` is not a method: src-mac, dst-mac, src-dst-mac, src-ip, dst-ip or src-dst-ip", arg(0)))?
            } else {
                LoadBalance::default()
            };
            c.dm()?.l2.load_balance = lb;
            Ok(String::new())
        }
        L2ShowLoadBalance => Ok(show_load_balance(c.d()?)),
        L2ShowPortChannel => Ok(show_port_channels(c.t, c.d()?)),
        L2LacpPriority | L2NoLacpPriority => {
            let n = if id == L2LacpPriority {
                Some(u16::try_from(number(arg(0), 1, 65_535, "The LACP port priority")?).unwrap_or(u16::MAX))
            } else {
                None
            };
            c.each_if(|p, _| {
                p.l2.lacp_priority = n;
                Ok(())
            })
        }
        L2ShowLacpNeighbor => Ok(show_lacp_neighbors(c.t, c.d()?)),
        // ---- small switch reports and settings ----
        L2ShowVlanId => {
            let v: VlanId = arg(0).parse().map_err(|e| format!("% {e}"))?;
            show_vlan_id(c.t, c.d()?, v)
        }
        L2ShowVlanSummary => Ok(show_vlan_summary(c.d()?)),
        L2ShowDtp => Ok(show_dtp(c.t, c.d()?)),
        L2ShowCounters => Ok(show_counters(c.sim, c.d()?, None, false)),
        L2ShowCountersErrors => Ok(show_counters(c.sim, c.d()?, None, true)),
        L2ClearStpCounters => {
            c.sim.clear_stp_counters(c.dev);
            Ok(String::new())
        }
        L2TrunkEncap | L2NoTrunkEncap => {
            let d = c.d()?;
            let model = d.catalogue_model();
            let w = arg(0).to_ascii_lowercase();
            if !model.multilayer() {
                return Err(format!(
                    "% A {} tags trunks with 802.1Q only, so it has no encapsulation to choose: `switchport mode trunk` is all it needs",
                    model.label
                ));
            }
            let dot1q = match w.as_str() {
                _ if id == L2NoTrunkEncap => false,
                "dot1q" => true,
                "negotiate" => false,
                "isl" => return Err("% ISL is not simulated: NetLabCraft trunks are IEEE 802.1Q; use `dot1q`".into()),
                _ => return Err("% `dot1q` or `negotiate`".into()),
            };
            c.each_if(|p, _| {
                p.l2.encap_dot1q = dot1q;
                Ok(())
            })
        }
        L2SdmPrefer => {
            let words: Vec<String> = arg(0).split_whitespace().map(str::to_ascii_lowercase).collect();
            let first = words.first().map(String::as_str).unwrap_or("");
            if !SDM_TEMPLATES.contains(&first) {
                return Err(format!("% `{first}` is not a template: {}", SDM_TEMPLATES.join(", ")));
            }
            let name = match (first, words.get(1).map(String::as_str), words.len()) {
                (_, None, _) => first.to_string(),
                ("dual-ipv4-and-ipv6", Some(second @ ("default" | "routing" | "vlan")), 2) => format!("{first} {second}"),
                _ => return Err("% Too many words: only `dual-ipv4-and-ipv6` takes a second one (default, routing or vlan)".into()),
            };
            let d = c.dm()?;
            d.l2.sdm_next = Some(name.clone());
            Ok(format!("The switch uses the {name} template after the next reload (`reload`)."))
        }
        L2NoSdmPrefer => {
            c.dm()?.l2.sdm_next = None;
            Ok("The switch goes back to the default template after the next reload.".into())
        }
        L2ShowSdm => Ok(show_sdm(c.d()?)),
        _ => Err("% Not a switch-protection command".into()),
    }
}

/// Global configuration lines, for `show running-config`.
pub(crate) fn global_lines(s: &mut String, d: &Device) {
    if d.kind != DeviceKind::Switch {
        return;
    }
    let l = &d.l2;
    let start = s.len();
    if l.snooping {
        let _ = writeln!(s, "ip dhcp snooping");
    }
    if !l.snooping_vlans.is_empty() {
        let _ = writeln!(s, "ip dhcp snooping vlan {}", vlan_list(&l.snooping_vlans));
    }
    if !l.option82 {
        let _ = writeln!(s, "no ip dhcp snooping information option");
    }
    if !l.dai_vlans.is_empty() {
        let _ = writeln!(s, "ip arp inspection vlan {}", vlan_list(&l.dai_vlans));
    }
    if l.dai_validate.any() {
        let v = l.dai_validate;
        let words: Vec<&str> = [(v.src_mac, "src-mac"), (v.dst_mac, "dst-mac"), (v.ip, "ip")].into_iter().filter(|x| x.0).map(|x| x.1).collect();
        let _ = writeln!(s, "ip arp inspection validate {}", words.join(" "));
    }
    if l.portfast_default {
        let _ = writeln!(s, "spanning-tree portfast default");
    }
    if l.bpduguard_default {
        let _ = writeln!(s, "spanning-tree portfast bpduguard default");
    }
    for cause in &l.detect_off {
        let _ = writeln!(s, "no errdisable detect cause {}", cause.name());
    }
    for cause in &l.recovery {
        let _ = writeln!(s, "errdisable recovery cause {}", cause.name());
    }
    if l.recovery_interval != ERRDISABLE_INTERVAL {
        let _ = writeln!(s, "errdisable recovery interval {}", l.recovery_interval);
    }
    match l.udld {
        Some(UdldMode::Normal) => {
            let _ = writeln!(s, "udld enable");
        }
        Some(UdldMode::Aggressive) => {
            let _ = writeln!(s, "udld aggressive");
        }
        _ => {}
    }
    if l.udld_interval != netlabcraft_model::l2sec::UDLD_INTERVAL {
        let _ = writeln!(s, "udld message time {}", l.udld_interval);
    }
    if l.load_balance != LoadBalance::default() {
        let _ = writeln!(s, "port-channel load-balance {}", l.load_balance.name());
    }
    if l.loopguard_default {
        let _ = writeln!(s, "spanning-tree loopguard default");
    }
    if l.mls_qos {
        let _ = writeln!(s, "mls qos");
    }
    super::swroute::global_lines(s, d);
    if s.len() > start {
        let _ = writeln!(s, "!");
    }
}

/// Interface lines of a switch port, for `show running-config`.
pub(crate) fn port_lines(s: &mut String, p: &netlabcraft_model::Port) {
    let l: &PortL2 = &p.l2;
    if l.encap_dot1q {
        let _ = writeln!(s, " switchport trunk encapsulation dot1q");
    }
    if let Some(ps) = &p.port_security {
        if ps.aging_time > 0 {
            let _ = writeln!(s, " switchport port-security aging time {}", ps.aging_time);
        }
        if ps.aging_type != netlabcraft_model::l2sec::AgingType::Absolute {
            let _ = writeln!(s, " switchport port-security aging type {}", ps.aging_type.name());
        }
    }
    if let Some(on) = l.bpduguard {
        let _ = writeln!(s, " spanning-tree bpduguard {}", if on { "enable" } else { "disable" });
    }
    if l.root_guard {
        let _ = writeln!(s, " spanning-tree guard root");
    }
    if l.loop_guard {
        let _ = writeln!(s, " spanning-tree guard loop");
    }
    if let Some(on) = l.bpdufilter {
        let _ = writeln!(s, " spanning-tree bpdufilter {}", if on { "enable" } else { "disable" });
    }
    if let Some(tr) = l.qos_trust {
        let _ = writeln!(s, " mls qos trust {}", tr.name());
    }
    super::swroute::port_lines(s, p);
    if let Some(lt) = l.link_type {
        let _ = writeln!(s, " spanning-tree link-type {}", lt.name());
    }
    for (k, v) in &l.stp_cost {
        match k {
            0 => writeln!(s, " spanning-tree cost {v}"),
            _ => writeln!(s, " spanning-tree vlan {k} cost {v}"),
        }
        .unwrap_or_default();
    }
    for (k, v) in &l.stp_priority {
        match k {
            0 => writeln!(s, " spanning-tree port-priority {v}"),
            _ => writeln!(s, " spanning-tree vlan {k} port-priority {v}"),
        }
        .unwrap_or_default();
    }
    for (k, v) in &l.mst_cost {
        let _ = writeln!(s, " spanning-tree mst {k} cost {v}");
    }
    for (k, v) in &l.mst_priority {
        let _ = writeln!(s, " spanning-tree mst {k} port-priority {v}");
    }
    match l.source_guard {
        Some(netlabcraft_model::l2sec::SourceGuard::Ip) => {
            let _ = writeln!(s, " ip verify source");
        }
        Some(netlabcraft_model::l2sec::SourceGuard::IpMac) => {
            let _ = writeln!(s, " ip verify source port-security");
        }
        None => {}
    }
    if let Some(n) = l.lacp_priority {
        let _ = writeln!(s, " lacp port-priority {n}");
    }
    match l.udld {
        Some(UdldMode::Normal) => {
            let _ = writeln!(s, " udld port");
        }
        Some(UdldMode::Aggressive) => {
            let _ = writeln!(s, " udld port aggressive");
        }
        Some(UdldMode::Off) => {
            let _ = writeln!(s, " no udld port");
        }
        None => {}
    }
    for kind in StormKind::ALL {
        if let Some(level) = l.storm.level(kind) {
            let _ = writeln!(s, " storm-control {} level {}", kind.name(), level.text());
        }
    }
    match l.storm.action {
        StormAction::Filter => {}
        a => {
            let _ = writeln!(s, " storm-control action {}", a.name());
        }
    }
    if l.snoop_trust {
        let _ = writeln!(s, " ip dhcp snooping trust");
    }
    if let Some(n) = l.snoop_rate {
        let _ = writeln!(s, " ip dhcp snooping limit rate {n}");
    }
    if l.dai_trust {
        let _ = writeln!(s, " ip arp inspection trust");
    }
    if let Some(n) = l.dai_rate {
        let _ = writeln!(s, " ip arp inspection limit rate {n}");
    }
}

/// Global lines of a router's DHCP relay settings, for `show running-config`.
pub(crate) fn relay_global_lines(s: &mut String, d: &Device) {
    if d.l2.relay_trust_all {
        let _ = writeln!(s, "ip dhcp relay information trust-all");
    }
}

/// Interface lines of a router port's DHCP relay settings, for `show running-config`.
pub(crate) fn relay_port_lines(s: &mut String, p: &netlabcraft_model::Port) {
    if p.l2.relay_trusted {
        let _ = writeln!(s, " ip dhcp relay information trusted");
    }
}

/// `show mls qos interface [IFACE]`.
fn show_mls_qos_if(sim: &Sim, d: &Device, only: &str) -> R {
    let ports: Vec<usize> = if only.trim().is_empty() {
        (0..d.ports.len()).filter(|i| d.ports.get(*i).is_some_and(|p| !p.routed)).collect()
    } else {
        vec![d.port_index(only.trim()).ok_or_else(|| format!("% No interface {}", only.trim()))?]
    };
    let mut s = format!("QoS {}\n", if d.l2.mls_qos { "enabled" } else { "disabled (the settings below wait for `mls qos`)" });
    let _ = writeln!(s, "{:<10} {:<8} {:<10} Rewritten", "Port", "Trust", "Kept");
    for i in ports {
        let Some(p) = d.ports.get(i) else { continue };
        let n = sim.mls_counts(d.id, i);
        let trust = p.l2.qos_trust.map_or("none", QosTrust::name);
        let _ = writeln!(s, "{:<10} {:<8} {:<10} {}", short(d, i), trust, n.kept, n.rewritten);
    }
    Ok(s.trim_end().to_string())
}

/// `show spanning-tree inconsistentports`.
fn show_inconsistent(c: &mut Ctx) -> String {
    let dev = c.dev;
    let Some(d) = c.t.device(dev).cloned() else { return String::new() };
    let d = &d;
    let vlans: Vec<VlanId> = d.vlans.keys().copied().collect();
    let mut s = format!("{:<10} {:<12} Type\n", "VLAN", "Interface");
    let mut n = 0;
    for v in vlans {
        let tree = c.sim.spanning_tree(c.t, v).clone();
        for (k, what) in
            tree.inconsistent.iter().map(|k| (k, "Root inconsistent")).chain(tree.loop_inconsistent.iter().map(|k| (k, "Loop inconsistent")))
        {
            if k.0 == dev {
                n += 1;
                let _ = writeln!(s, "{:<10} {:<12} {what}", format!("VLAN{:04}", v.get()), short(d, k.1));
            }
        }
    }
    let _ = write!(s, "{n} inconsistent port{}", if n == 1 { "" } else { "s" });
    s
}

fn show_snooping(sim: &Sim, d: &Device) -> String {
    let l = &d.l2;
    let mut s = String::new();
    let _ = writeln!(s, "DHCP snooping:            {}", on_off(l.snooping));
    let watched = if l.snooping_vlans.is_empty() { "none".to_string() } else { vlan_list(&l.snooping_vlans) };
    let _ = writeln!(s, "VLANs watched:            {watched}{}", if l.snooping { "" } else { " (inactive until snooping is on)" });
    let _ = writeln!(s, "Option 82 insertion:      {}", on_off(l.option82));
    let n = sim.snooping_counts(d.id);
    let _ = writeln!(s, "DHCP messages passed:     {}", n.dhcp_forwarded);
    let _ = writeln!(s, "DHCP messages dropped:    {}", n.dhcp_dropped);
    let _ = writeln!(s, "Source guard drops:       {}", n.source_guard_dropped);
    let ports: Vec<(usize, &netlabcraft_model::Port)> =
        d.ports.iter().enumerate().filter(|(_, p)| p.l2.snoop_trust || p.l2.snoop_rate.is_some()).collect();
    let _ = writeln!(s, "\n{:<10} {:<8} Rate limit (messages/s)", "Port", "Trusted");
    for (i, p) in &ports {
        let rate = p.l2.snoop_rate.map_or("none".to_string(), |r| r.to_string());
        let _ = writeln!(s, "{:<10} {:<8} {rate}", short(d, *i), if p.l2.snoop_trust { "yes" } else { "no" });
    }
    if ports.is_empty() {
        let _ = writeln!(s, "(every port is untrusted, with no rate limit)");
    }
    s.trim_end().to_string()
}

fn show_bindings(sim: &Sim, d: &Device) -> String {
    let list = sim.snooping_bindings(d.id);
    let now = sim.now_us();
    let mut s = format!("{:<15} {:<16} {:<10} {:<5} Port\n", "MAC address", "IP address", "Lease (s)", "VLAN");
    for b in &list {
        let left = u64::from(b.lease_s).saturating_sub(now.saturating_sub(b.at_us) / 1_000_000);
        let _ = writeln!(s, "{:<15} {:<16} {:<10} {:<5} {}", b.mac.dotted(), b.ip.to_string(), left, b.vlan.to_string(), short(d, b.port));
    }
    let _ = write!(s, "{} binding{}", list.len(), if list.len() == 1 { "" } else { "s" });
    s
}

fn show_dai(sim: &Sim, d: &Device) -> String {
    let l = &d.l2;
    let mut s = String::new();
    let vl = if l.dai_vlans.is_empty() { "none".to_string() } else { vlan_list(&l.dai_vlans) };
    let _ = writeln!(s, "VLANs inspected:  {vl}");
    let v = l.dai_validate;
    let checks: Vec<&str> = [(v.src_mac, "src-mac"), (v.dst_mac, "dst-mac"), (v.ip, "ip")].into_iter().filter(|x| x.0).map(|x| x.1).collect();
    let _ = writeln!(s, "Extra checks:     {}", if checks.is_empty() { "none".to_string() } else { checks.join(", ") });
    if !l.snooping && !l.dai_vlans.is_empty() {
        let _ = writeln!(s, "Note: DHCP snooping is off, so there are no bindings: ARP from untrusted ports is dropped.");
    }
    if !l.dai_vlans.is_empty() {
        let _ = writeln!(s, "\n{:<6} {:<10} {:<8} Failed checks", "VLAN", "Forwarded", "Dropped");
        for vlan in &l.dai_vlans {
            let n = sim.arp_inspection_counts(d.id, *vlan);
            let _ = writeln!(s, "{:<6} {:<10} {:<8} {}", vlan.to_string(), n.forwarded, n.dropped, n.dropped_validation);
        }
    }
    let ports: Vec<usize> = d.ports.iter().enumerate().filter(|(_, p)| p.l2.dai_trust || p.l2.dai_rate.is_some()).map(|(i, _)| i).collect();
    let _ = writeln!(s, "\n{:<10} {:<8} Rate limit (messages/s)", "Port", "Trusted");
    for i in &ports {
        let Some(p) = d.ports.get(*i) else { continue };
        let rate = p.l2.dai_rate.map_or("none".to_string(), |r| r.to_string());
        let _ = writeln!(s, "{:<10} {:<8} {rate}", short(d, *i), if p.l2.dai_trust { "yes" } else { "no" });
    }
    if ports.is_empty() {
        let _ = writeln!(s, "(every port is untrusted, with no rate limit)");
    }
    s.trim_end().to_string()
}

/// What shut a port, in words (`show interfaces`).
pub(crate) fn cause_words(cause: Option<ErrCause>) -> &'static str {
    match cause.unwrap_or(ErrCause::PsecureViolation) {
        ErrCause::PsecureViolation => "port security",
        ErrCause::Bpduguard => "BPDU guard",
        ErrCause::DhcpRateLimit => "the DHCP snooping rate limit",
        ErrCause::ArpInspection => "the ARP inspection rate limit",
        ErrCause::StormControl => "storm control",
        ErrCause::Udld => "UDLD (a one-way link)",
        ErrCause::SecurityViolation => "an 802.1X security violation",
    }
}

fn cause_of(p: &netlabcraft_model::Port) -> ErrCause {
    p.l2.err_cause.unwrap_or(ErrCause::PsecureViolation)
}

fn show_err_disabled(d: &Device) -> String {
    let down: Vec<(usize, &netlabcraft_model::Port)> = d.ports.iter().enumerate().filter(|(_, p)| p.err_disabled).collect();
    if down.is_empty() {
        return "No port is err-disabled.".into();
    }
    let mut s = format!("{:<10} {:<18} {:<13} Cause\n", "Port", "Description", "State");
    for (i, p) in down {
        let desc: String = p.description.chars().take(18).collect();
        let _ = writeln!(s, "{:<10} {:<18} {:<13} {}", short(d, i), desc, "err-disabled", cause_of(p).name());
    }
    s.trim_end().to_string()
}

fn show_recovery(sim: &Sim, d: &Device) -> String {
    let l = &d.l2;
    let mut s = format!("{:<20} Recovers by itself\n", "Cause");
    for cause in ErrCause::ALL {
        let _ = writeln!(s, "{:<20} {}", cause.name(), if l.recovery.contains(&cause) { "yes" } else { "no" });
    }
    let _ = writeln!(s, "\nRecovery interval: {} s", l.recovery_interval);
    let down: Vec<(usize, &netlabcraft_model::Port)> = d.ports.iter().enumerate().filter(|(_, p)| p.err_disabled).collect();
    if !down.is_empty() {
        let _ = writeln!(s, "\n{:<10} {:<20} Back up in", "Port", "Cause");
        for (i, p) in down {
            let cause = cause_of(p);
            let when = if !l.recovery.contains(&cause) {
                "never (shutdown / no shutdown)".to_string()
            } else {
                let at = sim.err_disabled_since(d.id, i).unwrap_or(sim.now_us());
                let left = (at.saturating_add(u64::from(l.recovery_interval).saturating_mul(1_000_000))).saturating_sub(sim.now_us());
                format!("{} s", left.div_ceil(1_000_000))
            };
            let _ = writeln!(s, "{:<10} {:<20} {when}", short(d, i), cause.name());
        }
    }
    s.trim_end().to_string()
}

fn port_state(sim: &Sim, d: &Device, p: usize, vlan: VlanId, role: Role) -> &'static str {
    sim.stp_transition(d.id, p, vlan).unwrap_or(role.state())
}

fn show_stp_summary(t: &Topology, sim: &Sim, d: &Device, trees: &[(VlanId, netlabcraft_sim::stp::VlanTree)], totals_only: bool) -> String {
    let l = &d.l2;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "Mode:                 {}",
        if d.mst.on {
            "mst"
        } else if d.rapid_stp {
            "rapid-pvst"
        } else {
            "pvst"
        }
    );
    let roots: Vec<String> =
        trees.iter().filter(|(_, tr)| tr.bridges.get(&d.id).is_some_and(|b| b.root == b.id)).map(|(v, _)| format!("VLAN{:04}", v.get())).collect();
    let _ = writeln!(s, "Root bridge of:       {}", if roots.is_empty() { "none".to_string() } else { roots.join(", ") });
    let _ = writeln!(s, "Portfast default:     {}", on_off(l.portfast_default));
    let _ = writeln!(s, "BPDU guard default:   {}", on_off(l.bpduguard_default));
    let guarded: Vec<String> = d.ports.iter().enumerate().filter(|(_, p)| p.l2.root_guard).map(|(i, _)| short(d, i)).collect();
    let _ = writeln!(s, "Root guard on:        {}", if guarded.is_empty() { "none".to_string() } else { guarded.join(", ") });
    let _ = writeln!(s, "Loop guard default:   {}", on_off(l.loopguard_default));
    let _ = writeln!(s, "\n{:<10} {:<9} {:<10} {:<9} {:<11} Total", "VLAN", "Blocking", "Listening", "Learning", "Forwarding");
    let mut total = [0usize; 5];
    for (v, tree) in trees {
        let mut n = [0usize; 4];
        for ((dev, p), info) in tree.ports.iter().filter(|((dev, _), i)| *dev == d.id && i.role != Role::Disabled) {
            let _ = dev;
            let i = match port_state(sim, d, *p, *v, info.role) {
                "BLK" => 0,
                "LIS" => 1,
                "LRN" => 2,
                _ => 3,
            };
            if let Some(x) = n.get_mut(i) {
                *x += 1;
            }
        }
        let sum: usize = n.iter().sum();
        for (a, b) in total.iter_mut().zip(n.iter().chain(std::iter::once(&sum))) {
            *a += b;
        }
        if !totals_only {
            let _ = writeln!(s, "{:<10} {:<9} {:<10} {:<9} {:<11} {sum}", format!("VLAN{:04}", v.get()), n[0], n[1], n[2], n[3]);
        }
    }
    let label = format!("{} VLAN{}", trees.len(), if trees.len() == 1 { "" } else { "s" });
    let _ = writeln!(s, "{:<10} {:<9} {:<10} {:<9} {:<11} {}", label, total[0], total[1], total[2], total[3], total[4]);
    let _ = t;
    s.trim_end().to_string()
}

/// The topology-change line of a VLAN's detail view: how many this switch saw, and the last.
fn stp_changes_line(t: &Topology, sim: &Sim, d: &Device, vlan: VlanId) -> String {
    let tc = sim.topology_changes(d.id, vlan);
    if tc.count == 0 {
        return "No topology change seen since the switch started or the counters were cleared".to_string();
    }
    let from = d.ports.get(tc.port).map_or(String::new(), |_| format!(" from {}", netlabcraft_sim::channel::port_label(t, d, tc.port, false)));
    format!("{} topology changes; the last was {} ago{from}", tc.count, crate::render::hms(sim.now_us().saturating_sub(tc.last_us)))
}

fn show_stp_detail(t: &Topology, sim: &Sim, d: &Device, vlan: VlanId, tree: &netlabcraft_sim::stp::VlanTree) -> String {
    let Some(me) = tree.bridges.get(&d.id) else { return format!("VLAN{:04}: this switch has no port in the tree", vlan.get()) };
    let mut s = format!("VLAN{:04} ({})\n", vlan.get(), if d.rapid_stp { "rapid spanning tree" } else { "IEEE 802.1D spanning tree" });
    let _ = writeln!(s, "  This switch:  priority {}, address {}", me.id.priority, me.id.mac.dotted());
    if me.root == me.id {
        let _ = writeln!(s, "  Root:         this switch");
    } else {
        let rp = me.root_port.map_or("-".to_string(), |p| netlabcraft_sim::channel::port_label(t, d, p, true));
        let _ =
            writeln!(s, "  Root:         priority {}, address {}; path cost {} through {rp}", me.root.priority, me.root.mac.dotted(), me.root_cost);
    }
    let _ = writeln!(s, "  Timers:       hello 2 s, max age 20 s, forward delay 15 s");
    let _ = writeln!(s, "  Changes:      {}", stp_changes_line(t, sim, d, vlan));
    for ((dev, p), info) in tree.ports.iter().filter(|((dev, _), i)| *dev == d.id && i.role != Role::Disabled) {
        let _ = dev;
        let Some(port) = d.ports.get(*p) else { continue };
        let role = match info.role {
            Role::Root => "root",
            Role::Designated => "designated",
            Role::Alternate => "alternate",
            Role::Disabled => "disabled",
        };
        let state = match port_state(sim, d, *p, vlan, info.role) {
            "LIS" => "listening",
            "LRN" => "learning",
            "BLK" => "blocking",
            _ => "forwarding",
        };
        let inconsistent = tree.inconsistent.contains(&(d.id, *p));
        let looped = tree.loop_inconsistent.contains(&(d.id, *p));
        let _ = writeln!(
            s,
            "\n  {} (port id {}.{}): {role}, {}",
            netlabcraft_sim::channel::port_label(t, d, *p, false),
            info.port_id / 1000,
            info.port_id % 1000,
            if inconsistent {
                "blocked by root guard (root-inconsistent)"
            } else if looped {
                "blocked by loop guard (loop-inconsistent: no BPDUs heard)"
            } else {
                state
            }
        );
        let lt = port.l2.link_type.map_or_else(
            || {
                let to_switch = t.peer(End { device: d.id, port: *p }).and_then(|q| t.device(q.device)).is_some_and(|x| x.kind == DeviceKind::Switch);
                if to_switch { "point-to-point (from duplex)" } else { "point-to-point (to a host)" }
            },
            |x| x.name(),
        );
        let edge = netlabcraft_sim::l2sec::edge_port(t, d, *p);
        let _ = writeln!(s, "    Path cost {}{}; link type {lt}", info.cost, if port.l2.cost(vlan).is_some() { " (set)" } else { " (from speed)" });
        let bp = sim.bpdu_counts(d.id, *p, vlan);
        let _ = writeln!(s, "    BPDUs: sent {}, received {}", bp.sent, bp.received);
        let _ = writeln!(
            s,
            "    Edge port {}; BPDU guard {}; root guard {}; loop guard {}; BPDU filter {}",
            if edge { "yes" } else { "no" },
            on_off(netlabcraft_sim::l2sec::bpduguard_on(t, d, *p)),
            on_off(port.l2.root_guard),
            on_off(netlabcraft_sim::stp::loop_guard_on(t, d.id, *p)),
            on_off(netlabcraft_sim::stp::bpdufilter_on(d, *p))
        );
    }
    s.trim_end().to_string()
}

/// `show spanning-tree brief`: a row per VLAN.
fn show_stp_brief(t: &Topology, sim: &Sim, d: &Device, trees: &[(VlanId, netlabcraft_sim::stp::VlanTree)]) -> String {
    let mut s = format!("{:<10} {:<31} {:<7} {:<10} {:<4} {:<4} Blk\n", "VLAN", "Root bridge", "Cost", "Root port", "Fwd", "Lrn");
    for (v, tree) in trees {
        let Some(me) = tree.bridges.get(&d.id) else { continue };
        let (mut fwd, mut lrn, mut blk) = (0usize, 0usize, 0usize);
        for ((_, p), info) in tree.ports.iter().filter(|((dev, _), i)| *dev == d.id && i.role != Role::Disabled) {
            match port_state(sim, d, *p, *v, info.role) {
                "BLK" => blk += 1,
                "LIS" | "LRN" => lrn += 1,
                _ => fwd += 1,
            }
        }
        let root = if me.root == me.id {
            format!("{} {} (this switch)", me.root.priority, me.root.mac.dotted())
        } else {
            format!("{} {}", me.root.priority, me.root.mac.dotted())
        };
        let via = if me.root == me.id {
            "-".to_string()
        } else {
            me.root_port.filter(|p| d.ports.get(*p).is_some()).map_or("-".to_string(), |p| netlabcraft_sim::channel::port_label(t, d, p, true))
        };
        let _ = writeln!(s, "VLAN{:04}   {root:<31} {:<7} {via:<10} {fwd:<4} {lrn:<4} {blk}", v.get(), me.root_cost);
    }
    s.trim_end().to_string()
}

/// `show spanning-tree interface X`: the port's settings, then its role and state in each VLAN.
fn show_stp_interface(t: &Topology, sim: &Sim, d: &Device, port: usize, trees: &[(VlanId, netlabcraft_sim::stp::VlanTree)]) -> String {
    let Some(p) = d.ports.get(port) else { return "% No such port".into() };
    let label = netlabcraft_sim::channel::port_label(t, d, port, false);
    let edge = netlabcraft_sim::l2sec::edge_port(t, d, port);
    let mut s = format!(
        "{label}: edge port {}; BPDU guard {}; root guard {}; loop guard {}; BPDU filter {}\n",
        if edge { "yes" } else { "no" },
        on_off(netlabcraft_sim::l2sec::bpduguard_on(t, d, port)),
        on_off(p.l2.root_guard),
        on_off(netlabcraft_sim::stp::loop_guard_on(t, d.id, port)),
        on_off(netlabcraft_sim::stp::bpdufilter_on(d, port))
    );
    let mut rows = 0usize;
    let _ = writeln!(s, "{:<10} {:<11} {:<17} {:<7} {:<8} Type", "VLAN", "Role", "State", "Cost", "Port ID");
    for (v, tree) in trees {
        let Some(info) = tree.ports.get(&(d.id, port)).filter(|i| i.role != Role::Disabled) else { continue };
        rows += 1;
        let role = match info.role {
            Role::Root => "root",
            Role::Designated => "designated",
            Role::Alternate => "alternate",
            Role::Disabled => "disabled",
        };
        let state = if tree.inconsistent.contains(&(d.id, port)) {
            "blocked (root guard)"
        } else if tree.loop_inconsistent.contains(&(d.id, port)) {
            "blocked (loop guard)"
        } else {
            match port_state(sim, d, port, *v, info.role) {
                "LIS" => "listening",
                "LRN" => "learning",
                "BLK" => "blocking",
                _ => "forwarding",
            }
        };
        let kind = if edge {
            "edge"
        } else if t.peer(End { device: d.id, port }).and_then(|q| t.device(q.device)).is_some_and(|x| x.kind == DeviceKind::Switch) {
            "point-to-point"
        } else {
            "point-to-point (host)"
        };
        let _ = writeln!(
            s,
            "VLAN{:04}   {role:<11} {state:<17} {:<7} {:<8} {kind}",
            v.get(),
            info.cost,
            format!("{}.{}", info.port_id / 1000, info.port_id % 1000)
        );
    }
    if rows == 0 {
        s.push_str("(this port is in no spanning tree: it is down, or its VLANs have no tree)");
    }
    s.trim_end().to_string()
}

/// `show spanning-tree interface X detail`: the port's settings, then one block per VLAN with the
/// port's role and state, its cost and priority, the root and the designated bridge and port.
fn show_stp_interface_detail(t: &Topology, sim: &Sim, d: &Device, port: usize, trees: &[(VlanId, netlabcraft_sim::stp::VlanTree)]) -> String {
    let Some(p) = d.ports.get(port) else { return "% No such port".into() };
    let label = netlabcraft_sim::channel::port_label(t, d, port, false);
    let edge = netlabcraft_sim::l2sec::edge_port(t, d, port);
    let mut s = format!(
        "{label}: edge port {}; BPDU guard {}; root guard {}; loop guard {}; BPDU filter {}\n",
        if edge { "yes" } else { "no" },
        on_off(netlabcraft_sim::l2sec::bpduguard_on(t, d, port)),
        on_off(p.l2.root_guard),
        on_off(netlabcraft_sim::stp::loop_guard_on(t, d.id, port)),
        on_off(netlabcraft_sim::stp::bpdufilter_on(d, port))
    );
    let peer = t.peer(End { device: d.id, port });
    let mut rows = 0usize;
    for (v, tree) in trees {
        let (Some(info), Some(me)) = (tree.ports.get(&(d.id, port)).filter(|i| i.role != Role::Disabled), tree.bridges.get(&d.id)) else {
            continue;
        };
        rows += 1;
        let role = match info.role {
            Role::Root => "root",
            Role::Designated => "designated",
            Role::Alternate => "alternate",
            Role::Disabled => "disabled",
        };
        let state = if tree.inconsistent.contains(&(d.id, port)) {
            "blocked by root guard (root-inconsistent)"
        } else if tree.loop_inconsistent.contains(&(d.id, port)) {
            "blocked by loop guard (loop-inconsistent)"
        } else {
            match port_state(sim, d, port, *v, info.role) {
                "LIS" => "listening",
                "LRN" => "learning",
                "BLK" => "blocking",
                _ => "forwarding",
            }
        };
        let _ = writeln!(s, "\nPort {} ({label}) of VLAN{:04} is {role}, {state}", port + 1, v.get());
        let _ = writeln!(
            s,
            "  Path cost {}{}, port priority {}, port id {}.{}",
            info.cost,
            if p.l2.cost(*v).is_some() { " (set)" } else { " (from speed)" },
            info.port_id / 1000,
            info.port_id / 1000,
            info.port_id % 1000
        );
        let _ = writeln!(s, "  Root: priority {}, address {}", me.root.priority, me.root.mac.dotted());
        // The designated bridge of this port's segment: this switch, or the one across the cable.
        let across = peer.and_then(|q| {
            let b = tree.bridges.get(&q.device)?;
            let pi = tree.ports.get(&(q.device, q.port))?;
            Some((b, pi))
        });
        match (info.role, across) {
            (Role::Designated, _) => {
                let _ = writeln!(
                    s,
                    "  Designated bridge: this switch, priority {}, address {}; port id {}.{}, path cost to the root {}",
                    me.id.priority,
                    me.id.mac.dotted(),
                    info.port_id / 1000,
                    info.port_id % 1000,
                    me.root_cost
                );
            }
            (_, Some((b, pi))) => {
                let _ = writeln!(
                    s,
                    "  Designated bridge: priority {}, address {}; port id {}.{}, path cost to the root {}",
                    b.id.priority,
                    b.id.mac.dotted(),
                    pi.port_id / 1000,
                    pi.port_id % 1000,
                    b.root_cost
                );
            }
            _ => s.push_str("  Designated bridge: not known (the far end is not a switch in this tree)\n"),
        }
        let lt = p.l2.link_type.map_or_else(
            || {
                let to_switch = peer.and_then(|q| t.device(q.device)).is_some_and(|x| x.kind == DeviceKind::Switch);
                if to_switch { "point-to-point (from duplex)" } else { "point-to-point (to a host)" }
            },
            |x| x.name(),
        );
        let _ = writeln!(s, "  Link type {lt}");
        let bp = sim.bpdu_counts(d.id, port, *v);
        let _ = writeln!(s, "  BPDUs: sent {}, received {}", bp.sent, bp.received);
        let _ = writeln!(s, "  Topology changes in this VLAN: {}", stp_changes_line(t, sim, d, *v));
    }
    if rows == 0 {
        s.push_str("(this port is in no spanning tree: it is down, or its VLANs have no tree)");
    }
    s.trim_end().to_string()
}

fn show_load_balance(d: &Device) -> String {
    let lb = d.l2.load_balance;
    let (ip, other) = match lb {
        LoadBalance::SrcMac => ("source MAC address", "source MAC address"),
        LoadBalance::DstMac => ("destination MAC address", "destination MAC address"),
        LoadBalance::SrcDstMac => ("source and destination MAC addresses", "source and destination MAC addresses"),
        LoadBalance::SrcIp => ("source IP address", "source MAC address"),
        LoadBalance::DstIp => ("destination IP address", "destination MAC address"),
        LoadBalance::SrcDstIp => ("source and destination IP addresses", "source and destination MAC addresses"),
    };
    format!("EtherChannel load balancing: {}\n  IPv4 frames pick a member by their {ip}\n  Other frames pick a member by their {other}", lb.name())
}

fn show_port_channels(t: &Topology, d: &Device) -> String {
    let chans = netlabcraft_sim::channel::channels(t, d);
    if chans.is_empty() {
        return "No EtherChannel on this switch.".into();
    }
    let mut s = String::new();
    for c in &chans {
        let _ = writeln!(
            s,
            "Port-channel{}: {}, protocol {}, {} of {} ports bundled, load balancing {}",
            c.number,
            if c.is_up() { "up" } else { "down" },
            c.protocol(d),
            c.bundled().len(),
            c.members.len(),
            d.l2.load_balance.name()
        );
        let _ = writeln!(s, "  {:<9} {:<10} {:<11} LACP priority", "Port", "Mode", "State");
        for (p, st) in &c.members {
            let Some(port) = d.ports.get(*p) else { continue };
            let mode = port.channel.map_or("", |g| g.mode.name());
            let pri = port.l2.lacp_priority.unwrap_or(32_768);
            let _ = writeln!(s, "  {:<9} {:<10} {:<11} {pri}", ifname::short(&port.name), mode, st.name());
        }
        let _ = writeln!(s);
    }
    s.trim_end().to_string()
}

fn lacp_state(state: u8) -> String {
    use netlabcraft_sim::l2sec::lacp;
    let mut w = vec![if state & lacp::ACTIVITY != 0 { "active" } else { "passive" }];
    if state & lacp::SYNC != 0 {
        w.push("in sync");
    }
    if state & lacp::COLLECTING != 0 {
        w.push("collecting");
    }
    if state & lacp::DISTRIBUTING != 0 {
        w.push("distributing");
    }
    if state & lacp::DEFAULTED != 0 {
        w.push("nothing heard");
    }
    w.join(", ")
}

fn show_lacp_neighbors(t: &Topology, d: &Device) -> String {
    let chans: Vec<_> = netlabcraft_sim::channel::channels(t, d).into_iter().filter(|c| c.protocol(d) == "LACP").collect();
    if chans.is_empty() {
        return "No LACP channel on this switch.".into();
    }
    let mut s = String::new();
    for c in &chans {
        let _ = writeln!(s, "Port-channel{}", c.number);
        let _ = writeln!(s, "  {:<9} {:<22} {:<6} {:<9} {:<5} Partner state", "Port", "Partner system", "Port", "Priority", "Key");
        for (p, _) in &c.members {
            let name = short(d, *p);
            match netlabcraft_sim::channel::lacpdu(t, d, *p).map(|x| x.partner).filter(|x| x.state & netlabcraft_sim::l2sec::lacp::DEFAULTED == 0) {
                Some(x) => {
                    let _ = writeln!(
                        s,
                        "  {:<9} {:<22} {:<6} {:<9} {:<5} {}",
                        name,
                        format!("{},{}", x.system_priority, x.system.dotted()),
                        x.port,
                        x.port_priority,
                        x.key,
                        lacp_state(x.state)
                    );
                }
                None => {
                    let _ = writeln!(s, "  {name:<9} (no LACP partner heard)");
                }
            }
        }
    }
    s.trim_end().to_string()
}

fn show_vlan_id(t: &Topology, d: &Device, v: VlanId) -> R {
    let name = d.vlans.get(&v).ok_or_else(|| format!("% VLAN {v} is not in this switch's VLAN database"))?;
    let access: Vec<String> = d
        .ports
        .iter()
        .enumerate()
        .filter(|(i, p)| !p.routed && !t.is_trunk(End { device: d.id, port: *i }) && p.switchport.access_carries(v))
        .map(|(i, _)| short(d, i))
        .collect();
    let trunks: Vec<String> = d
        .ports
        .iter()
        .enumerate()
        .filter(|(i, p)| !p.routed && t.is_trunk(End { device: d.id, port: *i }) && p.switchport.allowed.contains(v))
        .map(|(i, _)| short(d, i))
        .collect();
    let mut s = format!("VLAN {v}: {name}, active\n");
    let _ = writeln!(s, "  Access ports:    {}", if access.is_empty() { "none".to_string() } else { access.join(", ") });
    let _ = writeln!(s, "  Trunks carrying: {}", if trunks.is_empty() { "none".to_string() } else { trunks.join(", ") });
    let svi = d.svis.iter().any(|x| x.vlan == v);
    let _ = write!(s, "  VLAN interface:  {}", if svi { format!("Vlan{v}") } else { "none".to_string() });
    Ok(s)
}

fn show_vlan_summary(d: &Device) -> String {
    let normal = d.vlans.keys().filter(|v| v.get() <= netlabcraft_model::VTP_MAX_VLAN).count();
    let extended = d.vlans.len().saturating_sub(normal);
    format!("VLANs in the database:      {}\n  Normal range (1-1005):     {normal}\n  Extended range (1006-4094): {extended}", d.vlans.len())
}

fn show_dtp(t: &Topology, d: &Device) -> String {
    let mut s = String::from("DTP: trunk negotiation messages every 30 s on switch ports that negotiate\n\n");
    let _ = writeln!(s, "{:<10} {:<18} {:<11} Now", "Port", "Mode", "Negotiates");
    for (i, p) in d.ports.iter().enumerate().filter(|(_, p)| !p.routed && !ifname::is_wireless(&p.name)) {
        let end = End { device: d.id, port: i };
        let negotiates = !p.switchport.nonegotiate;
        let now = if !port_up(t, end) {
            "down"
        } else if t.is_trunk(end) {
            "trunk"
        } else {
            "access"
        };
        let _ = writeln!(s, "{:<10} {:<18} {:<11} {now}", short(d, i), p.switchport.mode.name(), if negotiates { "yes" } else { "no" });
    }
    s.trim_end().to_string()
}

/// `show interfaces counters`: one table of what came in and one of what went out; with `errors`,
/// the frames a port could not read and the frames it dropped. One port when `only` names it.
pub(crate) fn show_counters(sim: &Sim, d: &Device, only: Option<usize>, errors: bool) -> String {
    let ports: Vec<usize> = (0..d.ports.len()).filter(|i| only.is_none_or(|o| o == *i)).collect();
    if errors {
        let mut s = format!("{:<10} {:>12} {:>12} {:>12}\n", "Port", "Input errors", "Input drops", "Output drops");
        for &i in &ports {
            let c = sim.port_counters(d.id, i);
            let _ = writeln!(s, "{:<10} {:>12} {:>12} {:>12}", short(d, i), c.in_errors, c.in_drops, c.out_drops);
        }
        return s.trim_end().to_string();
    }
    let mut s = format!("{:<10} {:>12} {:>10} {:>10} {:>10}\n", "Port", "Bytes in", "Unicast", "Multicast", "Broadcast");
    for &i in &ports {
        let c = sim.port_counters(d.id, i);
        let _ = writeln!(s, "{:<10} {:>12} {:>10} {:>10} {:>10}", short(d, i), c.in_octets, c.in_ucast, c.in_mcast, c.in_bcast);
    }
    let _ = writeln!(s, "\n{:<10} {:>12} {:>10} {:>10} {:>10}", "Port", "Bytes out", "Unicast", "Multicast", "Broadcast");
    for &i in &ports {
        let c = sim.port_counters(d.id, i);
        let _ = writeln!(s, "{:<10} {:>12} {:>10} {:>10} {:>10}", short(d, i), c.out_octets, c.out_ucast, c.out_mcast, c.out_bcast);
    }
    s.trim_end().to_string()
}

fn sdm_about(name: &str) -> &'static str {
    match name.split_whitespace().next().unwrap_or("") {
        "dual-ipv4-and-ipv6" => "room for IPv4 and IPv6 routes and addresses",
        "lanbase-routing" => "room for static routes and VLAN interfaces",
        "vlan" => "most room for MAC addresses, no unicast routes",
        "advanced" => "room for routing, security and QoS together",
        _ => "a balance of MAC addresses, routes and access lists",
    }
}

fn show_sdm(d: &Device) -> String {
    let now = d.l2.sdm_active.clone().unwrap_or_else(|| "default".into());
    let next = d.l2.sdm_next.clone().unwrap_or_else(|| "default".into());
    let mut s = format!("Template in use:  {now} ({})", sdm_about(&now));
    if next != now {
        let _ = write!(s, "\nAfter the next reload: {next} ({})", sdm_about(&next));
    }
    s
}

/// `show storm-control [INTERFACE|broadcast|multicast|unicast]`.
fn show_storm(t: &Topology, sim: &Sim, d: &Device, which: &str) -> R {
    let which = which.trim();
    let kind = StormKind::parse(which);
    let only = if which.is_empty() || kind.is_some() { None } else { Some(d.port_index(which).ok_or_else(|| format!("% No interface {which}"))?) };
    let mut s = format!("{:<8} {:<10} {:<10} {:<22} {:<22} {:<16} {}\n", "Port", "Kind", "Action", "Rising", "Falling", "Last second", "State");
    let mut rows = 0;
    for (i, p) in d.ports.iter().enumerate().filter(|(i, _)| only.is_none_or(|o| o == *i)) {
        for k in StormKind::ALL.into_iter().filter(|k| kind.is_none_or(|w| w == *k)) {
            let Some(level) = p.l2.storm.level(k) else { continue };
            rows += 1;
            let stat = sim.storm_stat(d.id, i, k);
            let unit = |v: u64| match level.unit {
                netlabcraft_model::l2sec::StormUnit::Percent => format!("{}%", netlabcraft_model::l2sec::percent_text(v)),
                netlabcraft_model::l2sec::StormUnit::Bps => format!("{v} bps"),
                netlabcraft_model::l2sec::StormUnit::Pps => format!("{v} pps"),
            };
            let speed = netlabcraft_sim::storm::port_speed_bps(t, d.id, i).max(1);
            let now = match level.unit {
                netlabcraft_model::l2sec::StormUnit::Percent => unit(stat.bits.saturating_mul(10_000) / speed),
                netlabcraft_model::l2sec::StormUnit::Bps => unit(stat.bits),
                netlabcraft_model::l2sec::StormUnit::Pps => unit(stat.pkts),
            };
            let state = if p.err_disabled {
                "err-disabled".to_string()
            } else if stat.storming {
                format!("storm, {} dropped", stat.dropped)
            } else {
                format!("normal, {} dropped", stat.dropped)
            };
            let _ = writeln!(
                s,
                "{:<8} {:<10} {:<10} {:<22} {:<22} {:<16} {state}",
                short(d, i),
                k.name(),
                p.l2.storm.action.name(),
                unit(level.rising),
                unit(level.falling.unwrap_or(level.rising)),
                now
            );
        }
    }
    if rows == 0 {
        return Ok("No storm control is set.".into());
    }
    Ok(s.trim_end().to_string())
}

/// `show udld [INTERFACE]`.
fn show_udld(t: &Topology, sim: &Sim, d: &Device, which: &str) -> R {
    let which = which.trim();
    let only = if which.is_empty() { None } else { Some(d.port_index(which).ok_or_else(|| format!("% No interface {which}"))?) };
    let mut s = String::new();
    let _ = writeln!(
        s,
        "UDLD on this switch: {}; a probe every {} s",
        match d.l2.udld {
            Some(UdldMode::Normal) => "enabled",
            Some(UdldMode::Aggressive) => "aggressive",
            _ => "off unless a port says otherwise",
        },
        d.l2.udld_interval
    );
    let mut any = false;
    for (i, p) in d.ports.iter().enumerate().filter(|(i, _)| only.is_none_or(|o| o == *i)) {
        let Some(mode) = netlabcraft_sim::udld::mode_of(d, i) else {
            if only.is_some() {
                let _ = writeln!(s, "\n{}: UDLD is off on this port", short(d, i));
            }
            continue;
        };
        any = true;
        let _ = writeln!(s, "\nInterface {}", p.name);
        let _ = writeln!(s, "  Mode: {}", if mode == UdldMode::Aggressive { "aggressive" } else { "normal" });
        let _ = writeln!(s, "  Link: {}", sim.udld_state(t, d, i).text());
        match sim.udld_neighbour(d.id, i) {
            Some((dev, port, at)) => {
                let _ = writeln!(s, "  Neighbour: {dev} {} (last probe {} s ago)", ifname::short(&port), sim.now_us().saturating_sub(at) / 1_000_000);
            }
            None => {
                let _ = writeln!(s, "  Neighbour: none heard");
            }
        }
    }
    if !any && only.is_none() {
        s.push_str("\nNo port runs UDLD.");
    }
    Ok(s.trim_end().to_string())
}
