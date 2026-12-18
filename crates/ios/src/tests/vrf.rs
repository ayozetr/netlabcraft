//! VRF-lite typed at the console: the definitions, interfaces that belong to a VRF, separate
//! routing and ARP tables, static routes, OSPF and BGP inside a VRF, and isolation.

use netlabcraft_core::DeviceId;
use netlabcraft_model::DeviceKind;

use super::Lab;

/// Two routers joined by two cables, each cable a different VRF that uses the same addresses;
/// a PC behind each router in the RED VRF.
fn pair() -> (Lab, DeviceId, DeviceId, DeviceId, DeviceId) {
    let mut lab = Lab::new();
    let r1 = lab.add(DeviceKind::Router);
    let r2 = lab.add(DeviceKind::Router);
    let pc1 = lab.add(DeviceKind::Pc);
    let pc2 = lab.add(DeviceKind::Pc);
    lab.cable(r1, "g0/1", r2, "g0/1");
    lab.cable(r1, "g0/2", r2, "g0/2");
    lab.cable(pc1, "fa0", r1, "g0/0");
    lab.cable(pc2, "fa0", r2, "g0/0");
    for (r, lan, wire) in [(r1, "192.168.1.1", "10.0.12.1"), (r2, "192.168.3.1", "10.0.12.2")] {
        lab.run(
            r,
            &format!(
                "en\nconf t\nip vrf RED\nrd 65000:1\nroute-target export 65000:1\nroute-target import 65000:1\nexit\nip vrf BLUE\nrd 65000:2\nexit\n\
                 int g0/0\nip vrf forwarding RED\nip address {lan} 255.255.255.0\nno shut\n\
                 int g0/1\nip vrf forwarding RED\nip address {wire} 255.255.255.252\nno shut\n\
                 int g0/2\nip vrf forwarding BLUE\nip address {wire} 255.255.255.252\nno shut\nend"
            ),
        );
    }
    lab.run(r1, "conf t\nip route vrf RED 192.168.3.0 255.255.255.0 10.0.12.2\nend");
    lab.run(r2, "conf t\nip route vrf RED 192.168.1.0 255.255.255.0 10.0.12.1\nend");
    lab.run(pc1, "ipconfig 192.168.1.10 255.255.255.0 192.168.1.1");
    lab.run(pc2, "ipconfig 192.168.3.10 255.255.255.0 192.168.3.1");
    (lab, r1, r2, pc1, pc2)
}

#[test]
fn a_vrf_is_defined_shown_and_replayed() {
    let (mut lab, r1, ..) = pair();
    assert_eq!(lab.prompt(r1), "R1#");
    lab.run(r1, "conf t\nip vrf RED");
    assert_eq!(lab.prompt(r1), "R1(config-vrf)#");
    lab.run(r1, "description the red network\nend");
    let brief = lab.run(r1, "show ip vrf");
    assert!(brief.contains("RED") && brief.contains("65000:1") && brief.contains("Gi0/0, Gi0/1"), "{brief}");
    let detail = lab.run(r1, "show ip vrf detail");
    assert!(detail.contains("Export route targets: 65000:1") && detail.contains("the red network"), "{detail}");
    let run = lab.run(r1, "show running-config");
    assert!(
        run.contains("ip vrf RED\n description the red network\n rd 65000:1\n route-target export 65000:1\n route-target import 65000:1\n"),
        "{run}"
    );
    assert!(run.contains("interface GigabitEthernet0/0\n ip vrf forwarding RED\n ip address 192.168.1.1 255.255.255.0"), "{run}");
    assert!(run.contains("ip route vrf RED 192.168.3.0 255.255.255.0 10.0.12.2"), "{run}");
    // The same route distinguisher cannot name two VRFs.
    lab.run(r1, "conf t\nip vrf BLUE");
    assert!(lab.try_run(r1, "rd 65000:1").starts_with("% "));
    assert!(lab.try_run(r1, "route-target both nonsense").starts_with("% "));
    lab.run(r1, "end");
    // Replaying the configuration on a fresh router gives the same configuration.
    let text = lab.run(r1, "show running-config");
    let mut other = Lab::new();
    let r = other.add(DeviceKind::Router);
    let _ = crate::exec::apply_config(&mut other.t, &mut other.sim, r, &text);
    let again = other.run(r, "en\nshow running-config");
    assert!(again.contains("ip vrf forwarding RED") && again.contains("ip route vrf RED 192.168.3.0"), "{again}");
}

#[test]
fn changing_vrf_removes_the_address_and_the_global_table_does_not_see_it() {
    let (mut lab, r1, ..) = pair();
    let global = lab.run(r1, "show ip route");
    assert!(!global.contains("192.168.1.0") && !global.contains("10.0.12.0"), "{global}");
    let red = lab.run(r1, "show ip route vrf RED");
    assert!(red.contains("Routing Table: RED") && red.contains("192.168.1.0/24") && red.contains("S    192.168.3.0/24"), "{red}");
    let blue = lab.run(r1, "show ip route vrf BLUE");
    assert!(blue.contains("10.0.12.0/30") && !blue.contains("192.168"), "{blue}");
    lab.run(r1, "conf t\nint g0/0");
    let out = lab.run(r1, "ip vrf forwarding BLUE");
    assert!(out.contains("IP address removed"), "{out}");
    assert!(lab.run(r1, "ip vrf forwarding RED").is_empty());
    assert!(lab.try_run(r1, "ip vrf forwarding NOPE").starts_with("% VRF NOPE"));
    lab.run(r1, "no ip vrf forwarding\nend");
    assert!(!lab.run(r1, "show running-config").contains("interface GigabitEthernet0/0\n ip vrf"));
}

#[test]
fn hosts_reach_each_other_through_the_vrf_and_the_tables_are_apart() {
    let (mut lab, r1, _r2, pc1, _pc2) = pair();
    let out = lab.run(pc1, "ping 192.168.3.10");
    // The routers drop what waits for ARP, so the first echoes may be lost.
    assert!(out.contains("seq 4: reply from 192.168.3.10"), "{out}");
    // Each VRF has its own ARP table, and the same address is not the same neighbour.
    let red = lab.run(r1, "show ip arp vrf RED");
    assert!(red.contains("192.168.1.10") && red.contains("10.0.12.2"), "{red}");
    let blue = lab.run(r1, "show ip arp vrf BLUE");
    assert!(!blue.contains("192.168.1.10") && !blue.contains("10.0.12.2"), "{blue}");
    assert!(!lab.run(r1, "show arp").contains("192.168.1.10"));
    // Both wires use 10.0.12.0/30 and answer on their own VRF only.
    let ok = lab.run(r1, "ping vrf RED 10.0.12.2");
    assert!(ok.contains("!!!!"), "{ok}");
    let ok = lab.run(r1, "ping vrf BLUE 10.0.12.2");
    assert!(ok.contains("!!!!"), "{ok}");
    let blue = lab.run(r1, "show ip arp vrf BLUE");
    assert!(blue.contains("10.0.12.2"), "{blue}");
    // The global table has no such route.
    assert!(!lab.try_run(r1, "ping 10.0.12.2").contains("!!!"));
}

#[test]
fn a_vrf_cannot_reach_what_only_another_vrf_knows() {
    let (mut lab, r1, ..) = pair();
    // The BLUE table has no route to the RED LAN behind R2, although the cable is the same kind.
    let out = lab.try_run(r1, "ping vrf BLUE 192.168.3.10");
    assert!(!out.contains("!") || out.starts_with("% "), "{out}");
    assert!(!out.contains("!!!"), "{out}");
    // Cutting the RED wire stops RED and leaves BLUE alone.
    lab.run(r1, "conf t\nint g0/1\nshutdown\nend");
    let red = lab.try_run(r1, "ping vrf RED 10.0.12.2");
    assert!(!red.contains("!!!"), "{red}");
    let blue = lab.run(r1, "ping vrf BLUE 10.0.12.2");
    assert!(blue.contains("!!!!"), "{blue}");
    assert!(lab.try_run(r1, "ping vrf GREEN 10.0.12.2").starts_with("% VRF GREEN"));
}

#[test]
fn ospf_runs_inside_a_vrf() {
    let (mut lab, r1, r2, ..) = pair();
    for (r, lo) in [(r1, "1.1.1.1"), (r2, "2.2.2.2")] {
        lab.run(
            r,
            &format!(
                "conf t\ninterface Loopback1\nip vrf forwarding BLUE\nip address {lo} 255.255.255.255\nexit\n\
                 router ospf 10 vrf BLUE\nnetwork 10.0.12.0 0.0.0.3 area 0\nnetwork {lo} 0.0.0.0 area 0\nend"
            ),
        );
    }
    assert_eq!(lab.run(r1, "conf t\nrouter ospf 10 vrf BLUE"), "");
    assert_eq!(lab.prompt(r1), "R1(config-router)#");
    lab.run(r1, "end");
    lab.sim.run_for(&lab.t, 60_000_000);
    let blue = lab.run(r1, "show ip route vrf BLUE");
    assert!(blue.lines().any(|l| l.starts_with("O ") && l.contains("2.2.2.2/32")), "{blue}");
    let neighbours = lab.run(r1, "show ip ospf neighbor vrf BLUE");
    assert!(neighbours.contains("2.2.2.2"), "{neighbours}");
    // Not in the global table, not in the other VRF.
    assert!(!lab.run(r1, "show ip route").contains("2.2.2.2"));
    assert!(!lab.run(r1, "show ip route vrf RED").contains("2.2.2.2"));
    let ping = lab.run(r1, "ping vrf BLUE 2.2.2.2");
    assert!(ping.contains("!!!!"), "{ping}");
    let run = lab.run(r1, "show running-config");
    assert!(run.contains("router ospf 10 vrf BLUE\n"), "{run}");
    assert!(run.contains(" network 10.0.12.0 0.0.0.3 area 0"), "{run}");
    // The global router has no process of its own.
    assert!(lab.t.device(r1).unwrap().ospf.is_none());
    lab.run(r1, "conf t");
    assert!(lab.try_run(r1, "router ospf 11 vrf BLUE").starts_with("% "));
}

#[test]
fn bgp_runs_in_a_vrf_address_family() {
    let (mut lab, r1, r2, ..) = pair();
    lab.run(
        r1,
        "conf t\nrouter bgp 65001\nbgp router-id 1.1.1.1\naddress-family ipv4 vrf BLUE\nneighbor 10.0.12.2 remote-as 65002\n\
         network 10.0.12.0 mask 255.255.255.252\nexit-address-family\nend",
    );
    lab.run(
        r2,
        "conf t\nrouter bgp 65002\nbgp router-id 2.2.2.2\naddress-family ipv4 vrf BLUE\nneighbor 10.0.12.1 remote-as 65001\n\
         network 10.0.12.0 mask 255.255.255.252\nexit-address-family\nend",
    );
    assert!(lab.t.device(r1).unwrap().bgp.as_ref().unwrap().neighbors.is_empty());
    lab.run(r1, "conf t\nrouter bgp 65001\naddress-family ipv4 vrf BLUE");
    assert_eq!(lab.prompt(r1), "R1(config-router-af)#");
    lab.run(r1, "exit-address-family");
    assert_eq!(lab.prompt(r1), "R1(config-router)#");
    lab.run(r1, "end");
    lab.sim.run_for(&lab.t, 30_000_000);
    let summary = lab.run(r1, "show ip bgp vrf BLUE summary");
    assert!(summary.contains("10.0.12.2") && !summary.contains("Connect") && !summary.contains("Idle"), "{summary}");
    let run = lab.run(r1, "show running-config");
    assert!(run.contains(" address-family ipv4 vrf BLUE\n"), "{run}");
    assert!(run.contains("neighbor 10.0.12.2 remote-as 65002"), "{run}");
}

#[test]
fn deleting_a_vrf_returns_its_interfaces() {
    let (mut lab, r1, ..) = pair();
    lab.run(r1, "conf t\nno ip vrf BLUE\nend");
    assert!(!lab.run(r1, "show ip vrf").contains("BLUE"));
    assert!(lab.t.device(r1).unwrap().ports[2].ip.is_none());
    assert!(lab.try_run(r1, "show ip route vrf BLUE").starts_with("% VRF BLUE"));
}

/// Each router gets a loopback in BLUE (10.1.1.1/24 and 10.2.2.1/24) next to the BLUE wire 10.0.12.0/30.
fn blue_loopbacks(lab: &mut Lab, r1: DeviceId, r2: DeviceId) {
    for (r, lo) in [(r1, "10.1.1.1"), (r2, "10.2.2.1")] {
        lab.run(r, &format!("conf t\ninterface Loopback1\nip vrf forwarding BLUE\nip address {lo} 255.255.255.0\nend"));
    }
}

#[test]
fn rip_runs_in_a_vrf_address_family() {
    let (mut lab, r1, r2, ..) = pair();
    blue_loopbacks(&mut lab, r1, r2);
    for r in [r1, r2] {
        lab.run(r, "conf t\nrouter rip\naddress-family ipv4 vrf BLUE\nnetwork 10.0.0.0\nexit-address-family\nend");
    }
    // The process of the device itself has no network: the address family is the VRF's.
    assert!(lab.t.device(r1).unwrap().rip.as_ref().unwrap().networks.is_empty());
    lab.run(r1, "conf t\nrouter rip\naddress-family ipv4 vrf BLUE");
    assert_eq!(lab.prompt(r1), "R1(config-router-af)#");
    lab.run(r1, "exit-address-family");
    assert_eq!(lab.prompt(r1), "R1(config-router)#");
    lab.run(r1, "end");
    lab.sim.run_for(&lab.t, 90_000_000);
    let blue = lab.run(r1, "show ip route vrf BLUE");
    assert!(blue.lines().any(|l| l.starts_with("R ") && l.contains("10.2.2.0/24")), "{blue}");
    // Not in the global table, not in the other VRF.
    assert!(!lab.run(r1, "show ip route").contains("10.2.2.0"));
    assert!(!lab.run(r1, "show ip route vrf RED").contains("10.2.2.0"));
    let ping = lab.run(r1, "ping vrf BLUE 10.2.2.1");
    assert!(ping.contains("!!!!"), "{ping}");
    let run = lab.run(r1, "show running-config");
    assert!(run.contains(" address-family ipv4 vrf BLUE\n") && run.contains("network 10.0.0.0"), "{run}");
    assert!(run.contains(" exit-address-family\n"), "{run}");
    // Replaying the configuration on a fresh router gives the address family back.
    let mut other = Lab::new();
    let r = other.add(DeviceKind::Router);
    let _ = crate::exec::apply_config(&mut other.t, &mut other.sim, r, &run);
    let replayed = other.t.device(r).unwrap().vrf("BLUE").and_then(|v| v.rip.as_ref()).map(|p| p.networks.len());
    assert_eq!(replayed, Some(1));
    // Removing RIP removes its address families too.
    lab.run(r1, "conf t\nno router rip\nend");
    assert!(lab.t.device(r1).unwrap().vrf("BLUE").unwrap().rip.is_none());
}

#[test]
fn eigrp_runs_in_a_vrf_address_family() {
    let (mut lab, r1, r2, ..) = pair();
    blue_loopbacks(&mut lab, r1, r2);
    for r in [r1, r2] {
        lab.run(
            r,
            "conf t\nrouter eigrp 100\naddress-family ipv4 vrf BLUE autonomous-system 100\nnetwork 10.0.0.0 0.255.255.255\nexit-address-family\nend",
        );
    }
    assert!(lab.t.device(r1).unwrap().eigrp.as_ref().unwrap().networks.is_empty());
    lab.run(r1, "conf t\nrouter eigrp 100\naddress-family ipv4 vrf BLUE");
    assert_eq!(lab.prompt(r1), "R1(config-router-af)#");
    lab.run(r1, "exit-address-family");
    assert_eq!(lab.prompt(r1), "R1(config-router)#");
    lab.run(r1, "end");
    lab.sim.run_for(&lab.t, 90_000_000);
    let blue = lab.run(r1, "show ip route vrf BLUE");
    assert!(blue.lines().any(|l| l.starts_with("D ") && l.contains("10.2.2.0/24")), "{blue}");
    assert!(!lab.run(r1, "show ip route").contains("10.2.2.0"));
    assert!(!lab.run(r1, "show ip route vrf RED").contains("10.2.2.0"));
    let ping = lab.run(r1, "ping vrf BLUE 10.2.2.1");
    assert!(ping.contains("!!!!"), "{ping}");
    let run = lab.run(r1, "show running-config");
    assert!(run.contains(" address-family ipv4 vrf BLUE autonomous-system 100\n"), "{run}");
    assert!(run.contains("network 10.0.0.0 0.255.255.255"), "{run}");
    // A VRF runs one EIGRP process.
    lab.run(r1, "conf t\nrouter eigrp 100");
    assert!(lab.try_run(r1, "address-family ipv4 vrf BLUE autonomous-system 200").starts_with("% "));
    assert!(lab.try_run(r1, "address-family ipv4 vrf NOPE").starts_with("% VRF NOPE"));
}

#[test]
fn a_dhcp_pool_serves_the_interfaces_of_its_vrf() {
    let mut lab = Lab::new();
    let r = lab.add(DeviceKind::Router);
    let pc = lab.add(DeviceKind::Pc);
    lab.cable(pc, "fa0", r, "g0/0");
    lab.run(
        r,
        "en\nconf t\nip vrf RED\nexit\ninterface g0/0\nip vrf forwarding RED\nip address 192.168.1.1 255.255.255.0\nno shut\nexit\n\
         ip dhcp excluded-address 192.168.1.1 192.168.1.9\nip dhcp pool LAN\nnetwork 192.168.1.0 255.255.255.0\ndefault-router 192.168.1.1\nend",
    );
    // A pool of the global table does not answer on a VRF interface.
    let out = lab.try_run(pc, "ipconfig /renew");
    assert!(!out.contains("192.168.1.10"), "{out}");
    // Put the pool in the VRF and the same request is answered.
    lab.run(r, "conf t\nip dhcp pool LAN\nvrf RED");
    assert!(lab.try_run(r, "vrf NOPE").starts_with("% VRF NOPE"));
    lab.run(r, "end");
    let out = lab.run(pc, "ipconfig /renew");
    assert!(out.contains("192.168.1.10/24"), "{out}");
    let pools = lab.run(r, "show ip dhcp pool");
    assert!(pools.contains("VRF              RED"), "{pools}");
    let run = lab.run(r, "show running-config");
    assert!(run.contains("ip dhcp pool LAN\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n vrf RED\n"), "{run}");
    // `no vrf` puts the pool back in the global table.
    lab.run(r, "conf t\nip dhcp pool LAN\nno vrf\nend");
    assert!(lab.t.device(r).unwrap().dhcp_pools.iter().all(|p| p.vrf.is_none()));
}

#[test]
fn a_nat_rule_with_a_vrf_translates_that_vrfs_traffic() {
    let mut lab = Lab::new();
    let r = lab.add(DeviceKind::Router);
    let a = lab.add(DeviceKind::Pc);
    let srv = lab.add(DeviceKind::Server);
    lab.cable(a, "fa0", r, "g0/0");
    lab.cable(srv, "g0", r, "g0/1");
    lab.run(a, "ipconfig 192.168.1.10 255.255.255.0 192.168.1.1");
    lab.run(srv, "ipconfig 203.0.113.10 255.255.255.0 203.0.113.1");
    lab.run(
        r,
        "en\nconf t\nip vrf RED\nexit\ninterface g0/0\nip vrf forwarding RED\nip address 192.168.1.1 255.255.255.0\nip nat inside\nno shut\n\
         interface g0/1\nip vrf forwarding RED\nip address 203.0.113.1 255.255.255.0\nip nat outside\nno shut\nexit\n\
         access-list 1 permit 192.168.1.0 0.0.0.255\nip nat inside source list 1 interface g0/1 overload\nend",
    );
    // A rule of the global table leaves the VRF's traffic alone.
    assert!(lab.run(a, "ping 203.0.113.10").contains("answered"));
    assert!(!lab.run(r, "show ip nat translations").contains("icmp"));
    // The rule of the VRF translates it, and the answer comes back through the same translation.
    lab.run(r, "conf t");
    assert!(lab.try_run(r, "ip nat inside source list 1 interface g0/1 vrf NOPE overload").starts_with("% VRF NOPE"));
    lab.run(r, "ip nat inside source list 1 interface g0/1 vrf RED overload\nend");
    assert!(lab.run(a, "ping 203.0.113.10").contains("answered"));
    let table = lab.run(r, "show ip nat translations");
    assert!(table.contains("icmp") && table.contains("203.0.113.1"), "{table}");
    let run = lab.run(r, "show running-config");
    assert!(run.contains("ip nat inside source list 1 interface GigabitEthernet0/1 vrf RED overload"), "{run}");
    assert!(lab.run(r, "show ip nat statistics").contains("in VRF RED"));
}

#[test]
fn a_static_nat_translation_with_a_vrf_belongs_to_that_vrf() {
    let mut lab = Lab::new();
    let r = lab.add(DeviceKind::Router);
    let a = lab.add(DeviceKind::Pc);
    let srv = lab.add(DeviceKind::Server);
    lab.cable(a, "fa0", r, "g0/0");
    lab.cable(srv, "g0", r, "g0/1");
    lab.run(a, "ipconfig 192.168.1.10 255.255.255.0 192.168.1.1");
    lab.run(srv, "ipconfig 203.0.113.10 255.255.255.0 203.0.113.1");
    lab.run(
        r,
        "en\nconf t\nip vrf RED\nexit\ninterface g0/0\nip vrf forwarding RED\nip address 192.168.1.1 255.255.255.0\nip nat inside\nno shut\n\
         interface g0/1\nip vrf forwarding RED\nip address 203.0.113.1 255.255.255.0\nip nat outside\nno shut\nexit\n\
         ip nat inside source static 192.168.1.10 203.0.113.60",
    );
    // A static line of the global table does not translate the VRF's traffic.
    assert!(lab.run(a, "ping 203.0.113.10").contains("answered"));
    let fixed = |lab: &Lab, global: &str| {
        lab.sim.state(r).is_some_and(|st| st.nat.iter().any(|e| e.fixed && e.inside_global.to_string() == global && e.vrf.as_deref() == Some("RED")))
    };
    assert!(!fixed(&lab, "203.0.113.60"));
    // The line of the VRF does, and the router answers ARP for the global address on the VRF's outside port.
    assert!(lab.try_run(r, "ip nat inside source static 192.168.1.10 203.0.113.50 vrf NOPE").starts_with("% VRF NOPE"));
    assert!(lab.try_run(r, "ip nat inside source static 192.168.1.10 203.0.113.50 vrf").starts_with("% static"));
    lab.run(r, "ip nat inside source static 192.168.1.10 203.0.113.50 vrf RED\nend");
    assert!(lab.run(a, "ping 203.0.113.10").contains("answered"));
    assert!(fixed(&lab, "203.0.113.50"));
    let table = lab.run(r, "show ip nat translations");
    assert!(table.contains("203.0.113.50") && table.contains("203.0.113.60"), "{table}");
    let run = lab.run(r, "show running-config");
    assert!(run.contains("ip nat inside source static 192.168.1.10 203.0.113.50 vrf RED\n"), "{run}");
    assert!(run.contains("ip nat inside source static 192.168.1.10 203.0.113.60\n"), "{run}");
    assert!(lab.run(r, "show ip nat statistics").contains("2 static"));
    // The line goes with `no`, and the VRF's table of translations is left as it was.
    lab.run(r, "conf t\nno ip nat inside source static 192.168.1.10 203.0.113.50 vrf RED\nend");
    assert!(lab.t.device(r).unwrap().nat.vrf_statics.is_empty());
    assert_eq!(lab.t.device(r).unwrap().nat.statics.len(), 1);
}

#[test]
fn two_pools_of_different_vrfs_may_hand_out_the_same_addresses() {
    let mut lab = Lab::new();
    let r = lab.add(DeviceKind::Router);
    let pc1 = lab.add(DeviceKind::Pc);
    let pc2 = lab.add(DeviceKind::Pc);
    lab.cable(pc1, "fa0", r, "g0/0");
    lab.cable(pc2, "fa0", r, "g0/1");
    lab.run(
        r,
        "en\nconf t\nip vrf RED\nexit\nip vrf BLUE\nexit\n\
         interface g0/0\nip vrf forwarding RED\nip address 192.168.1.1 255.255.255.0\nno shut\nexit\n\
         interface g0/1\nip vrf forwarding BLUE\nip address 192.168.1.1 255.255.255.0\nno shut\nexit\n\
         ip dhcp excluded-address 192.168.1.1 192.168.1.9\n\
         ip dhcp pool PR\nnetwork 192.168.1.0 255.255.255.0\ndefault-router 192.168.1.1\nvrf RED\nexit\n\
         ip dhcp pool PB\nnetwork 192.168.1.0 255.255.255.0\ndefault-router 192.168.1.1\nvrf BLUE\nend",
    );
    let first = lab.run(pc1, "ipconfig /renew");
    let second = lab.run(pc2, "ipconfig /renew");
    assert!(first.contains("192.168.1.10/24"), "{first}");
    assert!(second.contains("192.168.1.10/24"), "the other VRF has its own leases: {second}");
    let bindings = lab.run(r, "show ip dhcp binding");
    assert!(bindings.contains("PR (VRF RED)") && bindings.contains("PB (VRF BLUE)") && bindings.contains("2 bindings"), "{bindings}");
    assert_eq!(bindings.matches("192.168.1.10").count(), 2, "{bindings}");
    let stats = lab.run(r, "show ip dhcp server statistics");
    assert!(stats.contains("Leased addresses   2"), "{stats}");
    // A client that asks again keeps its address, and clearing the bindings empties both tables.
    assert!(lab.run(pc1, "ipconfig /renew").contains("192.168.1.10/24"));
    lab.run(r, "clear ip dhcp binding *");
    assert!(lab.run(r, "show ip dhcp binding").contains("0 bindings"));
}

#[test]
fn policy_based_routing_steers_the_traffic_of_a_vrf_interface() {
    let mut lab = Lab::new();
    let pc = lab.add(DeviceKind::Pc);
    let r1 = lab.add(DeviceKind::Router);
    let r2 = lab.add(DeviceKind::Router);
    let r3 = lab.add(DeviceKind::Router);
    lab.cable(pc, "fa0", r1, "g0/0");
    lab.cable(r1, "g0/1", r2, "g0/0");
    lab.cable(r1, "g0/2", r3, "g0/0");
    lab.run(pc, "ipconfig 10.0.0.10 255.255.255.0 10.0.0.1");
    // R1 keeps everything in the RED VRF and routes by default through R2; R3 is the other way out.
    lab.run(
        r1,
        "en\nconf t\nip vrf RED\nexit\n\
         int g0/0\nip vrf forwarding RED\nip add 10.0.0.1 255.255.255.0\nno shut\n\
         int g0/1\nip vrf forwarding RED\nip add 192.168.1.1 255.255.255.0\nno shut\n\
         int g0/2\nip vrf forwarding RED\nip add 192.168.2.1 255.255.255.0\nno shut\nexit\n\
         ip route vrf RED 0.0.0.0 0.0.0.0 192.168.1.2\n\
         access-list 101 permit icmp host 10.0.0.10 any\nroute-map PBR permit 10\nmatch ip address 101\nset ip next-hop 192.168.2.2\nexit\n\
         int g0/0\nip policy route-map PBR\nend",
    );
    lab.run(r2, "en\nconf t\nint g0/0\nip add 192.168.1.2 255.255.255.0\nno shut\nend");
    lab.run(r3, "en\nconf t\nint g0/0\nip add 192.168.2.2 255.255.255.0\nno shut\nend");
    let frames_to = |lab: &Lab, to: DeviceId| lab.sim.trace().iter().filter(|e| e.from.device == r1 && e.to.device == to).count();
    let _ = lab.try_run(pc, "ping 8.8.8.8");
    assert!(frames_to(&lab, r3) > 0, "the echo went to R3");
    assert!(lab.sim.pbr_hits(r1, "PBR", 10).0 >= 1, "the echo requests matched the clause");
    // Without the policy the same ping follows the VRF's default route to R2.
    lab.sim.clear_trace();
    lab.run(r1, "conf t\nint g0/0\nno ip policy route-map\nend");
    let _ = lab.try_run(pc, "ping 8.8.4.4");
    assert!(frames_to(&lab, r2) > 0);
    assert_eq!(frames_to(&lab, r3), 0);
}
