//! MPLS layer-3 VPN: two customer sites in one VRF on two provider edge routers, with a provider
//! router between them. Route targets move the routes, labels carry the packets.

use netlabcraft_core::DeviceId;
use netlabcraft_model::DeviceKind;

use super::Lab;

struct Net {
    lab: Lab,
    ce1: DeviceId,
    pe1: DeviceId,
    p: DeviceId,
    pe2: DeviceId,
    pc1: DeviceId,
}

/// PC1 - CE1 - PE1 - P - PE2 - CE2 - PC2; the sites are 10.1.1.0/24 and 10.2.2.0/24.
fn net(import_on_pe2: &str) -> Net {
    let mut lab = Lab::new();
    let ce1 = lab.add(DeviceKind::Router);
    let pe1 = lab.add(DeviceKind::Router);
    let p = lab.add(DeviceKind::Router);
    let pe2 = lab.add(DeviceKind::Router);
    let ce2 = lab.add(DeviceKind::Router);
    let pc1 = lab.add(DeviceKind::Pc);
    let pc2 = lab.add(DeviceKind::Pc);
    lab.cable(pc1, "fa0", ce1, "g0/1");
    lab.cable(ce1, "g0/0", pe1, "g0/0");
    lab.cable(pe1, "g0/1", p, "g0/0");
    lab.cable(p, "g0/1", pe2, "g0/1");
    lab.cable(pe2, "g0/0", ce2, "g0/0");
    lab.cable(pc2, "fa0", ce2, "g0/1");
    lab.run(pc1, "ipconfig 10.1.1.10 255.255.255.0 10.1.1.1");
    lab.run(pc2, "ipconfig 10.2.2.10 255.255.255.0 10.2.2.1");
    lab.run(
        ce1,
        "en\nconf t\nhostname CE1\nint g0/0\nip address 192.168.1.1 255.255.255.252\nno shut\nint g0/1\nip address 10.1.1.1 255.255.255.0\nno shut\n\
         ip route 0.0.0.0 0.0.0.0 192.168.1.2\nend",
    );
    lab.run(
        ce2,
        "en\nconf t\nhostname CE2\nint g0/0\nip address 192.168.2.1 255.255.255.252\nno shut\nint g0/1\nip address 10.2.2.1 255.255.255.0\nno shut\n\
         ip route 0.0.0.0 0.0.0.0 192.168.2.2\nend",
    );
    lab.run(
        pe1,
        "en\nconf t\nhostname PE1\nip vrf RED\nrd 65000:1\nroute-target export 65000:1\nroute-target import 65000:1\nexit\n\
         int g0/0\nip vrf forwarding RED\nip address 192.168.1.2 255.255.255.252\nno shut\n\
         int g0/1\nip address 10.0.0.1 255.255.255.252\nmpls ip\nno shut\n\
         int loopback 0\nip address 1.1.1.1 255.255.255.255\n\
         router ospf 1\nnetwork 10.0.0.0 0.0.0.3 area 0\nnetwork 1.1.1.1 0.0.0.0 area 0\nexit\n\
         ip route vrf RED 10.1.1.0 255.255.255.0 192.168.1.1\n\
         router bgp 65000\nbgp router-id 1.1.1.1\nneighbor 2.2.2.2 remote-as 65000\nneighbor 2.2.2.2 update-source Loopback0\n\
         address-family vpnv4\nneighbor 2.2.2.2 activate\nexit-address-family\nend",
    );
    lab.run(
        p,
        "en\nconf t\nhostname P\nint g0/0\nip address 10.0.0.2 255.255.255.252\nmpls ip\nno shut\n\
         int g0/1\nip address 10.0.1.1 255.255.255.252\nmpls ip\nno shut\nint loopback 0\nip address 3.3.3.3 255.255.255.255\n\
         router ospf 1\nnetwork 10.0.0.0 0.0.1.255 area 0\nnetwork 3.3.3.3 0.0.0.0 area 0\nend",
    );
    lab.run(
        pe2,
        &format!(
            "en\nconf t\nhostname PE2\nip vrf RED\nrd 65000:1\nroute-target export 65000:1\n{import_on_pe2}exit\n\
             int g0/0\nip vrf forwarding RED\nip address 192.168.2.2 255.255.255.252\nno shut\n\
             int g0/1\nip address 10.0.1.2 255.255.255.252\nmpls ip\nno shut\n\
             int loopback 0\nip address 2.2.2.2 255.255.255.255\n\
             router ospf 1\nnetwork 10.0.1.0 0.0.0.3 area 0\nnetwork 2.2.2.2 0.0.0.0 area 0\nexit\n\
             ip route vrf RED 10.2.2.0 255.255.255.0 192.168.2.1\n\
             router bgp 65000\nbgp router-id 2.2.2.2\nneighbor 1.1.1.1 remote-as 65000\nneighbor 1.1.1.1 update-source Loopback0\n\
             address-family vpnv4\nneighbor 1.1.1.1 activate\nexit-address-family\nend"
        ),
    );
    lab.sim.run_for(&lab.t, 120_000_000);
    Net { lab, ce1, pe1, p, pe2, pc1 }
}

/// Pings until the ARP caches along the way are filled; returns the last answer.
fn settled(n: &mut Net, to: &str) -> String {
    let mut last = String::new();
    for _ in 0..6 {
        last = n.lab.run(n.pc1, &format!("ping {to}"));
    }
    last
}

#[test]
fn labels_are_bound_and_the_neighbours_are_the_routers_that_run_mpls() {
    let mut n = net("route-target import 65000:1\n");
    let neigh = n.lab.run(n.p, "show mpls ldp neighbor");
    assert!(neigh.contains("Peer LDP Ident: 1.1.1.1:0") && neigh.contains("Peer LDP Ident: 2.2.2.2:0"), "{neigh}");
    let fwd = n.lab.run(n.p, "show mpls forwarding-table");
    assert!(fwd.contains("Pop Label") && fwd.contains("1.1.1.1/32") && fwd.contains("2.2.2.2/32"), "{fwd}");
    // The edge router swaps towards the provider router, which popped nothing yet.
    let edge = n.lab.run(n.pe1, "show mpls forwarding-table");
    assert!(edge.contains("2.2.2.2/32") && edge.contains("RED[V]"), "{edge}");
    let bind = n.lab.run(n.pe1, "show mpls ldp bindings");
    assert!(bind.contains("lib entry: 2.2.2.2/32") && bind.contains("remote binding: lsr: 3.3.3.3:0"), "{bind}");
    let run = n.lab.run(n.pe1, "show running-config");
    assert!(
        run.contains(" mpls ip\n")
            && run.contains(" address-family vpnv4\n  neighbor 2.2.2.2 activate\n  neighbor 2.2.2.2 send-community extended\n"),
        "{run}"
    );
}

#[test]
fn route_targets_move_the_routes_and_labelled_frames_carry_the_packets() {
    let mut n = net("route-target import 65000:1\n");
    let table = n.lab.run(n.pe1, "show ip bgp vpnv4 all");
    assert!(table.contains("Route Distinguisher: 65000:1 (default for vrf RED)"), "{table}");
    assert!(table.lines().any(|l| l.contains("10.2.2.0/24") && l.contains("2.2.2.2")), "{table}");
    let one = n.lab.run(n.pe1, "show ip bgp vpnv4 vrf RED");
    assert!(one.contains("10.1.1.0/24") && one.contains("10.2.2.0/24"), "{one}");
    let routes = n.lab.run(n.pe1, "show ip route vrf RED");
    assert!(routes.lines().any(|l| l.starts_with('B') && l.contains("10.2.2.0/24") && l.contains("2.2.2.2")), "{routes}");
    let answered = settled(&mut n, "10.2.2.10");
    assert!(answered.contains("4 answered"), "{answered}");
    let frames: Vec<_> = n.lab.sim.trace().iter().filter(|e| e.summary.starts_with("MPLS labels")).collect();
    assert!(!frames.is_empty());
    assert!(frames.iter().all(|e| e.frame.get(12..14) == Some(&[0x88, 0x47][..])));
    // Between the edge router and the provider router the stack has the transport and the VPN label.
    assert!(
        frames.iter().any(|e| e.summary.starts_with("MPLS labels [") && e.summary.contains(", ") && e.summary.contains("ICMP")),
        "{:?}",
        frames.last()
    );
    // The customer routers know nothing of the provider's labels.
    assert!(!n.lab.run(n.ce1, "show ip route").contains("10.2.2.0/24"));
}

#[test]
fn a_vrf_that_imports_no_matching_target_gets_no_routes() {
    let mut n = net("route-target import 65000:9\n");
    let table = n.lab.run(n.pe2, "show ip bgp vpnv4 all");
    assert!(!table.contains("10.1.1.0/24"), "{table}");
    let answered = settled(&mut n, "10.2.2.10");
    assert!(answered.contains(" 0 answered"), "{answered}");
    // PE1 still imports what PE2 exports.
    let table = n.lab.run(n.pe1, "show ip bgp vpnv4 all");
    assert!(table.contains("10.2.2.0/24"), "{table}");
}

#[test]
fn without_the_vpnv4_family_no_route_is_exchanged() {
    let mut n = net("route-target import 65000:1\n");
    n.lab.run(n.pe2, "en\nconf t\nrouter bgp 65000\naddress-family vpnv4\nno neighbor 1.1.1.1 activate\nend");
    n.lab.sim.run_for(&n.lab.t, 10_000_000);
    let table = n.lab.run(n.pe1, "show ip bgp vpnv4 all");
    assert!(!table.contains("10.2.2.0/24"), "{table}");
    assert!(n.lab.try_run(n.pe1, "show ip bgp vpnv4 vrf NOPE").starts_with("% VRF NOPE"));
}

#[test]
fn a_session_without_extended_communities_exchanges_nothing_and_survives_a_replay() {
    let mut n = net("route-target import 65000:1\n");
    n.lab.run(n.pe2, "en\nconf t\nrouter bgp 65000\naddress-family vpnv4\nno neighbor 1.1.1.1 send-community extended\nend");
    n.lab.sim.run_for(&n.lab.t, 10_000_000);
    let run = n.lab.run(n.pe2, "show running-config");
    assert!(run.contains("  no neighbor 1.1.1.1 send-community extended\n"), "{run}");
    let table = n.lab.run(n.pe1, "show ip bgp vpnv4 all");
    assert!(!table.contains("10.2.2.0/24"), "{table}");
    // Typing the running configuration back keeps the setting.
    n.lab.run(
        n.pe2,
        "en\nconf t\nrouter bgp 65000\naddress-family vpnv4\nneighbor 1.1.1.1 activate\nno neighbor 1.1.1.1 send-community extended\nend",
    );
    assert!(n.lab.run(n.pe2, "show running-config").contains("  no neighbor 1.1.1.1 send-community extended\n"));
}
