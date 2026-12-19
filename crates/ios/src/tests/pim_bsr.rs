//! The bootstrap router, candidate rendezvous points, source-specific multicast and the kept
//! `ip pim spt-threshold`.

use super::pim::{dump, net};

/// The two-router lab with no static rendezvous point: R1's loopback (1.1.1.1) and R2's link
/// (10.0.12.2) can each offer themselves.
fn bare() -> super::pim::Net {
    let mut n = net("sparse-mode");
    for r in [n.r1, n.r2] {
        n.lab.run(r, "conf t\nno ip pim rp-address 1.1.1.1\nend");
    }
    n
}

#[test]
fn a_candidate_rendezvous_point_is_learned_through_the_elected_bootstrap_router() {
    let mut n = bare();
    n.lab.run(n.rcv, "igmp join 239.1.1.1");
    assert!(n.lab.run(n.src, "ping -n 1 239.1.1.1").contains("no answer"), "no rendezvous point yet");
    n.lab.run(n.r1, "conf t\nip pim bsr-candidate loopback0 0 5\nip pim rp-candidate loopback 0\nend");
    let bsr2 = n.lab.run(n.r2, "show ip pim bsr-router");
    assert!(bsr2.contains("Bootstrap router: 1.1.1.1") && !bsr2.contains("this router") && bsr2.contains("priority 192"), "{bsr2}");
    assert!(bsr2.contains("224.0.0.0/4"), "{bsr2}");
    let bsr1 = n.lab.run(n.r1, "show ip pim bsr-router");
    assert!(bsr1.contains("Bootstrap router: 1.1.1.1 (this router)") && bsr1.contains("Priority 5"), "{bsr1}");
    let rp = n.lab.run(n.r2, "show ip pim rp");
    assert!(rp.contains("learned from the bootstrap router 1.1.1.1") && rp.contains("RP 1.1.1.1"), "{rp}");
    let ping = n.lab.run(n.src, "ping -n 1 239.1.1.1");
    assert!(ping.contains("reply from 10.2.2.10"), "{ping}\n{}", dump(&n.lab));
    assert!(n.lab.run(n.r2, "show ip mroute").contains("RP 1.1.1.1"));
    let run = n.lab.run(n.r1, "show running-config");
    assert!(run.contains("\nip pim bsr-candidate Loopback0 0 5\n") && run.contains("\nip pim rp-candidate Loopback0\n"), "{run}");
    n.lab.run(n.r1, "conf t\nno ip pim rp-candidate\nno ip pim bsr-candidate\nend");
    assert!(n.lab.run(n.r2, "show ip pim bsr-router").contains("No bootstrap router"));
    assert!(n.lab.run(n.src, "ping -n 1 239.1.1.1").contains("no answer"));
}

#[test]
fn the_higher_priority_wins_the_bootstrap_election_and_the_higher_address_breaks_a_tie() {
    let mut n = bare();
    n.lab.run(n.r1, "conf t\nip pim bsr-candidate loopback0 0 5\nend");
    n.lab.run(n.r2, "conf t\nip pim bsr-candidate g0/1 0 5\nend");
    // Equal priority: the higher address (10.0.12.2) is the bootstrap router.
    assert!(n.lab.run(n.r1, "show ip pim bsr-router").contains("Bootstrap router: 10.0.12.2"));
    n.lab.run(n.r1, "conf t\nip pim bsr-candidate loopback0 0 9\nend");
    let bsr = n.lab.run(n.r2, "show ip pim bsr-router");
    assert!(bsr.contains("Bootstrap router: 1.1.1.1"), "{bsr}");
    n.lab.run(n.r1, "conf t");
    assert!(n.lab.try_run(n.r1, "ip pim bsr-candidate loopback0 40").starts_with("% "));
}

#[test]
fn the_lowest_priority_serves_a_group_and_a_list_limits_a_candidates_groups() {
    let mut n = bare();
    n.lab.run(n.rcv, "igmp join 239.1.1.1");
    n.lab.run(n.rcv, "igmp join 225.1.1.1");
    n.lab.run(n.r2, "conf t\naccess-list 10 permit 239.0.0.0 0.255.255.255\nend");
    n.lab.run(n.r1, "conf t\nip pim bsr-candidate loopback0\nip pim rp-candidate loopback0 priority 200\nend");
    n.lab.run(n.r2, "conf t\nip pim rp-candidate g0/1 group-list 10 priority 5\nend");
    let rp = n.lab.run(n.r1, "show ip pim bsr-router");
    assert!(rp.contains("239.0.0.0/8") && rp.contains("224.0.0.0/4"), "{rp}");
    let m = n.lab.run(n.r2, "show ip mroute");
    assert!(m.contains("(*, 239.1.1.1)") && m.contains("(*, 225.1.1.1)"), "{m}");
    let head = |g: &str| m.lines().find(|l| l.starts_with(g)).unwrap_or("").to_string();
    assert!(head("(*, 239.1.1.1)").contains("RP 10.0.12.2"), "{m}");
    assert!(head("(*, 225.1.1.1)").contains("RP 1.1.1.1"), "{m}");
}

#[test]
fn a_static_line_marked_override_beats_what_the_bootstrap_router_announces() {
    let mut n = bare();
    n.lab.run(n.rcv, "igmp join 239.1.1.1");
    n.lab.run(n.r1, "conf t\nip pim bsr-candidate loopback0\nip pim rp-candidate loopback0\nend");
    n.lab.run(n.r2, "conf t\nip pim rp-candidate g0/1 priority 5\nend");
    for r in [n.r1, n.r2] {
        n.lab.run(r, "conf t\nip pim rp-address 1.1.1.1\nend");
    }
    // Learned beats static: the lower priority (R2) serves the group.
    assert!(n.lab.run(n.r2, "show ip mroute").contains("RP 10.0.12.2"));
    for r in [n.r1, n.r2] {
        n.lab.run(r, "conf t\nip pim rp-address 1.1.1.1 override\nend");
    }
    assert!(n.lab.run(n.r2, "show ip mroute").contains("RP 1.1.1.1"));
    assert!(n.lab.run(n.r2, "show running-config").contains("\nip pim rp-address 1.1.1.1 override\n"));
    assert!(n.lab.run(n.r2, "show ip pim rp").contains("(overrides the bootstrap router)"));
}

#[test]
fn bootstrap_messages_are_on_the_wire() {
    let mut n = bare();
    n.lab.run(n.r1, "conf t\nip pim bsr-candidate loopback0 30 5\nip pim rp-candidate loopback0\nend");
    n.lab.sim.run_for(&n.lab.t, 121_000_000);
    let seen = n.lab.sim.trace().iter().any(|e| e.summary.starts_with("PIM bootstrap from 1.1.1.1 (priority 5, 1 rendezvous point)"));
    assert!(seen, "{:?}", n.lab.sim.trace().iter().map(|e| e.summary.clone()).collect::<Vec<_>>());
}

#[test]
fn a_source_specific_group_needs_no_rendezvous_point() {
    let mut n = bare();
    n.lab.run(n.rcv, "igmp join 232.1.1.1");
    assert!(n.lab.run(n.src, "ping -n 1 232.1.1.1").contains("no answer"), "{}", dump(&n.lab));
    for r in [n.r1, n.r2] {
        n.lab.run(r, "conf t\nip pim ssm default\nend");
    }
    let ping = n.lab.run(n.src, "ping -n 1 232.1.1.1");
    assert!(ping.contains("reply from 10.2.2.10"), "{ping}\n{}", dump(&n.lab));
    let m = n.lab.run(n.r2, "show ip mroute");
    assert!(m.contains("(10.1.1.10, 232.1.1.1)") && !m.contains("(*, 232.1.1.1)"), "{m}");
    assert!(!n.lab.sim.trace().iter().any(|e| e.summary.starts_with("PIM register")), "no register for an SSM group");
    assert!(n.lab.run(n.r1, "show running-config").contains("\nip pim ssm default\n"));
    // Outside the range a rendezvous point is still needed.
    n.lab.run(n.rcv, "igmp join 239.1.1.1");
    assert!(n.lab.run(n.src, "ping -n 1 239.1.1.1").contains("no answer"));
    n.lab.run(n.r1, "conf t\nno ip pim ssm\nend");
    assert!(!n.lab.run(n.r1, "show running-config").contains("ip pim ssm"));
}

#[test]
fn an_ssm_range_can_be_a_list() {
    let mut n = bare();
    n.lab.run(n.rcv, "igmp join 239.5.5.5");
    for r in [n.r1, n.r2] {
        n.lab.run(r, "conf t\naccess-list 20 permit 239.5.5.0 0.0.0.255\nip pim ssm range 20\nend");
    }
    let ping = n.lab.run(n.src, "ping -n 1 239.5.5.5");
    assert!(ping.contains("reply from 10.2.2.10"), "{ping}\n{}", dump(&n.lab));
    assert!(n.lab.run(n.r2, "show running-config").contains("\nip pim ssm range 20\n"));
}

#[test]
fn the_spt_threshold_is_kept_and_written_back() {
    let mut n = net("sparse-mode");
    n.lab.run(n.r2, "conf t\nip pim spt-threshold infinity group-list 5\nend");
    assert!(n.lab.run(n.r2, "show running-config").contains("\nip pim spt-threshold infinity group-list 5\n"));
    n.lab.run(n.r2, "conf t\nip pim spt-threshold infinity\nend");
    assert!(n.lab.run(n.r2, "show running-config").contains("\nip pim spt-threshold infinity\n"));
    n.lab.run(n.r2, "conf t\nno ip pim spt-threshold\nend");
    assert!(!n.lab.run(n.r2, "show running-config").contains("spt-threshold"));
}
