//! CDP entries age: a neighbour that stops advertising stays listed until the hold time of its last
//! advertisement runs out, a cable that goes down clears the entry, and `no cdp run` here clears them.

use super::Lab;
use netlabcraft_model::DeviceKind;

fn lab() -> (Lab, netlabcraft_core::DeviceId, netlabcraft_core::DeviceId) {
    let mut lab = Lab::new();
    let r = lab.add(DeviceKind::Router);
    let s = lab.add(DeviceKind::Switch);
    lab.cable(r, "g0/0", s, "g0/1");
    lab.run(r, "en\nconf t\nint g0/0\nip address 192.168.1.1 255.255.255.0\nno shut\nend");
    (lab, r, s)
}

#[test]
fn a_silent_neighbour_is_kept_until_its_hold_time_runs_out() {
    let (mut lab, r, s) = lab();
    // The first advertisements go out a few seconds after the start.
    lab.sim.run_for(&lab.t, 10_000_000);
    assert!(lab.run(r, "show cdp neighbors").contains("1 neighbour"));
    lab.run(s, "en\nconf t\nno cdp run\nend");
    let shown = lab.run(r, "show cdp neighbors");
    assert!(shown.contains("1 neighbour") && shown.contains("S1"), "{shown}");
    // Still there after most of the hold time, with less time left.
    lab.sim.run_for(&lab.t, 120_000_000);
    let shown = lab.run(r, "show cdp neighbors");
    assert!(shown.contains("1 neighbour"), "{shown}");
    // Gone once the 180 s are over.
    lab.sim.run_for(&lab.t, 70_000_000);
    assert!(lab.run(r, "show cdp neighbors").contains("0 neighbours"));
}

#[test]
fn turning_discovery_off_here_clears_the_entries_at_once() {
    let (mut lab, r, s) = lab();
    lab.sim.run_for(&lab.t, 10_000_000);
    lab.run(s, "en\nconf t\nno cdp run\nend");
    lab.run(r, "en\nconf t\nno cdp run\nend");
    // The table is cleared at the next second.
    lab.sim.run_for(&lab.t, 2_000_000);
    lab.run(r, "en\nconf t\ncdp run\nend");
    assert!(lab.run(r, "show cdp neighbors").contains("0 neighbours"));
}

#[test]
fn a_cable_that_goes_down_takes_the_entry_with_it() {
    let (mut lab, r, s) = lab();
    lab.sim.run_for(&lab.t, 10_000_000);
    lab.run(s, "en\nconf t\nno cdp run\nend");
    lab.run(r, "en\nconf t\nint g0/0\nshutdown\nend");
    assert!(lab.run(r, "show cdp neighbors").contains("0 neighbours"));
}
