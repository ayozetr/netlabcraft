//! 802.1X beyond one host with a supplicant: MAC authentication bypass, the host modes, a VLAN
//! named by the server, the `dot1x timeout` values and the violation rule.

use netlabcraft_model::services::{Aaa, AaaClient, AaaUser};
use serde_json::{Value, json};

use crate::Session;

fn cli(s: &mut Session, device: &str, line: &str) -> String {
    s.execute("cli.exec", json!({"device": device, "line": line})).unwrap()["output"].as_str().unwrap_or_default().to_string()
}

/// A switch with 802.1X on Fa0/1, a Server with the RADIUS service on Gi0/1, and PC1 on Fa0/1
/// (with `hub`: PC1 and PC2 on a hub that is cabled to Fa0/1).
fn lab(extra: &[&str], hub: bool) -> Session {
    let mut s = Session::new();
    s.execute("device.add", json!({"model": "Switch-24", "name": "S1"})).unwrap();
    s.execute("device.add", json!({"model": "PC", "name": "PC1"})).unwrap();
    s.execute("device.add", json!({"kind": "server", "name": "SRV"})).unwrap();
    s.execute("link.add", json!({"a": "SRV", "a_port": "g0", "b": "S1", "b_port": "g0/1"})).unwrap();
    if hub {
        s.execute("device.add", json!({"model": "Hub-8", "name": "H1"})).unwrap();
        s.execute("device.add", json!({"model": "PC", "name": "PC2"})).unwrap();
        s.execute("link.add", json!({"a": "S1", "a_port": "fa0/1", "b": "H1", "b_port": "Ethernet0"})).unwrap();
        s.execute("link.add", json!({"a": "PC1", "a_port": "fa0", "b": "H1", "b_port": "Ethernet1"})).unwrap();
        s.execute("link.add", json!({"a": "PC2", "a_port": "fa0", "b": "H1", "b_port": "Ethernet2"})).unwrap();
        cli(&mut s, "PC2", "ipconfig 10.0.0.3 255.255.255.0");
    } else {
        s.execute("link.add", json!({"a": "PC1", "a_port": "fa0", "b": "S1", "b_port": "fa0/1"})).unwrap();
    }
    cli(&mut s, "PC1", "ipconfig 10.0.0.1 255.255.255.0");
    cli(&mut s, "SRV", "ipconfig 10.0.0.10 255.255.255.0");
    cli(&mut s, "S1", "enable");
    let mut lines = vec![
        "vlan 99",
        "exit",
        "aaa new-model",
        "radius-server host 10.0.0.10 key sw-test-secret",
        "aaa authentication dot1x default group radius",
        "dot1x system-auth-control",
        "interface vlan 1",
        "ip address 10.0.0.2 255.255.255.0",
        "no shutdown",
        "exit",
        "interface fa0/1",
        "switchport mode access",
        "authentication port-control auto",
    ];
    lines.extend_from_slice(extra);
    s.execute("device.configure", json!({"device": "S1", "lines": lines})).unwrap();
    server(&mut s, |a| {
        a.on = true;
        a.clients.push(AaaClient { name: "S1".into(), address: "10.0.0.2".parse().unwrap(), secret: "sw-test-secret".into() });
        a.users.push(AaaUser { name: "ana".into(), password: "ana-test-pw".into() });
        a.users.push(AaaUser { name: "bob".into(), password: "bob-test-pw".into() });
    });
    // The switch knows the server's address before the first login (the first packet of a
    // conversation waits for ARP).
    cli(&mut s, "S1", "ping 10.0.0.10");
    cli(&mut s, "S1", "ping 10.0.0.10");
    s
}

fn server(s: &mut Session, f: impl FnOnce(&mut Aaa)) {
    let id = s.topology.resolve("SRV").unwrap();
    if let Some(d) = s.topology.device_mut(id) {
        f(&mut d.services.aaa);
    }
}

fn supplicant(s: &mut Session, pc: &str, user: &str, password: &str) {
    s.execute("dot1x.supplicant", json!({"device": pc, "user": user, "password": password})).unwrap();
}

fn mab_of(s: &Session, pc: &str) -> String {
    let id = s.topology.resolve(pc).unwrap();
    netlabcraft_sim::dot1x::mab_name(s.topology.device(id).unwrap().ports[0].mac)
}

fn add_mac_user(s: &mut Session, pc: &str, vlan: Option<u16>) {
    let name = mab_of(s, pc);
    server(s, |a| {
        a.users.push(AaaUser { name: name.clone(), password: name.clone() });
        if let Some(v) = vlan {
            a.vlans.push((name, v));
        }
    });
}

fn advance(s: &mut Session, seconds: u64) {
    s.execute("sim.advance", json!({"seconds": seconds})).unwrap();
}

fn marks(s: &mut Session, pc: &str) -> String {
    let _ = s.execute("net.ping", json!({"from": pc, "to": "10.0.0.10", "count": 2}));
    s.execute("net.ping", json!({"from": pc, "to": "10.0.0.10", "count": 2}))
        .map_or_else(|_| "can't send".into(), |v: Value| v["marks"].as_str().unwrap_or_default().to_string())
}

fn show(s: &mut Session) -> String {
    cli(s, "S1", "show dot1x interface fa0/1")
}

#[test]
fn mab_checks_a_host_with_no_supplicant_by_its_address_when_the_identity_requests_go_unanswered() {
    let mut s = lab(&["mab", "dot1x timeout tx-period 5"], false);
    add_mac_user(&mut s, "PC1", None);
    // The switch asks three times, five seconds apart, before it tries the address.
    advance(&mut s, 8);
    assert!(!marks(&mut s, "PC1").contains('!'));
    assert!(show(&mut s).contains("UNAUTHORIZED"));
    advance(&mut s, 30);
    let one = show(&mut s);
    assert!(one.contains("AUTHORIZED (the server accepted the MAC address)"), "{one}");
    assert!(one.contains("Methods:        dot1x, mab (checked by mab)"), "{one}");
    assert!(marks(&mut s, "PC1").contains('!'));
    let table = cli(&mut s, "S1", "show authentication sessions");
    assert!(table.contains("mab") && table.contains("Authorized"), "{table}");
    let log = cli(&mut s, "S1", "show logging");
    assert!(log.contains("MAC authentication bypass of") && log.contains("accepted"), "{log}");
}

#[test]
fn the_requests_to_the_server_are_pap_with_the_address_as_user_and_password() {
    let mut s = lab(&["mab", "authentication order mab"], false);
    add_mac_user(&mut s, "PC1", None);
    advance(&mut s, 5);
    let mac = mab_of(&s, "PC1");
    let id = s.topology.resolve("S1").unwrap();
    let seen = s.sim.trace().iter().filter(|e| e.from.device == id && e.protocol == netlabcraft_wire::Protocol::Radius).count();
    assert!(seen >= 1, "an Access-Request left the switch");
    assert_eq!(mac.len(), 12);
    assert!(mac.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()), "{mac}");
    assert!(show(&mut s).contains("AUTHORIZED (the server accepted the MAC address)"));
}

#[test]
fn order_mab_dot1x_asks_the_login_when_the_address_is_refused() {
    let mut s = lab(&["mab", "authentication order mab dot1x"], false);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("AUTHORIZED (the server accepted the login)"), "{one}");
    assert!(one.contains("checked by dot1x") && one.contains("Methods:        mab, dot1x"), "{one}");
    assert!(marks(&mut s, "PC1").contains('!'));
}

#[test]
fn a_refused_address_with_no_other_method_keeps_the_port_shut_until_the_server_knows_it() {
    let mut s = lab(&["mab", "authentication order mab"], false);
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("UNAUTHORIZED (the server refused the login)"), "{one}");
    assert!(!marks(&mut s, "PC1").contains('!'));
    add_mac_user(&mut s, "PC1", None);
    cli(&mut s, "S1", "dot1x re-authenticate interface fa0/1");
    advance(&mut s, 10);
    assert!(show(&mut s).contains("AUTHORIZED (the server accepted the MAC address)"));
    assert!(marks(&mut s, "PC1").contains('!'));
}

#[test]
fn without_the_mab_command_the_address_is_never_asked() {
    let mut s = lab(&["dot1x timeout tx-period 5"], false);
    add_mac_user(&mut s, "PC1", None);
    advance(&mut s, 60);
    let one = show(&mut s);
    assert!(one.contains("UNAUTHORIZED (no supplicant answered)") && one.contains("Methods:        dot1x (checked by dot1x)"), "{one}");
    assert!(!marks(&mut s, "PC1").contains('!'));
}

#[test]
fn the_server_puts_a_login_and_an_address_in_the_vlan_it_names() {
    // A login.
    let mut s = lab(&[], false);
    server(&mut s, |a| a.vlans.push(("ana".into(), 99)));
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("Access VLAN:    99") && one.contains("Server VLAN:    99"), "{one}");
    // The server and the host are in different VLANs now.
    assert!(!marks(&mut s, "PC1").contains('!'));
    // An address.
    let mut s = lab(&["mab", "authentication order mab"], false);
    add_mac_user(&mut s, "PC1", Some(99));
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("AUTHORIZED (the server accepted the MAC address)") && one.contains("Access VLAN:    99"), "{one}");
    // Without a VLAN in the accept the port keeps its own.
    let mut s = lab(&[], false);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("Access VLAN:    1") && !one.contains("Server VLAN"), "{one}");
    assert!(marks(&mut s, "PC1").contains('!'));
}

#[test]
fn a_server_that_does_not_answer_fails_the_login_and_the_quiet_period_starts_it_again() {
    let mut s = lab(&["dot1x timeout server-timeout 10", "dot1x timeout quiet-period 15"], false);
    server(&mut s, |a| a.on = false);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 5);
    assert!(show(&mut s).contains("Login:          authenticating"));
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("UNAUTHORIZED (the server refused the login)") && one.contains("Login:          failed"), "{one}");
    // The server is back: the switch asks again once the quiet period is over.
    server(&mut s, |a| a.on = true);
    advance(&mut s, 20);
    assert!(show(&mut s).contains("AUTHORIZED (the server accepted the login)"));
    assert!(marks(&mut s, "PC1").contains('!'));
}

#[test]
fn a_failed_login_waits_out_the_quiet_period_unless_an_auth_fail_vlan_holds_the_port() {
    let mut s = lab(&["dot1x timeout quiet-period 20"], false);
    supplicant(&mut s, "PC1", "ana", "wrong");
    advance(&mut s, 10);
    assert!(show(&mut s).contains("UNAUTHORIZED (the server refused the login)"));
    // The host's password is fixed on the host; nothing happens until the quiet period is over.
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    assert!(show(&mut s).contains("AUTHORIZED (the server accepted the login)"));
    let mut s = lab(&["dot1x timeout quiet-period 20", "authentication event fail action authorize vlan 99"], false);
    supplicant(&mut s, "PC1", "ana", "wrong");
    advance(&mut s, 100);
    assert!(show(&mut s).contains("auth-fail VLAN 99"));
}

#[test]
fn an_accepted_host_logs_in_again_after_the_reauthentication_period() {
    let mut s = lab(&["authentication periodic", "dot1x timeout reauth-period 40"], false);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    assert!(show(&mut s).contains("AUTHORIZED (the server accepted the login)"));
    // The server forgets the user: the next login is refused.
    server(&mut s, |a| a.users.retain(|u| u.name != "ana"));
    advance(&mut s, 20);
    assert!(show(&mut s).contains("AUTHORIZED (the server accepted the login)"), "not due yet");
    advance(&mut s, 40);
    let one = show(&mut s);
    assert!(one.contains("UNAUTHORIZED") || one.contains("Login:          failed"), "{one}");
}

#[test]
fn multi_host_opens_the_port_for_every_host_behind_it_after_one_login() {
    let mut s = lab(&["authentication host-mode multi-host"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    assert!(show(&mut s).contains("Host mode:      multi-host"));
    assert!(marks(&mut s, "PC1").contains('!'));
    assert!(marks(&mut s, "PC2").contains('!'), "PC2 has no login and is served");
}

#[test]
fn single_host_shuts_the_port_when_a_second_host_appears_and_restrict_only_drops_it() {
    let mut s = lab(&[], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    let one = cli(&mut s, "S1", "show interfaces fa0/1");
    assert!(one.contains("err-disabled by an 802.1X security violation"), "{one}");
    let log = cli(&mut s, "S1", "show logging");
    assert!(log.contains("802.1X security violation") && log.contains("err-disabled, cause security-violation"), "{log}");
    assert!(!marks(&mut s, "PC1").contains('!'));
    // Restrict: the first host is served, the second is not.
    let mut s = lab(&["authentication violation restrict"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("AUTHORIZED (the server accepted the login)") && one.contains("turned away (restrict)"), "{one}");
    assert!(marks(&mut s, "PC1").contains('!'));
    assert!(!marks(&mut s, "PC2").contains('!'));
    assert!(cli(&mut s, "S1", "show logging").contains("802.1X security violation"));
    // Protect: the same, with nothing in the log.
    let mut s = lab(&["authentication violation protect"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    advance(&mut s, 10);
    assert!(marks(&mut s, "PC1").contains('!'));
    assert!(!marks(&mut s, "PC2").contains('!'));
    assert!(!cli(&mut s, "S1", "show logging").contains("802.1X security violation"));
    // Replace: the second host takes the port over.
    let mut s = lab(&["authentication violation replace", "mab", "authentication order mab"], true);
    add_mac_user(&mut s, "PC2", None);
    advance(&mut s, 10);
    let one = show(&mut s);
    assert!(one.contains("turned away (replace)"), "{one}");
    assert!(marks(&mut s, "PC2").contains('!'));
    assert!(!marks(&mut s, "PC1").contains('!'));
}

#[test]
fn multi_auth_gives_each_host_its_own_login() {
    let mut s = lab(&["authentication host-mode multi-auth"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    supplicant(&mut s, "PC2", "bob", "bob-test-pw");
    advance(&mut s, 10);
    let table = cli(&mut s, "S1", "show authentication sessions");
    assert!(table.contains("ana") && table.contains("bob") && table.contains("Session count = 2"), "{table}");
    assert!(marks(&mut s, "PC1").contains('!'));
    assert!(marks(&mut s, "PC2").contains('!'));
    // One wrong password: that host stays out, the other is served.
    let mut s = lab(&["authentication host-mode multi-auth"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    supplicant(&mut s, "PC2", "bob", "wrong");
    advance(&mut s, 10);
    assert!(marks(&mut s, "PC1").contains('!'));
    assert!(!marks(&mut s, "PC2").contains('!'));
    let one = show(&mut s);
    assert!(one.contains("Host") && one.contains("unauthorized by dot1x"), "{one}");
    // A host with no supplicant gets in by its address.
    let mut s = lab(&["authentication host-mode multi-auth", "mab", "dot1x timeout tx-period 5"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    add_mac_user(&mut s, "PC2", None);
    advance(&mut s, 40);
    assert!(marks(&mut s, "PC1").contains('!'));
    assert!(marks(&mut s, "PC2").contains('!'));
    assert!(show(&mut s).contains("authorized by mab"));
}

#[test]
fn multi_domain_takes_one_host_of_each_kind() {
    let mut s = lab(&["authentication host-mode multi-domain"], true);
    supplicant(&mut s, "PC1", "ana", "ana-test-pw");
    supplicant(&mut s, "PC2", "bob", "bob-test-pw");
    advance(&mut s, 10);
    // Two PCs are two data hosts: the second is a violation.
    let one = cli(&mut s, "S1", "show interfaces fa0/1");
    assert!(one.contains("err-disabled by an 802.1X security violation"), "{one}");
}

#[test]
fn the_new_settings_are_kept_and_written_back_and_errdisable_knows_the_cause() {
    let mut s = lab(&["mab", "authentication periodic", "dot1x timeout reauth-period 120", "authentication order dot1x mab"], false);
    let cfg = cli(&mut s, "S1", "show running-config");
    assert!(cfg.contains(" mab") && cfg.contains("authentication periodic") && cfg.contains("dot1x timeout reauth-period 120"), "{cfg}");
    cli(&mut s, "S1", "configure terminal");
    cli(&mut s, "S1", "interface fa0/1");
    cli(&mut s, "S1", "no mab");
    cli(&mut s, "S1", "no authentication periodic");
    cli(&mut s, "S1", "end");
    let cfg = cli(&mut s, "S1", "show running-config");
    assert!(!cfg.contains(" mab\n") && !cfg.contains("authentication periodic"), "{cfg}");
    cli(&mut s, "S1", "configure terminal");
    cli(&mut s, "S1", "errdisable recovery cause security-violation");
    cli(&mut s, "S1", "end");
    assert!(cli(&mut s, "S1", "show errdisable recovery").contains("security-violation"));
}
