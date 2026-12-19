//! `crypto keyring`, `crypto isakmp profile` and `set isakmp-profile`: the console words, the running
//! configuration, and an IKEv1 peer whose key comes from a keyring and who must match the profile.

use super::{Lab, ping_settled, two_sites};

/// One site: the key lives in a keyring (and not in `crypto isakmp key`), reached through the ISAKMP
/// profile `PEER` that matches `identity`.
fn config(site: u8, key: &str, identity: &str) -> String {
    let (acl, peer) = if site == 1 {
        ("192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255", "198.51.100.1")
    } else {
        ("192.168.2.0 0.0.0.255 192.168.1.0 0.0.0.255", "203.0.113.1")
    };
    format!(
        "conf t
access-list 110 permit ip {acl}
crypto isakmp policy 10
encryption aes 256
hash sha
authentication pre-share
group 14
exit
crypto keyring KR
pre-shared-key address {peer} key {key}
exit
crypto isakmp profile PEER
keyring KR
match identity address {identity}
exit
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
exit
crypto map VPN 10 ipsec-isakmp
set peer {peer}
set transform-set TS
set isakmp-profile PEER
match address 110
exit
int g0/1
crypto map VPN
end"
    )
}

fn sites(key1: &str, id1: &str, key2: &str, id2: &str) -> (Lab, netlabcraft_core::DeviceId, netlabcraft_core::DeviceId, netlabcraft_core::DeviceId) {
    let (mut lab, r1, _isp, r2, a) = two_sites();
    lab.run(r1, &config(1, key1, id1));
    lab.run(r2, &config(2, key2, id2));
    (lab, r1, r2, a)
}

#[test]
fn a_keyring_and_an_isakmp_profile_are_typed_shown_and_replayed() {
    let (mut lab, r1, ..) = two_sites();
    lab.run(r1, "conf t\ncrypto keyring KR");
    assert_eq!(lab.prompt(r1), "R1(config-keyring)#");
    lab.run(r1, "pre-shared-key address 10.0.0.0 255.255.255.0 key net-key\npre-shared-key address 10.0.0.9 key host-key");
    assert!(lab.try_run(r1, "pre-shared-key address 10.0.0.1").contains("Usage"));
    assert!(lab.try_run(r1, "pre-shared-key address 10.0.0.0 255.0.255.0 key x").contains("ones followed by zeros"));
    assert!(lab.try_run(r1, "pre-shared-key address 10.0.0.1 key two words").contains("one word"));
    assert!(lab.try_run(r1, "no pre-shared-key address 10.9.9.9").contains("no key for 10.9.9.9"));
    lab.run(r1, "exit\ncrypto isakmp profile P");
    assert_eq!(lab.prompt(r1), "R1(conf-isa-prof)#");
    let note = lab.run(r1, "keyring NOPE");
    assert!(note.contains("does not exist yet"), "{note}");
    lab.run(r1, "keyring KR\nmatch identity address 10.0.0.0 255.255.255.0\nmatch identity address 172.16.0.1\nexit");
    lab.run(r1, "crypto ipsec transform-set TS esp-aes esp-sha-hmac\nexit\ncrypto map M 10 ipsec-isakmp");
    let note = lab.run(r1, "set isakmp-profile GONE");
    assert!(note.contains("does not exist yet"), "{note}");
    lab.run(r1, "set isakmp-profile P\nend");
    let cfg = lab.run(r1, "show running-config");
    assert!(
        cfg.contains(
            "crypto keyring KR\n pre-shared-key address 10.0.0.0 255.255.255.0 key net-key\n pre-shared-key address 10.0.0.9 key host-key\n!\n"
        ),
        "{cfg}"
    );
    assert!(
        cfg.contains(
            "crypto isakmp profile P\n keyring KR\n match identity address 10.0.0.0 255.255.255.0\n match identity address 172.16.0.1 255.255.255.255\n!\n"
        ),
        "{cfg}"
    );
    assert!(cfg.contains("crypto map M 10 ipsec-isakmp\n set isakmp-profile P\n"), "{cfg}");
    let shown = lab.run(r1, "show crypto isakmp profile");
    assert!(shown.contains("ISAKMP profile P") && shown.contains("Keyring: KR (2 keys)"), "{shown}");
    assert!(shown.contains("10.0.0.0 255.255.255.0, 172.16.0.1"), "{shown}");
    assert!(shown.contains("Used by: crypto map M 10"), "{shown}");
    assert!(lab.run(r1, "show crypto map").contains("ISAKMP profile: P"));
    // The profile and the keyring go the way they came.
    lab.run(r1, "conf t\nno crypto isakmp profile P\nno crypto keyring KR");
    assert!(lab.try_run(r1, "no crypto keyring KR").contains("There is no keyring KR"));
    assert!(lab.try_run(r1, "no crypto isakmp profile P").contains("There is no ISAKMP profile P"));
    assert!(lab.run(r1, "end\nshow crypto isakmp profile").contains("No ISAKMP profiles"));
}

#[test]
fn a_peer_whose_key_is_in_the_keyring_and_who_matches_the_profile_negotiates() {
    let (mut lab, r1, r2, a) = sites("s3cret", "198.51.100.0 255.255.255.0", "s3cret", "203.0.113.1");
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains("4 answered"));
    for r in [r1, r2] {
        let sa = lab.run(r, "show crypto isakmp sa");
        assert!(sa.contains("established (pre-shared key; "), "{sa}");
    }
}

#[test]
fn keys_that_differ_in_the_keyrings_fail_authentication() {
    let (mut lab, r1, r2, a) = sites("one", "198.51.100.1", "two", "203.0.113.1");
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains(" 0 answered"));
    assert!(lab.run(r2, "show crypto isakmp sa").contains("main mode message 5 failed authentication"));
    assert!(lab.run(r1, "show crypto isakmp sa").contains("AUTHENTICATION-FAILED"));
}

#[test]
fn a_peer_the_profile_does_not_match_is_refused_with_the_reason() {
    let (mut lab, _r1, r2, a) = sites("s3cret", "198.51.100.1", "s3cret", "10.9.9.9");
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains(" 0 answered"));
    let theirs = lab.run(r2, "show crypto isakmp sa");
    assert!(theirs.contains("does not match ISAKMP profile PEER"), "{theirs}");
}

#[test]
fn an_isakmp_profile_without_a_key_for_the_peer_says_so() {
    let (mut lab, r1, _r2, a) = sites("s3cret", "198.51.100.1", "s3cret", "203.0.113.1");
    lab.run(r1, "conf t\ncrypto keyring KR\nno pre-shared-key address 198.51.100.1\nend");
    // A global key does not stand in for the keyring's.
    lab.run(r1, "conf t\ncrypto isakmp key s3cret address 198.51.100.1\nend");
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains(" 0 answered"));
    let sa = lab.run(r1, "show crypto ipsec sa");
    assert!(sa.contains("keyring of ISAKMP profile PEER has no key for peer 198.51.100.1"), "{sa}");
}

#[test]
fn an_ipsec_profile_on_a_tunnel_can_name_an_isakmp_profile() {
    let (mut lab, r1, _isp, r2, a) = two_sites();
    for (site, r) in [(1u8, r1), (2u8, r2)] {
        let (peer, source, tunnel_ip, far_net, far_hop) = if site == 1 {
            ("198.51.100.1", "203.0.113.1", "10.0.0.1", "192.168.2.0", "10.0.0.2")
        } else {
            ("203.0.113.1", "198.51.100.1", "10.0.0.2", "192.168.1.0", "10.0.0.1")
        };
        lab.run(
            r,
            &format!(
                "conf t
crypto isakmp policy 10
encryption aes 256
hash sha
authentication pre-share
group 14
exit
crypto keyring KR
pre-shared-key address {peer} key s3cret
exit
crypto isakmp profile PEER
keyring KR
match identity address {peer} 255.255.255.255
exit
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
exit
crypto ipsec profile PROT
set transform-set TS
set isakmp-profile PEER
exit
interface tunnel 0
ip address {tunnel_ip} 255.255.255.252
tunnel source {source}
tunnel destination {peer}
tunnel protection ipsec profile PROT
exit
ip route {far_net} 255.255.255.0 {far_hop}
end"
            ),
        );
    }
    let cfg = lab.run(r1, "show running-config");
    assert!(cfg.contains("crypto ipsec profile PROT\n set transform-set TS\n set isakmp-profile PEER\n"), "{cfg}");
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains("4 answered"));
    // The key is out of the keyring: no association.
    lab.run(r1, "conf t\ncrypto keyring KR\nno pre-shared-key address 198.51.100.1\nend\nclear crypto sa");
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains(" 0 answered"));
    assert!(lab.run(r1, "show crypto ipsec sa").contains("has no key for peer"));
}
