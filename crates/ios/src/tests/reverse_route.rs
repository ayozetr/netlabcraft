//! `reverse-route` in a crypto map entry with a peer: while the IPsec association is up, a static
//! route to the network the entry protects at the far end, through the peer; gone with the
//! association.

use super::{Lab, ping_settled, two_sites};

const SITE: &str = "crypto isakmp policy 10
encryption aes 256
hash sha
authentication pre-share
group 14
exit
crypto isakmp key s3cret address PEER
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
exit
crypto map VPN 10 ipsec-isakmp
set peer PEER
set transform-set TS
match address 110
REVERSE
exit
int g0/1
crypto map VPN
end";

fn site(lab: &mut Lab, r: netlabcraft_core::DeviceId, acl: &str, peer: &str, reverse: bool) {
    let text = SITE.replace("PEER", peer).replace("REVERSE", if reverse { "reverse-route" } else { "" });
    lab.run(r, &format!("conf t\naccess-list 110 permit ip {acl}\n{text}"));
}

fn row(lab: &mut Lab, r: netlabcraft_core::DeviceId, net: &str) -> Option<String> {
    lab.run(r, "show ip route").lines().find(|l| l.contains(net)).map(str::to_string)
}

#[test]
fn the_far_network_is_a_static_route_while_the_association_is_up() {
    let (mut lab, r1, _isp, r2, a) = two_sites();
    site(&mut lab, r1, "192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255", "198.51.100.1", true);
    site(&mut lab, r2, "192.168.2.0 0.0.0.255 192.168.1.0 0.0.0.255", "203.0.113.1", false);
    // The entry is kept and shown, and nothing is injected before the association exists.
    assert!(lab.run(r1, "show running-config").contains(" reverse-route\n"));
    assert!(lab.run(r1, "show crypto map").contains("Reverse route injection: on"));
    assert!(row(&mut lab, r1, "192.168.2.0/24").is_none());
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains("4 answered"));
    let up = row(&mut lab, r1, "192.168.2.0/24").unwrap_or_default();
    assert!(up.starts_with('S') && up.contains("via 198.51.100.1 [1/0]"), "{up}");
    // The other side has no `reverse-route`, so it has no such route.
    assert!(row(&mut lab, r2, "192.168.1.0/24").is_none());
    // Ending the association takes the route away.
    lab.run(r1, "clear crypto sa");
    assert!(row(&mut lab, r1, "192.168.2.0/24").is_none());
}

#[test]
fn redistribute_static_hands_the_session_route_to_a_neighbour_and_takes_it_back() {
    let (mut lab, r1, _isp, r2, a) = two_sites();
    let core = lab.add(netlabcraft_model::DeviceKind::Router);
    lab.cable(r1, "g0/2", core, "g0/0");
    lab.run(r1, "en\nconf t\nint g0/2\nip add 10.9.9.1 255.255.255.0\nno shut\nrouter rip\nversion 2\nnetwork 10.9.9.0\nredistribute static\nend");
    lab.run(core, "en\nconf t\nint g0/0\nip add 10.9.9.2 255.255.255.0\nno shut\nrouter rip\nversion 2\nnetwork 10.9.9.0\nend");
    site(&mut lab, r1, "192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255", "198.51.100.1", true);
    site(&mut lab, r2, "192.168.2.0 0.0.0.255 192.168.1.0 0.0.0.255", "203.0.113.1", false);
    // No association yet, so nothing for the neighbour to learn.
    assert!(row(&mut lab, core, "192.168.2.0/24").is_none());
    assert!(ping_settled(&mut lab, a, "192.168.2.10").contains("4 answered"));
    let learned = row(&mut lab, core, "192.168.2.0/24").unwrap_or_default();
    assert!(learned.starts_with('R') && learned.contains("via 10.9.9.1"), "{learned}");
    // The session ends, and so does the route.
    lab.run(r1, "clear crypto sa");
    assert!(row(&mut lab, core, "192.168.2.0/24").is_none());
}
