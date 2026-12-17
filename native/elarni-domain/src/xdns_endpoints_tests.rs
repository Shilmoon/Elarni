//! What the apps resolve, pin and route around for an XDNS outbound: its resolvers, and never
//! its server, whose address is logical. Production still refuses XDNS at import and compile
//! (xdns_policy_tests.rs), so only these tests reach the paths below.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::compiler::CompileError;
use crate::ffi::{
    ELARNI_STATUS_OK, ElarniBuffer, elarni_buffer_free, elarni_handle_free, elarni_handle_new,
    elarni_request,
};
use crate::profile::{
    OutboundDnsView, ProfileEndpoint, outbound_dns_view, own_hosts, pin_config, prepare_config,
    profile_endpoints, profile_endpoints_with_lanes,
};
use crate::profile_tests::node;
use crate::xdns_policy_tests::example_a;

const RESOLVERS: &str = "/outbounds/0/streamSettings/finalmask/udp/0/settings/resolvers";

fn profile() -> Value {
    serde_json::from_str(&example_a()).expect("example A")
}

/// Example A with these resolver objects.
fn with_resolvers(resolvers: Value) -> Value {
    let mut profile = profile();
    *profile.pointer_mut(RESOLVERS).expect("resolvers") = resolvers;
    profile
}

fn endpoints(profile: &Value) -> Value {
    serde_json::to_value(profile_endpoints(profile).expect("endpoints")).unwrap()
}

fn resolver(host: &str, path: &str) -> Value {
    json!({
        "host": host,
        "port": 53,
        "addressPath": format!("{RESOLVERS}/{path}"),
        "streamPath": null,
        "endpointString": true,
        "physical": true,
        "supportsTcpProbe": false,
        "addresses": [host],
        "domainStrategy": "AsIs",
        "role": "xdnsResolver",
        "outboundTag": "proxy",
        "ownerKind": "defaultPrimary",
    })
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn prepare(profile: Value, unavailable: &[&str]) -> Result<Value, CompileError> {
    prepare_config(
        profile,
        &BTreeMap::new(),
        &set(unavailable),
        true,
        &BTreeSet::new(),
    )
}

/// The raw reply of the FFI's profileEndpoints.
fn ffi_endpoints(config: &Value) -> String {
    let request =
        json!({"schemaVersion": 1, "operation": "profileEndpoints", "payload": {"config": config}})
            .to_string();
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    // The test owns the handle, the request bytes and the returned buffer.
    unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        assert_eq!(status, ELARNI_STATUS_OK);
        String::from_utf8(reply).expect("reply")
    }
}

#[test]
fn example_a_reports_its_two_resolvers_and_not_its_server() {
    let both = json!([
        resolver("192.0.2.53", "0/addrs/0"),
        resolver("2001:db8::53", "0/addrs/1"),
    ]);
    assert_eq!(endpoints(&profile()), both);
    // The mask type in another case, as Xray reads it.
    let mut shouted = profile();
    shouted["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["type"] = json!("XdNs");
    assert_eq!(endpoints(&shouted), both);
    let reply = ffi_endpoints(&profile());
    assert!(reply.contains(r#""role":"xdnsResolver""#), "{reply}");
    assert!(!reply.contains("192.0.2.10"), "{reply}");
    assert!(!reply.contains("vpn.example.com"), "{reply}");
}

#[test]
fn every_accepted_spelling_is_one_resolver_in_the_providers_order() {
    let profile = with_resolvers(json!([
        {"addrs": ["192.0.2.53", "udp://[2001:db8::53]"], "worker": 32},
        {"addrs": []},
        {"addrs": ["192.0.2.54:53", "[2001:db8::54]:53", "udp://192.0.2.55"]},
    ]));
    assert_eq!(
        endpoints(&profile),
        json!([
            resolver("192.0.2.53", "0/addrs/0"),
            resolver("2001:db8::53", "0/addrs/1"),
            resolver("192.0.2.54", "2/addrs/0"),
            resolver("2001:db8::54", "2/addrs/1"),
            resolver("192.0.2.55", "2/addrs/2"),
        ])
    );
}

#[test]
fn a_resolver_dials_with_the_outbounds_strategy() {
    let mut profile = profile();
    profile["outbounds"][0]["streamSettings"]["sockopt"] = json!({"domainStrategy": "UseIPv4"});
    let endpoints = endpoints(&profile);
    assert_eq!(endpoints.as_array().unwrap().len(), 2);
    for endpoint in endpoints.as_array().unwrap() {
        assert_eq!(endpoint["domainStrategy"], "UseIPv4");
        assert_eq!(endpoint["role"], "xdnsResolver");
    }
}

#[test]
fn an_ordinary_endpoint_has_no_role_key() {
    let ordinary = json!({"outbounds": [node("proxy", "a.example.com")]});
    assert_eq!(
        ffi_endpoints(&ordinary),
        concat!(
            r#"{"endpoints":[{"addressPath":"/outbounds/0/settings/address","addresses":[],"#,
            r#""domainStrategy":"AsIs","endpointString":false,"host":"a.example.com","#,
            r#""outboundTag":"proxy","ownerKind":"defaultPrimary","physical":true,"port":443,"#,
            r#""streamPath":"/outbounds/0/streamSettings","supportsTcpProbe":true}],"#,
            r#""probeLanes":["a.example.com","peer.example.com"],"schemaVersion":1}"#
        )
    );
    // And what an app stored before the key existed still reads, as an endpoint with no role.
    let stored = endpoints(&ordinary)[0].clone();
    let read: ProfileEndpoint = serde_json::from_value(stored.clone()).expect("no role");
    assert_eq!(serde_json::to_value(read).unwrap(), stored);
    let resolver = resolver("192.0.2.53", "0/addrs/0");
    let read: ProfileEndpoint = serde_json::from_value(resolver.clone()).expect("role");
    assert_eq!(serde_json::to_value(read).unwrap(), resolver);
}

#[test]
fn a_resolver_that_is_not_an_address_over_udp_port_53_is_refused() {
    for addr in [
        json!("udp://dns.example.com:53"),
        json!("dns.example.com"),
        json!("tcp://192.0.2.53:53"),
        json!("https://192.0.2.53/dns-query"),
        json!("2001:db8::53"),
        json!("192.0.2.53:5353"),
        json!("udp://192.0.2.053"),
        json!(""),
        json!(53),
    ] {
        let profile = with_resolvers(json!([{"addrs": ["192.0.2.53", addr]}]));
        assert_eq!(
            profile_endpoints(&profile),
            Err(CompileError::InvalidOutbound),
            "{addr}"
        );
        assert_eq!(
            prepare(profile, &[]),
            Err(CompileError::InvalidOutbound),
            "{addr}"
        );
    }
}

#[test]
fn a_mask_that_names_no_resolver_never_falls_back_to_the_server() {
    // Xray starts no XDNS client without a resolver, and a path names one spelling of each key.
    for resolvers in [
        json!([]),
        json!([{"addrs": []}, {}]),
        json!({}),
        json!(null),
    ] {
        let profile = with_resolvers(resolvers.clone());
        assert_eq!(
            profile_endpoints(&profile),
            Err(CompileError::InvalidOutbound),
            "{resolvers}"
        );
    }
    for (parent, key, other) in [
        ("/outbounds/0", "streamSettings", "StreamSettings"),
        ("/outbounds/0/streamSettings", "finalmask", "finalMask"),
        ("/outbounds/0/streamSettings/finalmask", "udp", "UDP"),
        (
            "/outbounds/0/streamSettings/finalmask/udp/0",
            "settings",
            "Settings",
        ),
        (
            "/outbounds/0/streamSettings/finalmask/udp/0/settings",
            "resolvers",
            "Resolvers",
        ),
        (
            "/outbounds/0/streamSettings/finalmask/udp/0/settings/resolvers/0",
            "addrs",
            "Addrs",
        ),
    ] {
        for keep in [false, true] {
            let mut profile = profile();
            let object = profile
                .pointer_mut(parent)
                .and_then(Value::as_object_mut)
                .expect(parent);
            let value = if keep {
                object[key].clone()
            } else {
                object.remove(key).expect(key)
            };
            object.insert(other.to_owned(), value);
            assert_eq!(
                profile_endpoints(&profile),
                Err(CompileError::InvalidOutbound),
                "{other} (beside {key}: {keep})"
            );
        }
    }
    let mut renamed = profile();
    let entry = renamed["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]
        .as_object_mut()
        .unwrap();
    let kind = entry.remove("type").unwrap();
    entry.insert("Type".to_owned(), kind);
    assert_eq!(
        endpoints(&renamed),
        json!([
            resolver("192.0.2.53", "0/addrs/0"),
            resolver("2001:db8::53", "0/addrs/1"),
        ])
    );
}

#[test]
fn pinning_leaves_the_resolvers_as_written_and_names_no_server() {
    let resolved: BTreeMap<String, String> = [
        ("192.0.2.53", "203.0.113.7"),
        ("2001:db8::53", "203.0.113.8"),
        (&format!("{RESOLVERS}/0/addrs/0"), "203.0.113.9"),
        (&format!("{RESOLVERS}/0/addrs/1"), "2001:db8::9"),
        ("192.0.2.10", "203.0.113.10"),
        ("/outbounds/0/settings/vnext/0/address", "203.0.113.11"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    let mut unnamed = profile();
    let tls = unnamed["outbounds"][0]["streamSettings"]["tlsSettings"]
        .as_object_mut()
        .unwrap();
    tls.remove("serverName").expect("serverName");
    for profile in [profile(), unnamed] {
        let written = profile.to_string();
        let pinned = pin_config(profile.clone(), &resolved).expect("pinned");
        assert_eq!(pinned.to_string(), written);
        for pin in [true, false] {
            let prepared = prepare_config(
                profile.clone(),
                &resolved,
                &BTreeSet::new(),
                pin,
                &set(&["192.0.2.53", "192.0.2.10"]),
            )
            .expect("prepared");
            assert_eq!(prepared.to_string(), written, "pin: {pin}");
        }
    }
}

#[test]
fn a_resolver_that_is_down_is_left_out_and_the_others_stay_in_order() {
    let first = format!("{RESOLVERS}/0/addrs/0");
    for unavailable in [first.as_str(), "192.0.2.53"] {
        let prepared = prepare(profile(), &[unavailable]).expect("one resolver is left");
        assert_eq!(
            prepared.pointer(RESOLVERS),
            Some(&json!([{"addrs": ["udp://[2001:db8::53]:53"]}])),
            "{unavailable}"
        );
        // Nothing else of the outbound changes.
        let mut want = profile();
        *want.pointer_mut(RESOLVERS).unwrap() = json!([{"addrs": ["udp://[2001:db8::53]:53"]}]);
        assert_eq!(prepared, want, "{unavailable}");
    }
    // A resolver object left with no address goes; the ones around it keep their order.
    let spread = with_resolvers(json!([
        {"addrs": ["192.0.2.53"]},
        {"addrs": ["192.0.2.54", "192.0.2.55"], "worker": 32},
        {"addrs": ["192.0.2.56"]},
        {"addrs": []},
        {"addrs": ["192.0.2.57", "192.0.2.58"]},
    ]));
    let prepared = prepare(
        spread,
        &[
            "192.0.2.53",
            &format!("{RESOLVERS}/1/addrs/0"),
            "192.0.2.56",
            &format!("{RESOLVERS}/4/addrs/1"),
            "192.0.2.10",
            "vpn.example.com",
        ],
    )
    .expect("three resolvers are left");
    assert_eq!(
        prepared.pointer(RESOLVERS),
        Some(&json!([
            {"addrs": ["192.0.2.55"], "worker": 32},
            {"addrs": []},
            {"addrs": ["192.0.2.57"]},
        ]))
    );
}

#[test]
fn an_outbound_with_no_resolver_left_fails_as_an_ordinary_one_does() {
    let rules = json!({"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "other"}]});
    let mut carried = profile();
    carried["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(node("other", "b.example.com"));
    carried["routing"] = rules.clone();
    let resolved = BTreeMap::from([("b.example.com".to_owned(), "203.0.113.20".to_owned())]);
    let go = |profile: &Value, unavailable: &[&str]| {
        prepare_config(
            profile.clone(),
            &resolved,
            &set(unavailable),
            true,
            &BTreeSet::new(),
        )
    };
    let ordinary = json!({
        "remarks": "Example DNS",
        "outbounds": [node("proxy", "a.example.com"), node("other", "b.example.com")],
        "routing": rules,
    });
    let closed = go(&ordinary, &["a.example.com"]).expect("the other server is left");
    assert_eq!(
        closed["outbounds"][0],
        json!({"tag": "proxy", "protocol": "blackhole", "settings": {}})
    );
    for unavailable in [
        vec!["192.0.2.53", "2001:db8::53"],
        vec![
            "/outbounds/0/streamSettings/finalmask/udp/0/settings/resolvers/0/addrs/0",
            "2001:db8::53",
        ],
    ] {
        assert_eq!(go(&carried, &unavailable), Ok(closed.clone()));
    }
    // Alone, it leaves no tunnel, as an ordinary server alone does not.
    assert_eq!(
        prepare(profile(), &["192.0.2.53", "2001:db8::53"]),
        Err(CompileError::InvalidOutbound)
    );
    assert_eq!(
        prepare(
            json!({"outbounds": [node("proxy", "a.example.com")]}),
            &["a.example.com"]
        ),
        Err(CompileError::InvalidOutbound)
    );

    // Another server's failure is that server's alone when it is not the default catch-all.
    let mut carried_primary = carried.clone();
    carried_primary["routing"] =
        json!({"rules": [{"type": "field", "domain": ["full:other.example"], "outboundTag": "other"}]});
    let prepared = go(&carried_primary, &["b.example.com"]).expect("the XDNS outbound is left");
    assert_eq!(prepared["outbounds"][0], carried_primary["outbounds"][0]);
    assert_eq!(
        prepared["outbounds"][1],
        json!({"tag": "other", "protocol": "blackhole", "settings": {}})
    );
    // And a resolver's failure does not touch the other server.
    let prepared = go(&carried_primary, &["192.0.2.53"]).expect("a resolver is left");
    assert_eq!(
        prepared.pointer(RESOLVERS),
        Some(&json!([{"addrs": ["udp://[2001:db8::53]:53"]}]))
    );
    assert_eq!(
        prepared["outbounds"][1]["settings"]["address"],
        "203.0.113.20"
    );
    assert_eq!(prepared["outbounds"][1]["protocol"], "vless");
}

#[test]
fn resolvers_open_no_probe_lane() {
    let (_, lanes) = profile_endpoints_with_lanes(&profile()).expect("endpoints");
    assert_eq!(lanes, Vec::<String>::new());
    let ordinary = json!({"outbounds": [node("other", "b.example.com")]});
    let (_, alone) = profile_endpoints_with_lanes(&ordinary).expect("endpoints");
    assert_eq!(alone, ["b.example.com", "peer.example.com"]);
    let mut both = profile();
    both["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(node("other", "b.example.com"));
    let (_, lanes) = profile_endpoints_with_lanes(&both).expect("endpoints");
    assert_eq!(lanes, alone);
}

/// A server's failover identity, as `compile_tunnel` and rule_sets.rs make it.
fn identity(outbound: &Value, hosts: &Value) -> (Value, OutboundDnsView) {
    let endpoints = profile_endpoints(&json!({"outbounds": [outbound], "dns": {"hosts": hosts}}))
        .expect("endpoints");
    let mut server = outbound.clone();
    server.as_object_mut().unwrap().remove("tag");
    (server, outbound_dns_view(&endpoints, 0, hosts))
}

#[test]
fn xdns_servers_are_told_apart_by_what_they_carry_and_not_by_their_resolvers() {
    let hosts = json!({"vpn.example.com": "192.0.2.10", "192.0.2.53": "192.0.2.99"});
    let carried = profile()["outbounds"][0].clone();
    let mut renamed = carried.clone();
    renamed["streamSettings"]["finalmask"]["udp"][0]["settings"]["domains"][0]["names"] =
        json!(["u.example.com"]);
    let mut another_user = carried.clone();
    another_user["settings"]["vnext"][0]["users"][0]["id"] =
        json!("00000000-0000-4000-8000-000000000002");
    let mut another_server = carried.clone();
    another_server["settings"]["vnext"][0]["address"] = json!("192.0.2.11");
    let own = identity(&carried, &hosts);
    assert_eq!(own, identity(&carried, &hosts));
    for other in [&renamed, &another_user, &another_server] {
        assert_ne!(own, identity(other, &hosts));
    }

    // Its resolvers are addresses: they bring no name to the DNS view or to the server's own
    // hosts, and neither does the logical server, which nothing looks up.
    let mut named = carried.clone();
    named["settings"]["vnext"][0]["address"] = json!("vpn.example.com");
    let endpoints = profile_endpoints(&json!({"outbounds": [named], "dns": {"hosts": hosts}}))
        .expect("endpoints");
    assert_eq!(
        outbound_dns_view(&endpoints, 0, &hosts),
        OutboundDnsView::default()
    );
    assert_eq!(own_hosts(&endpoints, 0), Vec::new());

    // An ordinary server keeps its identity: its outbound and what the hosts say of its name.
    let ordinary = node("proxy", "vpn.example.com");
    let (server, view) = identity(&ordinary, &hosts);
    let mut untagged = ordinary.clone();
    untagged.as_object_mut().unwrap().remove("tag");
    assert_eq!(server, untagged);
    assert_eq!(
        view.exact,
        BTreeMap::from([("vpn.example.com".to_owned(), vec![json!(["192.0.2.10"])])])
    );
    assert!(view.patterns.is_empty());
    assert_eq!(
        identity(&ordinary, &hosts),
        identity(&node("proxy", "vpn.example.com"), &hosts)
    );
    let endpoints = profile_endpoints(&json!({"outbounds": [ordinary], "dns": {"hosts": hosts}}))
        .expect("endpoints");
    assert_eq!(
        own_hosts(&endpoints, 0),
        [("vpn.example.com".to_owned(), vec!["192.0.2.10".to_owned()])]
    );
}
