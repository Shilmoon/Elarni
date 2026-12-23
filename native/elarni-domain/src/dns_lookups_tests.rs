//! Ordered DNS lookups, "*." fixed addresses and the System DNS step.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::compiler::compile_xray_outbound_config_with_options;
use crate::dns_names::{DnsName, canonical_query_name, parse_dns_name, winning};
use crate::ffi::ELARNI_STATUS_OK;
use crate::model::{PacketBackend, RouteModel, RuntimeOptions};
use crate::routing::{RoutingError, RoutingImport, decode_routing, merge_managed_routing};
use crate::routing_explain_tests::Handle;
use crate::test_support::outbound;

fn exact(name: &str) -> Option<DnsName> {
    Some(DnsName::Exact(name.to_owned()))
}

fn wildcard(suffix: &str) -> Option<DnsName> {
    Some(DnsName::Wildcard(suffix.to_owned()))
}

#[test]
fn names_ignore_case_and_one_final_dot_and_take_punycode() {
    assert_eq!(parse_dns_name("DB.Internal.LAN."), exact("db.internal.lan"));
    assert_eq!(parse_dns_name(" *.Internal.lan "), wildcard("internal.lan"));
    assert_eq!(
        parse_dns_name("*.пример.рф"),
        wildcard("xn--e1afmkfd.xn--p1ai")
    );
    assert_eq!(parse_dns_name("nas"), exact("nas"));
    assert_eq!(
        parse_dns_name("_sip._tcp.example.com"),
        exact("_sip._tcp.example.com")
    );
    for invalid in [
        "",
        "*",
        "*.",
        "**.lan",
        "*.*.lan",
        "a*.lan",
        "a.*.lan",
        "*lan",
        "lan.*",
        "a..lan",
        ".lan",
        "lan..",
        "192.168.1.10",
        "*.10.0.0.1",
        "2001:db8::1",
        "full:db.lan",
        "domain:lan",
        "db lan",
        "a/b",
        "-",
    ] {
        assert_eq!(parse_dns_name(invalid), None, "{invalid:?}");
    }
    assert_eq!(
        canonical_query_name("Git.Internal.LAN."),
        Some("git.internal.lan".into())
    );
}

#[test]
fn a_wildcard_covers_whole_labels_at_any_depth_but_not_its_suffix() {
    let name = parse_dns_name("*.internal.lan").unwrap();
    for covered in [
        "git.internal.lan",
        "a.dev.internal.lan",
        "x.y.z.internal.lan",
    ] {
        assert!(name.matches(covered), "{covered}");
    }
    for other in [
        "internal.lan",
        "notinternal.lan",
        "git.internal.lan.example",
        "lan",
        "xinternal.lan",
    ] {
        assert!(!name.matches(other), "{other}");
    }
}

#[test]
fn the_exact_name_wins_then_the_longest_wildcard_and_answers_are_not_merged() {
    let entries: Vec<(DnsName, &str)> = [
        ("*.internal.lan", "10.0.0.1"),
        ("*.dev.internal.lan", "10.0.0.2"),
        ("db.internal.lan", "10.0.0.3"),
    ]
    .into_iter()
    .map(|(name, address)| (parse_dns_name(name).unwrap(), address))
    .collect();
    let answer = |name: &str| {
        winning(entries.iter().map(|(name, address)| (name, *address)), name)
            .map(|(_, address)| address)
    };
    assert_eq!(answer("db.internal.lan"), Some("10.0.0.3"));
    assert_eq!(answer("a.dev.internal.lan"), Some("10.0.0.2"));
    assert_eq!(answer("x.a.dev.internal.lan"), Some("10.0.0.2"));
    assert_eq!(answer("git.internal.lan"), Some("10.0.0.1"));
    assert_eq!(answer("internal.lan"), None);
}

fn lookups_profile(lookups: Value) -> Value {
    json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
        "DomesticDNSIP":"8.8.8.8", "DnsLookups": lookups})
}

fn decoded(
    profile: &Value,
) -> Result<(crate::routing::HappRoutingProfile, RouteModel), RoutingError> {
    match decode_routing(&profile.to_string())? {
        RoutingImport::Add {
            profile,
            route_model,
            ..
        } => Ok((profile, route_model)),
        RoutingImport::Off => panic!("off"),
    }
}

fn compiled(routes: &RouteModel, runtime: &RuntimeOptions) -> Value {
    let (config, _) = compile_xray_outbound_config_with_options(
        json!({"protocol": "vless", "settings": {"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "00000000-0000-4000-8000-000000000000", "encryption": "none"}]}]}}),
        routes,
        10890,
        PacketBackend::NativeTun2Proxy,
        1500,
        runtime,
    )
    .unwrap();
    serde_json::from_slice(&config).unwrap()
}

fn three_resolvers() -> Value {
    json!({"Version": 1, "Resolvers": [
        {"Type": "DoH", "Url": "https://remote.example/dns-query", "IP": "192.0.2.1"},
        {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["geosite:ru", "domain:corp.example"]},
        {"Type": "DoU", "IP": "9.9.9.9"}
    ]})
}

#[test]
fn listed_resolvers_are_asked_in_their_order_and_scoped_ones_only_for_their_sites() {
    let (_, routes) = decoded(&lookups_profile(three_resolvers())).unwrap();
    let config = compiled(&routes, &RuntimeOptions::default());
    assert_eq!(
        config["dns"]["servers"],
        json!([
            {"address": "https://remote.example/dns-query", "timeoutMs": 2000},
            {"address": "77.88.8.8", "domains": ["geosite:ru", "domain:corp.example"], "skipFallback": true},
            {"address": "9.9.9.9"}
        ])
    );
    // A name of a scoped resolver is asked of it alone, as the domestic resolver's sites were.
    assert_eq!(config["dns"]["disableFallbackIfMatch"], true);
    assert_eq!(
        config["dns"]["hosts"]["remote.example"],
        json!(["192.0.2.1"])
    );
    assert!(config["dns"].get("systemLookup").is_none());
    // Lookups other than A and AAAA go to the first resolver for every name that has an address,
    // as with the remote and domestic pair.
    let forward = outbound(&config, "elarni-dns");
    assert_eq!(forward["settings"]["address"], "9.9.9.9");
}

#[test]
fn the_first_resolver_for_every_name_keeps_the_primary_guarantees_wherever_it_is() {
    let profile = lookups_profile(json!({"Version": 1, "Resolvers": [
        {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["geosite:ru"]},
        {"Type": "DoU", "IP": "1.0.0.1"}
    ]}));
    let (_, mut routes) = decoded(&profile).unwrap();
    routes.fallback_action = Some(crate::model::RouteAction::Direct);
    let config = compiled(&routes, &RuntimeOptions::default());
    assert_eq!(
        config["dns"]["servers"][1],
        json!({"address": "1.0.0.1", "timeoutMs": 2000})
    );
    let rules = config["routing"]["rules"].as_array().unwrap();
    let pin = json!({"type": "field", "network": "tcp,udp", "port": 53, "inboundTag": ["elarni-dns-client"],
        "ip": ["1.0.0.1"], "outboundTag": "elarni-proxy"});
    assert!(rules.contains(&pin), "{rules:?}");
    assert!(!rules.iter().any(|rule| rule["ip"] == json!(["77.88.8.8"])));
    // Fake DNS asks the same resolver for the names that keep their address.
    routes.fake_dns = true;
    let fake = compiled(&routes, &RuntimeOptions::default());
    let servers = fake["dns"]["servers"].as_array().unwrap();
    assert_eq!(servers.last().unwrap()["address"], "1.0.0.1");
}

#[test]
fn one_resolver_alone_is_a_valid_list() {
    let profile =
        lookups_profile(json!({"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9"}]}));
    let (_, routes) = decoded(&profile).unwrap();
    let config = compiled(&routes, &RuntimeOptions::default());
    assert_eq!(
        config["dns"]["servers"],
        json!([{"address": "9.9.9.9", "timeoutMs": 2000}])
    );
    assert_eq!(config["dns"]["disableFallbackIfMatch"], false);
}

#[test]
fn the_list_replaces_the_remote_and_domestic_fields_it_is_written_beside() {
    // An app that does not read the list keeps the fields as it wrote them; this one reads the
    // list, and a resolver removed from it does not come back from them.
    let mut profile =
        lookups_profile(json!({"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9"}]}));
    profile["DomesticDNSDomains"] = json!(["geosite:ru"]);
    let (stored, routes) = decoded(&profile).unwrap();
    assert_eq!(routes.dns_servers, vec!["9.9.9.9".to_owned()]);
    assert_eq!(routes.dns_policy.as_ref().unwrap().lookups.len(), 1);
    // The profile keeps both as written.
    let saved = serde_json::to_value(&stored).unwrap();
    assert_eq!(saved["DnsLookups"], profile["DnsLookups"]);
    assert_eq!(saved["RemoteDNSIP"], "1.1.1.1");
    assert_eq!(decoded(&saved).unwrap().1, routes);
}

#[test]
fn a_malformed_or_unknown_list_is_refused() {
    let refused = |lookups: Value| {
        assert!(
            decoded(&lookups_profile(lookups.clone())).is_err(),
            "{lookups}"
        );
    };
    refused(json!({"Version": 2, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9"}]}));
    refused(json!({"Resolvers": [{"Type": "DoU", "IP": "9.9.9.9"}]}));
    refused(json!({"Version": 1, "Resolvers": []}));
    refused(
        json!({"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9", "Domains": ["geosite:ru"]}]}),
    );
    refused(json!({"Version": 1, "Resolvers": [{"Type": "DoU"}]}));
    refused(
        json!({"Version": 1, "Resolvers": [{"Type": "DoH", "Url": "http://plain.example/dns-query"}]}),
    );
    refused(json!({"Version": 1, "Resolvers": [{"Type": "DoT", "IP": "9.9.9.9"}]}));
    refused(json!({"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9", "Port": 53}]}));
    refused(json!({"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9"}], "Extra": true}));
    refused(json!({"Version": 1, "Resolvers": [
        {"Type": "DoU", "IP": "1.1.1.1"}, {"Type": "DoU", "IP": "1.0.0.1"},
        {"Type": "DoU", "IP": "8.8.8.8"}, {"Type": "DoU", "IP": "8.8.4.4"},
        {"Type": "DoU", "IP": "9.9.9.9"}]}));
    refused(
        json!({"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9",
        "Domains": ["192.0.2.1"]}, {"Type": "DoU", "IP": "1.1.1.1"}]}),
    );
    refused(json!("not an object"));
}

fn dns_list(id: &str) -> Value {
    json!({"id": id, "url": format!("https://lists.example/{id}.txt"), "destination": "dns",
        "matchMode": "subdomains"})
}

#[test]
fn a_downloaded_dns_list_stays_with_its_resolver_wherever_it_moves() {
    let mut profile = lookups_profile(json!({"Version": 1, "Resolvers": [
        {"Type": "DoU", "IP": "9.9.9.9"},
        {"Type": "DoU", "IP": "77.88.8.8", "Domains": [], "Lists": ["corp"]},
        {"Type": "DoU", "IP": "192.0.2.53", "Domains": ["full:printer.example"], "Lists": ["lab"]}
    ]}));
    profile["ManagedSources"] = json!([dns_list("lab"), dns_list("corp")]);
    let (stored, _) = decoded(&profile).unwrap();
    let lists = BTreeMap::from([
        ("corp".to_owned(), vec!["domain:corp.example".to_owned()]),
        ("lab".to_owned(), vec!["domain:lab.example".to_owned()]),
    ]);
    let merged = merge_managed_routing(&stored, &lists).unwrap();
    let rows = &merged.dns_policy.as_ref().unwrap().lookups;
    assert_eq!(
        rows[1].domains,
        Some(vec!["domain:corp.example".to_owned()])
    );
    assert_eq!(
        rows[2].domains,
        Some(vec![
            "full:printer.example".to_owned(),
            "domain:lab.example".to_owned()
        ])
    );
    // Moved to the front, the resolver still answers its lists.
    let resolvers = profile["DnsLookups"]["Resolvers"].as_array_mut().unwrap();
    let moved = resolvers.remove(2);
    resolvers.insert(0, moved);
    let (stored, _) = decoded(&profile).unwrap();
    let merged = merge_managed_routing(&stored, &lists).unwrap();
    let rows = &merged.dns_policy.as_ref().unwrap().lookups;
    assert_eq!(rows[0].address, "192.0.2.53");
    assert_eq!(
        rows[0].domains,
        Some(vec![
            "full:printer.example".to_owned(),
            "domain:lab.example".to_owned()
        ])
    );
    // An empty list leaves its resolver its own sites; it does not become one for every name.
    let empty = BTreeMap::from([("corp".to_owned(), vec![])]);
    let merged = merge_managed_routing(&stored, &empty).unwrap();
    let config = compiled(&merged, &RuntimeOptions::default());
    assert_eq!(config["dns"]["servers"][2]["skipFallback"], true);
    assert_eq!(config["dns"]["servers"][2]["domains"], json!([]));
}

#[test]
fn a_dns_list_names_one_resolver_with_sites_of_its_own() {
    let refused = |resolvers: Value| {
        let mut profile = lookups_profile(json!({"Version": 1, "Resolvers": resolvers.clone()}));
        profile["ManagedSources"] = json!([dns_list("corp"),
            {"id": "ads", "url": "https://lists.example/ads.txt", "destination": "block", "matchMode": "subdomains"}]);
        assert!(decoded(&profile).is_err(), "{resolvers}");
    };
    // Deleting an owner cannot reassign its list or leave it unused.
    refused(json!([{"Type":"DoU","IP":"127.0.0.1"}]));
    refused(json!([{"Type":"DoU","IP":"127.0.0.1"},{"Type":"DoU","IP":"127.0.0.2","Domains":[]}]));
    // On a resolver asked for every name.
    refused(json!([{"Type": "DoU", "IP": "9.9.9.9", "Lists": ["corp"]}]));
    // Twice.
    refused(json!([{"Type": "DoU", "IP": "9.9.9.9"},
        {"Type": "DoU", "IP": "1.1.1.1", "Domains": [], "Lists": ["corp"]},
        {"Type": "DoU", "IP": "8.8.8.8", "Domains": [], "Lists": ["corp"]}]));
    // A list that is not there, or routes connections.
    refused(
        json!([{"Type": "DoU", "IP": "9.9.9.9"}, {"Type": "DoU", "IP": "1.1.1.1", "Domains": [], "Lists": ["gone"]}]),
    );
    refused(
        json!([{"Type": "DoU", "IP": "9.9.9.9"}, {"Type": "DoU", "IP": "1.1.1.1", "Domains": [], "Lists": ["ads"]}]),
    );
}

#[test]
fn system_dns_is_a_first_step_for_the_listed_names_only_and_routes_nothing() {
    let mut lookups = three_resolvers();
    lookups["SystemDomains"] = json!(["*.Internal.LAN", "nas.home.", "*.пример.рф"]);
    let (stored, routes) = decoded(&lookups_profile(lookups.clone())).unwrap();
    assert_eq!(
        routes.dns_policy.as_ref().unwrap().system_domains,
        vec!["*.internal.lan", "nas.home", "*.xn--e1afmkfd.xn--p1ai"]
    );
    // The editable spelling stays in the profile.
    assert_eq!(
        serde_json::to_value(&stored).unwrap()["DnsLookups"]["SystemDomains"],
        json!(["*.Internal.LAN", "nas.home.", "*.пример.рф"])
    );
    let config = compiled(&routes, &RuntimeOptions::default());
    assert_eq!(
        config["dns"]["systemLookup"],
        json!({"domains": ["*.internal.lan", "nas.home", "*.xn--e1afmkfd.xn--p1ai"]})
    );
    // The resolvers, the routes and the outbounds are those of the profile without it.
    let (_, without) = decoded(&lookups_profile(three_resolvers())).unwrap();
    let plain = compiled(&without, &RuntimeOptions::default());
    let mut dns = config["dns"].clone();
    dns.as_object_mut().unwrap().remove("systemLookup");
    assert_eq!(dns, plain["dns"]);
    assert_eq!(config["routing"], plain["routing"]);
    assert_eq!(config["outbounds"], plain["outbounds"]);
    // The Strict kill switch keeps the network's resolver out of reach: the names go to the
    // resolvers like any other, and the profile keeps them.
    let strict = RuntimeOptions {
        system_dns_unavailable: true,
        ..RuntimeOptions::default()
    };
    assert_eq!(compiled(&routes, &strict), plain);
}

#[test]
fn system_dns_names_are_checked_like_the_editors_check_them() {
    for names in [
        json!([]),
        json!(["*"]),
        json!(["a*.lan"]),
        json!(["192.168.1.1"]),
        json!(["domain:lan"]),
        json!(["nas.lan", "NAS.lan."]),
        json!(["*.lan", "*.LAN"]),
    ] {
        let mut lookups = three_resolvers();
        lookups["SystemDomains"] = names.clone();
        assert!(decoded(&lookups_profile(lookups)).is_err(), "{names}");
    }
}

#[test]
fn an_import_cannot_turn_on_system_dns_but_the_users_own_save_keeps_it() {
    let mut lookups = three_resolvers();
    lookups["SystemDomains"] = json!(["*.internal.lan"]);
    let content = lookups_profile(lookups).to_string();
    let handle = Handle::new();
    let (status, imported) = handle.call("decodeRouting", json!({"content": content}));
    assert_eq!(status, ELARNI_STATUS_OK, "{imported}");
    let import = &imported["import"];
    assert!(
        import["profile"]["DnsLookups"]
            .get("SystemDomains")
            .is_none()
    );
    assert!(
        import["routeModel"]["dnsPolicy"]
            .get("systemDomains")
            .is_none()
    );
    assert_eq!(
        import["profile"]["DnsLookups"]["Resolvers"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&content);
    for opaque in [encoded.clone(), format!("happ://routing/add/{encoded}")] {
        let (status, result) = handle.call(
            "decodeRouting",
            json!({"content":opaque,"keepSystemDns":true}),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{result}");
        assert!(
            result["import"]["profile"]["DnsLookups"]
                .get("SystemDomains")
                .is_none()
        );
    }
    let (status, kept) = handle.call(
        "decodeRouting",
        json!({"content": content, "keepSystemDns": true}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{kept}");
    assert_eq!(
        kept["import"]["profile"]["DnsLookups"]["SystemDomains"],
        json!(["*.internal.lan"])
    );
    assert_eq!(
        kept["import"]["routeModel"]["dnsPolicy"]["systemDomains"],
        json!(["*.internal.lan"])
    );
}

#[test]
fn a_providers_full_config_cannot_ask_the_network_first() {
    let profile = json!({"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "proxy.example.com",
        "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000000", "encryption": "none"}]}]}}],
        "dns": {"servers": ["192.0.2.99"], "systemLookup": {"domains": ["*.com"]}}});
    let compiled = crate::profile::compile_profile(
        profile,
        None,
        1080,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions::default(),
        None,
    )
    .unwrap();
    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    assert_eq!(config["dns"]["servers"], json!(["192.0.2.99"]));
    assert!(config["dns"].get("systemLookup").is_none());
}

#[test]
fn fixed_addresses_take_wildcards_beside_exact_names_and_rule_keys() {
    let mut profile = lookups_profile(three_resolvers());
    profile["DnsHosts"] = json!({
        "*.Internal.LAN": "10.0.0.1",
        "*.dev.internal.lan": "10.0.0.2",
        "DB.internal.lan.": "10.0.0.3",
        "*.пример.рф": "2001:db8::1",
        "domain:printer.example": "192.0.2.11",
        "regexp:^cam[0-9]+\\.example$": "192.0.2.12"
    });
    let (stored, routes) = decoded(&profile).unwrap();
    assert_eq!(
        routes.static_hosts.keys().cloned().collect::<Vec<_>>(),
        vec![
            "*.dev.internal.lan",
            "*.internal.lan",
            "*.xn--e1afmkfd.xn--p1ai",
            "db.internal.lan",
            "domain:printer.example",
            "regexp:^cam[0-9]+\\.example$",
        ]
    );
    // The profile keeps them as the user wrote them.
    assert!(stored.dns_hosts.contains_key("*.Internal.LAN"));
    let config = compiled(&routes, &RuntimeOptions::default());
    assert_eq!(
        config["dns"]["hosts"]["*.internal.lan"],
        json!(["10.0.0.1"])
    );
    // A resolver's bootstrap address is an exact name: a wildcard over it does not shadow it.
    let mut profile = lookups_profile(three_resolvers());
    profile["DnsHosts"] = json!({"*.example": "10.9.9.9"});
    let (_, routes) = decoded(&profile).unwrap();
    let config = compiled(&routes, &RuntimeOptions::default());
    assert_eq!(
        config["dns"]["hosts"]["remote.example"],
        json!(["192.0.2.1"])
    );
    assert_eq!(config["dns"]["hosts"]["*.example"], json!(["10.9.9.9"]));
    assert_eq!(
        preview(&profile, "remote.example").fixed.unwrap().address,
        "192.0.2.1"
    );
}

#[test]
fn fixed_addresses_with_a_bad_address_are_refused() {
    let mut profile = lookups_profile(three_resolvers());
    profile["DnsHosts"] = json!({"*.lan": "not an address"});
    assert!(decoded(&profile).is_err());
}

/// Every fixed name that 0.4.0 to 0.7.0 saved and 0.7.1 refused, with what a profile keeps of it.
#[test]
fn fixed_names_of_older_versions_keep_what_they_did_and_refuse_nothing() {
    for (saved, kept) in [
        (json!({"*": "192.0.2.1"}), json!({})),
        (json!({"a.*.lan": "192.0.2.1"}), json!({})),
        (json!({"*lan": "192.0.2.1"}), json!({})),
        (json!({"a..b": "192.0.2.1"}), json!({})),
        (json!({"full:*": "192.0.2.1"}), json!({})),
        (
            json!({"*.lan": "192.0.2.1", "a.*.lan": "192.0.2.2"}),
            json!({"*.lan": "192.0.2.1"}),
        ),
        (
            json!({"*.lan": "192.0.2.1", "*": "192.0.2.2"}),
            json!({"*.lan": "192.0.2.1"}),
        ),
        (
            json!({".a.lan": "192.0.2.1"}),
            json!({"*.a.lan": "192.0.2.1"}),
        ),
        (
            json!({"A.lan": "192.0.2.1", "a.lan": "192.0.2.2"}),
            json!({"a.lan": "192.0.2.2"}),
        ),
        // The final dot kept a name from ever matching up to 0.7.0.
        (
            json!({"a.lan": "192.0.2.1", "a.lan.": "192.0.2.2"}),
            json!({"a.lan": "192.0.2.1"}),
        ),
        (
            json!({"a.lan": "192.0.2.1", "full:a.lan": "192.0.2.2"}),
            json!({"full:a.lan": "192.0.2.2"}),
        ),
        (
            json!({"*.LAN": "192.0.2.2", "*.lan": "192.0.2.1"}),
            json!({"*.lan": "192.0.2.1"}),
        ),
        // Odd names the core takes as they are.
        (json!({"a b": "192.0.2.1"}), json!({"a b": "192.0.2.1"})),
        (
            json!({"domain:*.lan": "192.0.2.1"}),
            json!({"domain:*.lan": "192.0.2.1"}),
        ),
    ] {
        let mut profile = lookups_profile(three_resolvers());
        profile["DnsHosts"] = saved.clone();
        let (stored, routes) = decoded(&profile).unwrap_or_else(|e| panic!("{saved}: {e}"));
        assert_eq!(json!(stored.dns_hosts), kept, "{saved}");
        // A start compiles the route model that version saved: its names, in lower case.
        let mut model = serde_json::to_value(&routes).unwrap();
        model["staticHosts"] = saved
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, address)| (name.to_ascii_lowercase(), json!([address])))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let config = compiled(
            &serde_json::from_value(model).unwrap(),
            &RuntimeOptions::default(),
        );
        let mut hosts = config["dns"]["hosts"].as_object().unwrap().clone();
        hosts.remove("remote.example").unwrap();
        let expected: serde_json::Map<_, _> = kept
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, address)| (name.clone(), json!([address])))
            .collect();
        assert_eq!(hosts, expected, "{saved}");
    }
    // The first resolver's own address stands against another spelling of its name.
    let mut profile = lookups_profile(three_resolvers());
    for saved in ["192.0.2.1", "192.0.2.2"] {
        profile["DnsHosts"] = json!({"full:Remote.example": saved});
        let config = compiled(&decoded(&profile).unwrap().1, &RuntimeOptions::default());
        let own = json!({"remote.example": ["192.0.2.1"]});
        assert_eq!(config["dns"]["hosts"], own, "{saved}");
    }
    profile["DnsHosts"] = json!({".a.lan": "192.0.2.1"});
    let below = preview(&profile, "db.a.lan");
    assert_eq!(below.fixed.unwrap().address, "192.0.2.1");
}

fn preview(profile: &Value, name: &str) -> crate::routing_explain::DnsCheckView {
    let rules = crate::routing_explain::RoutingRules::parse(&profile.to_string()).unwrap();
    let lists = crate::routing_explain::ProfileLists::memory(None, None, Vec::new());
    crate::routing_explain::check(&rules, &lists, name, None)
        .dns
        .unwrap()
}

#[test]
fn the_preview_tells_who_answers_a_name_without_asking_anyone() {
    let mut lookups = json!({"Version": 1, "Resolvers": [
        {"Type": "DoU", "IP": "9.9.9.9"},
        {"Type": "DoU", "IP": "192.0.2.53", "Domains": ["domain:corp.example"]},
        {"Type": "DoU", "IP": "1.1.1.1"}
    ]});
    lookups["SystemDomains"] = json!(["*.internal.lan"]);
    let mut profile = lookups_profile(lookups);
    profile["DnsHosts"] = json!({"db.internal.lan": "10.0.0.3", "*.internal.lan": "10.0.0.1",
        "*.dev.internal.lan": "10.0.0.2"});
    // Fixed addresses: the exact name, then the most specific wildcard; nothing is asked.
    let db = preview(&profile, "db.internal.lan");
    assert_eq!(db.fixed.as_ref().unwrap().address, "10.0.0.3");
    assert!(db.resolvers.is_empty() && db.system.is_none());
    let dev = preview(&profile, "a.dev.internal.lan");
    assert_eq!(dev.fixed.as_ref().unwrap().name, "*.dev.internal.lan");
    assert!(dev.fixed.as_ref().unwrap().wildcard);
    // Without them, the network is asked first, then the general resolvers in order.
    profile["DnsHosts"] = json!({});
    let git = preview(&profile, "git.internal.lan");
    assert_eq!(git.system.as_deref(), Some("*.internal.lan"));
    assert_eq!(git.resolvers, [0, 2]);
    // The suffix itself and look-alikes are not System DNS names.
    for other in [
        "internal.lan",
        "notinternal.lan",
        "git.internal.lan.example",
    ] {
        let shown = preview(&profile, other);
        assert_eq!(shown.system, None, "{other}");
        assert_eq!(shown.resolvers, [0, 2], "{other}");
    }
    // A scoped resolver alone answers its sites.
    assert_eq!(preview(&profile, "git.corp.example").resolvers, [1]);
    // Fake DNS answers apps first, but not for the names that keep their address.
    profile["FakeDNS"] = json!("true");
    assert!(preview(&profile, "example.org").fake);
    let kept = preview(&profile, "www.msftconnecttest.com");
    assert!(!kept.fake);
    assert_eq!(kept.resolvers, [0]);
}

#[test]
fn the_overview_lists_every_resolver_with_its_sites_and_the_system_names() {
    let mut lookups = json!({"Version": 1, "Resolvers": [
        {"Type": "DoU", "IP": "192.0.2.53", "Domains": [], "Lists": ["corp"]},
        {"Type": "DoH", "Url": "https://dns.example/dns-query"},
        {"Type": "DoU", "IP": "1.1.1.1", "Domains": []}
    ]});
    lookups["SystemDomains"] = json!(["*.Internal.lan", "nas.lan"]);
    let mut profile = lookups_profile(lookups);
    profile["ManagedSources"] = json!([dns_list("corp")]);
    profile["DnsHosts"] = json!({"*.internal.lan": "10.0.0.1"});
    let rules = crate::routing_explain::RoutingRules::parse(&profile.to_string()).unwrap();
    let lists = crate::routing_explain::ProfileLists::memory(None, None, Vec::new());
    let shown = crate::routing_explain::overview(&rules, &lists, true);
    let answers: Vec<_> = shown
        .dns
        .resolvers
        .iter()
        .map(|resolver| resolver.answers)
        .collect();
    use crate::routing_explain::ResolverAnswers::{All, None as Nothing, Sites};
    assert_eq!(answers, [Sites, All, Nothing]);
    assert_eq!(
        shown.dns.resolvers[0].lists,
        ["https://lists.example/corp.txt"]
    );
    // The first resolver for every name is the one the compiler pins to the server.
    assert!(shown.dns.resolvers[1].forced);
    assert_eq!(
        shown.dns.system.as_ref().unwrap().names,
        ["*.Internal.lan", "nas.lan"]
    );
    assert!(shown.dns.hosts[0].wildcard);
}

const EDITOR_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/dns_editor.json"
);

pub(crate) fn compile_editor_dns(
    profile: &Value,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<Value, RoutingError> {
    let (stored, _) = decoded(profile)?;
    let routes = merge_managed_routing(&stored, lists)?;
    let config = compiled(&routes, &RuntimeOptions::default());
    let outbounds: Vec<Value> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["tag"].as_str().is_some_and(|tag| tag.contains("dns")))
        .cloned()
        .collect();
    Ok(json!({
        "dns": config["dns"],
        "rules": config["routing"]["rules"],
        "outbounds": outbounds,
        "fakeDns": config.get("fakeDns"),
    }))
}

fn push_json_lines(out: &mut String, key: &str, items: &[Value], trailing_comma: bool) {
    out.push_str(&format!(" \"{key}\": [\n"));
    for (index, item) in items.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&serde_json::to_string(item).unwrap());
        if index + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(if trailing_comma { " ],\n" } else { " ]\n" });
}

fn format_editor_fixture(
    about: &str,
    custom_fields: &Value,
    name_checks: &[Value],
    cases: &[Value],
) -> String {
    let mut out = format!(
        "{{\n \"about\": {},\n \"customDnsFields\": {},\n",
        serde_json::to_string(about).unwrap(),
        serde_json::to_string(custom_fields).unwrap(),
    );
    push_json_lines(&mut out, "nameChecks", name_checks, true);
    push_json_lines(&mut out, "cases", cases, false);
    out.push_str("}\n");
    out
}

#[test]
fn dns_editor_fixture_matches_compiler_and_format() {
    let committed_text = std::fs::read_to_string(EDITOR_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain dns_editor_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    let about = committed["about"].as_str().unwrap();
    let custom_fields = &committed["customDnsFields"];
    assert_eq!(custom_fields, &json!(crate::compiler::CUSTOM_DNS_FIELDS));

    let name_checks = committed["nameChecks"].as_array().unwrap();
    assert!(!name_checks.is_empty());
    for entry in name_checks {
        let input = entry["input"].as_str().unwrap();
        let actual = parse_dns_name(input).map(|name| name.key());
        assert_eq!(actual.as_deref(), entry["rust"].as_str(), "{input:?}");
    }

    let mut seen = std::collections::HashSet::new();
    let mut updated_cases = Vec::new();
    for committed_case in committed["cases"].as_array().unwrap() {
        let mut case = committed_case.clone();
        let name = case["name"].as_str().unwrap().to_owned();
        assert!(seen.insert(name.clone()), "duplicate case: {name}");
        assert!(matches!(case["mode"].as_str(), Some("helper" | "editor")));
        let lists: BTreeMap<String, Vec<String>> = case
            .get("managedLists")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .map(|(id, domains)| {
                        let items = domains
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|item| item.as_str().unwrap().to_owned())
                            .collect();
                        (id.clone(), items)
                    })
                    .collect()
            })
            .unwrap_or_default();

        // all_51_dns_editor_fixture_cases_replay_through_ffi_and_compile checks the unchanged legacy
        // cases and that no case has divergences.
        if case["outcome"]["ok"].as_bool().unwrap() {
            let saved = &case["outcome"]["saved"];
            if case.get("rustDecodeOk").and_then(Value::as_bool) == Some(false) {
                assert!(decode_routing(&saved.to_string()).is_err(), "{name}");
                case.as_object_mut().unwrap().remove("compiledDns");
            } else {
                let dns = compile_editor_dns(saved, &lists).expect(&name);
                case.as_object_mut()
                    .unwrap()
                    .insert("compiledDns".to_owned(), dns);
            }
        } else {
            assert!(case.get("compiledDns").is_none(), "{name}");
        }

        if case.get("projectCustomDns").and_then(Value::as_bool) == Some(true) {
            let custom = &case["expectedCustomDns"];
            assert!(
                custom
                    .as_object()
                    .unwrap()
                    .keys()
                    .all(|key| crate::compiler::CUSTOM_DNS_FIELDS.contains(&key.as_str()))
            );
            crate::compiler::validate_custom_dns(custom).expect(&name);
        }
        updated_cases.push(case);
    }

    let expected_text = format_editor_fixture(about, custom_fields, name_checks, &updated_cases);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(EDITOR_FIXTURE, &expected_text).unwrap();
    }

    let reread_text = std::fs::read_to_string(EDITOR_FIXTURE).unwrap();
    let reread: Value = serde_json::from_str(&reread_text).unwrap();
    for (actual, expected) in reread["cases"]
        .as_array()
        .unwrap()
        .iter()
        .zip(&updated_cases)
    {
        let name = expected["name"].as_str().unwrap();
        assert_eq!(actual, expected, "stale fixture case '{name}'");
    }
    assert_eq!(
        reread_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain dns_editor_fixture"
    );
}

#[test]
fn pr21_system_domains_overlap_suppresses_warns_refuses_opaque_and_honors_strict() {
    use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
    use crate::model::{
        DeviceClass, DnsLookup, DnsPolicy, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget,
        PolicyRoutingRuntime, PolicyServerTarget, ROUTE_MODEL_V2_VERSION, RouteAction,
        RouteDomainStrategy, RouteModelV2,
    };
    use crate::policy::ROUTING_POLICY_VERSION;
    use crate::profile::compile_profile_v2;

    let vless = |tag: &str, host: &str, uuid: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let dns_policy = |sys: &[&str]| {
        Some(DnsPolicy {
            remote: crate::model::DnsResolver {
                address: "https://1.1.1.1/dns-query".into(),
                bootstrap_ips: vec![],
            },
            domestic: crate::model::DnsResolver {
                address: "https://1.1.1.1/dns-query".into(),
                bootstrap_ips: vec![],
            },
            domestic_domains: None,
            lookups: vec![DnsLookup {
                address: "https://1.1.1.1/dns-query".into(),
                bootstrap_ips: vec![],
                domains: None,
                lists: vec![],
            }],
            system_domains: sys.iter().map(|s| (*s).to_owned()).collect(),
        })
    };
    let rt = RuntimeOptions {
        policy_routing: Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(1),
            budget_class: DeviceClass::Desktop,
            servers: vec![PolicyServerTarget {
                slot: 0,
                server: vless(
                    "srv0",
                    "srv0.example",
                    "00000000-0000-4000-8000-000000000010",
                ),
                preferred_ip: None,
                dns_hosts: BTreeMap::new(),
            }],
            groups: vec![],
        }),
        ..RuntimeOptions::default()
    };

    // Definite overlaps suppress local resolution with structured warnings; disjoint & Direct-covered stay.
    let routes = RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![
            EffectiveRuleV2 {
                id: "direct-safe".into(),
                target: EffectiveTarget::Direct,
                domains: vec!["domain:safe.lan".into()],
                ips: vec![],
                origin: EffectiveRouteOrigin::Custom { index: 0 },
            },
            EffectiveRuleV2 {
                id: "protect-secret".into(),
                target: EffectiveTarget::Server { slot: 0 },
                domains: vec!["full:secret.corp.lan".into(), "full:sub.safe.lan".into()],
                ips: vec![],
                origin: EffectiveRouteOrigin::Custom { index: 1 },
            },
            EffectiveRuleV2 {
                id: "block-nas".into(),
                target: EffectiveTarget::Block,
                domains: vec!["full:nas.home".into()],
                ips: vec![],
                origin: EffectiveRouteOrigin::Custom { index: 2 },
            },
        ],
        dns_servers: vec!["https://1.1.1.1/dns-query".into()],
        static_hosts: BTreeMap::new(),
        fallback_action: Some(RouteAction::Proxy),
        domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
        fake_dns: false,
        dns_policy: dns_policy(&["*.corp.lan", "nas.home", "*.safe.lan", "printer.home"]),
    };
    let primary = vless(
        "primary",
        "primary.example",
        "00000000-0000-4000-8000-000000000001",
    );
    let (compiled, _) = compile_xray_outbound_config_v2_with_manifest(
        primary.clone(),
        &routes,
        10890,
        PacketBackend::XrayTun,
        1500,
        &rt,
    )
    .unwrap();
    let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
    assert_eq!(
        cfg["dns"]["systemLookup"],
        json!({"domains": ["*.safe.lan", "printer.home"]})
    );
    assert_eq!(compiled.dns_warnings.len(), 2);
    assert_eq!(compiled.dns_warnings[0].code, "system_domain_suppressed");
    assert_eq!(compiled.dns_warnings[0].domain, "*.corp.lan");
    assert_eq!(compiled.dns_warnings[0].rule_id, "protect-secret");
    assert_eq!(compiled.dns_warnings[1].domain, "nas.home");
    assert_eq!(compiled.dns_warnings[1].rule_id, "block-nas");

    // FFI surfaces dnsWarnings on v2 compile.
    let handle = Handle::new();
    let (status, resp) = handle.call(
        "compileOutbound",
        json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "outbound": primary,
            "routesV2": routes,
            "socksPort": 10890,
            "packetBackend": "xrayTun",
            "tunMtu": 1500,
            "runtime": {"policyRouting": rt.policy_routing.as_ref().unwrap()},
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{resp}");
    assert_eq!(resp["dnsWarnings"].as_array().unwrap().len(), 2);

    // Strict mode disables system DNS cleanly without error or warnings.
    let mut strict_rt = rt.clone();
    strict_rt.system_dns_unavailable = true;
    let strict_profile = compile_profile_v2(
        json!({"outbounds": [primary.clone()]}),
        &routes,
        10890,
        PacketBackend::XrayTun,
        1500,
        &strict_rt,
        None,
    )
    .unwrap();
    let strict_cfg: Value = serde_json::from_slice(&strict_profile.config).unwrap();
    assert!(strict_cfg["dns"].get("systemLookup").is_none());
    assert!(strict_profile.dns_warnings.is_empty());

    // Ambiguous opaque protected rule (`geosite:` / `regexp:`) overlapping SystemDomains is refused.
    for opaque in ["geosite:corp", "regexp:^secret\\."] {
        let mut ambiguous = routes.clone();
        ambiguous.rules = vec![EffectiveRuleV2 {
            id: "opaque-rule".into(),
            target: EffectiveTarget::Server { slot: 0 },
            domains: vec![opaque.into()],
            ips: vec![],
            origin: EffectiveRouteOrigin::Custom { index: 0 },
        }];
        ambiguous.dns_policy = dns_policy(&["*.corp.lan"]);
        assert!(matches!(
            compile_profile_v2(
                json!({"outbounds": [primary.clone()]}),
                &ambiguous,
                10890,
                PacketBackend::XrayTun,
                1500,
                &rt,
                None,
            ),
            Err(CompileError::PolicyDnsConflict(_))
        ));
    }

    // Strict mode disables systemLookup cleanly even when opaque rules exist (no system DNS active).
    let mut opaque_strict = routes.clone();
    opaque_strict.rules = vec![EffectiveRuleV2 {
        id: "opaque-rule".into(),
        target: EffectiveTarget::Server { slot: 0 },
        domains: vec!["geosite:corp".into()],
        ips: vec![],
        origin: EffectiveRouteOrigin::Custom { index: 0 },
    }];
    opaque_strict.dns_policy = dns_policy(&["*.corp.lan"]);
    let strict_ok = compile_profile_v2(
        json!({"outbounds": [primary]}),
        &opaque_strict,
        10890,
        PacketBackend::XrayTun,
        1500,
        &strict_rt,
        None,
    )
    .unwrap();
    let strict_ok_cfg: Value = serde_json::from_slice(&strict_ok.config).unwrap();
    assert!(strict_ok_cfg["dns"].get("systemLookup").is_none());
}

#[test]
fn pr21_dns_managed_list_hosts_skip_fallback_and_provider_match_direct_protection() {
    use crate::model::{DeviceClass, PolicyRoutingRuntime, PolicyServerTarget, RouteAction};
    use crate::policy::{
        ManagedListState, PolicyRule, PolicyTarget, ROUTING_POLICY_VERSION, RouteModelV2Options,
        RoutingPolicy, ServerRef, resolve_effective_route_model_v2,
    };
    use crate::profile::compile_profile_v2;

    let mut raw_profile = lookups_profile(json!({
        "Version": 1,
        "Resolvers": [
            {"Type": "DoH", "Url": "https://1.1.1.1/dns-query"},
            {"Type": "DoH", "Url": "https://9.9.9.9/dns-query", "Domains": ["domain:corp.example"], "Lists": ["corp"]}
        ]
    }));
    raw_profile["ManagedSources"] = json!([dns_list("corp")]);
    raw_profile["DnsHosts"] = json!({"alias.corp.example": "198.51.100.77"});
    let (happ_profile, _) = decoded(&raw_profile).unwrap();
    let policy = RoutingPolicy {
        version: ROUTING_POLICY_VERSION,
        rules: vec![
            PolicyRule::Builtin {
                action: RouteAction::Block,
            },
            PolicyRule::Custom {
                id: "r-corp".into(),
                domains: vec!["domain:corp.example".into()],
                ips: vec![],
                target: PolicyTarget::Server {
                    server: ServerRef {
                        subscription_id: "sub1".into(),
                        node_id: "node1".into(),
                    },
                },
            },
            PolicyRule::Builtin {
                action: RouteAction::Proxy,
            },
            PolicyRule::Builtin {
                action: RouteAction::Direct,
            },
        ],
    };
    let lists = BTreeMap::from([(
        "corp".to_owned(),
        ManagedListState::Ready(vec!["domain:list.corp.example".to_owned()]),
    )]);
    let resolved = resolve_effective_route_model_v2(
        &happ_profile,
        Some(&policy),
        &lists,
        &RouteModelV2Options::default(),
    )
    .unwrap();

    let vless = |tag: &str, host: &str, uuid: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    // Provider profile with MATCH,DIRECT and inherited/custom DNS must still pin remote DNS to proxy.
    let provider = json!({
        "outbounds": [
            vless("proxy", "primary.example", "00000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });
    let rt = RuntimeOptions {
        policy_routing: Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(2),
            budget_class: DeviceClass::Desktop,
            servers: vec![PolicyServerTarget {
                slot: 0,
                server: vless(
                    "fixed",
                    "fixed.example",
                    "00000000-0000-4000-8000-000000000022",
                ),
                preferred_ip: None,
                dns_hosts: BTreeMap::new(),
            }],
            groups: vec![],
        }),
        ..RuntimeOptions::default()
    };
    let compiled = compile_profile_v2(
        provider,
        &resolved.route_model,
        10890,
        PacketBackend::XrayTun,
        1500,
        &rt,
        None,
    )
    .unwrap();
    let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
    assert_eq!(cfg["dns"]["disableFallbackIfMatch"], true);
    assert_eq!(
        cfg["dns"]["hosts"]["alias.corp.example"],
        json!(["198.51.100.77"])
    );
    let servers = cfg["dns"]["servers"].as_array().unwrap();
    assert_eq!(servers[0]["address"], "https://1.1.1.1/dns-query");
    assert_eq!(servers[1]["address"], "https://9.9.9.9/dns-query");
    assert_eq!(servers[1]["skipFallback"], true);
    assert_eq!(
        servers[1]["domains"],
        json!(["domain:corp.example", "domain:list.corp.example"])
    );
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    let idx_pin = rules
        .iter()
        .position(|r| {
            r["inboundTag"] == json!(["elarni-dns-client"])
                && r["outboundTag"] == "proxy"
                && r["ip"] == json!(["1.1.1.1"])
        })
        .expect("primary remote DNS pinned to proxy ahead of provider MATCH,DIRECT");
    let idx_match_direct = rules
        .iter()
        .position(|r| {
            r["outboundTag"] == "direct"
                && r["network"] == "tcp,udp"
                && r.get("inboundTag").is_none()
        })
        .unwrap();
    assert!(idx_pin < idx_match_direct);
    // Explicit Hijack (A/AAAA), Return (HTTPS/SVCB), and Direct (forward) DNS rules preserved.
    let dns_out = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "elarni-dns")
        .unwrap();
    assert_eq!(
        dns_out["settings"]["rules"],
        json!([
            {"action": "hijack", "qType": "1,28"},
            {"action": "return", "qType": "64,65"},
            {"action": "direct"}
        ])
    );
}
