//! Compiled configs that Vendor/libXray/share/compiled_routing_test.go loads into
//! Xray's router, so routing changes here are checked against the real matcher.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::compiler::{
    PerAppSystem, apply_per_app_routing_on, compile_xray_outbound_config_with_options,
};
use crate::model::{PacketBackend, PerAppMode, PreferredIp, RouteModel, RuntimeOptions};
use crate::profile::{
    compile_profile, prepare_config, prepare_config_with_failover, profile_endpoints,
};
use crate::test_support::assert_golden;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../Vendor/libXray/share/testdata/compiled_routing.json"
);

fn compiled_fixtures() -> Value {
    let client = |tag: &str| {
        json!({"tag": tag, "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 1,
            "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}})
    };
    // Every hostname the router resolves is in dns.hosts, so the tests stay offline. The
    // DNS policy loads the remote resolver's timeout and its route into the real core.
    let routes: RouteModel = serde_json::from_value(json!({
        "rules": [
            {"action": "block", "domains": ["full:blocked.test"], "ips": []},
            {"action": "direct", "domains": [], "ips": ["198.51.100.0/24"]},
            // After the IP rule whose range its address is in: with "resolve if no rule
            // matches" the name's own rule still decides.
            {"action": "proxy", "domains": ["full:named-in-range.test"], "ips": []}],
        "dnsServers": ["192.0.2.53"],
        "dnsPolicy": {"remote": {"address": "192.0.2.53"}, "domestic": {"address": "192.0.2.54"}},
        "staticHosts": {"direct-range.test": ["198.51.100.7"], "outside.test": ["203.0.113.9"],
            "named-in-range.test": ["198.51.100.8"]},
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch"}))
    .unwrap();
    let (outbound, _) = compile_xray_outbound_config_with_options(
        client("node"),
        &routes,
        10890,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions::default(),
    )
    .unwrap();
    // App proxy traffic re-enters the provider policy through a loopback.
    let overlay: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "block", "domains": ["full:blocked.test"], "ips": []}],
        "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch"}))
    .unwrap();
    let profile = compile_profile(
        json!({
            "outbounds": [client("proxy"),
                {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
            "dns": {"servers": ["192.0.2.53"], "hosts": {"loopback-range.test": "127.0.0.1",
                "named-loopback.test": "127.0.0.1"}},
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
                {"type": "field", "ip": ["127.0.0.0/8"], "outboundTag": "direct"},
                {"type": "field", "domain": ["full:named-loopback.test"], "outboundTag": "proxy"}]}}),
        Some(&overlay),
        10890,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions::default(),
        None,
    )
    .unwrap();
    // Proxy mode with automatic IP preference dials direct names AsIs; the
    // DnsHosts pin is the only address the pinned name has.
    let pinned: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "direct", "domains": ["full:pinned-direct.test"], "ips": []}],
        "dnsServers": ["192.0.2.53"],
        "staticHosts": {"pinned-direct.test": ["127.0.0.1"]},
        "fallbackAction": "proxy"}))
    .unwrap();
    let (automatic_ip, _) = compile_xray_outbound_config_with_options(
        client("node"),
        &pinned,
        10890,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions {
            preferred_ip: PreferredIp::Automatic,
            ..RuntimeOptions::default()
        },
    )
    .unwrap();
    // The TUN backend (Android, Windows, Linux) with the same direct rule for 198.51.100.0/24,
    // which holds the TUN's own addresses; in proxy-only per-app mode unlisted apps go direct.
    let tun = |runtime: &RuntimeOptions| {
        let (config, _) = compile_xray_outbound_config_with_options(
            client("node"),
            &routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            runtime,
        )
        .unwrap();
        serde_json::from_slice::<Value>(&config).unwrap()
    };
    let tun_profile = compile_profile(
        json!({
            "outbounds": [client("proxy"), {"tag": "direct", "protocol": "freedom"}],
            "dns": {"servers": ["192.0.2.53"]},
            "routing": {"rules": [
                {"type": "field", "ip": ["198.51.100.0/24"], "outboundTag": "direct"}]}}),
        None,
        10890,
        PacketBackend::XrayTun,
        1500,
        &RuntimeOptions::default(),
        None,
    )
    .unwrap();
    // Per-app routing with several targets: neighbouring rules share a router rule only when
    // they have one target, and a "children:" rule adds one more after them.
    let per_app = compile_profile(
        // The provider's rule carries a name the per-app rules use.
        json!({"outbounds": [client("proxy"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "routing": {"rules": [{"type": "field", "domain": ["full:tagged.test"],
                "outboundTag": "direct", "ruleTag": "elarni-per-app-listed-0"}]}}),
        None,
        10890,
        PacketBackend::XrayTun,
        1500,
        &serde_json::from_value::<RuntimeOptions>(json!({
            "perAppMode": "proxyOnly",
            "perAppProcesses": ["/opt/listed", "/opt/blocked", "children:/opt/direct"],
            "perAppTargets": [{"process": "/opt/blocked", "target": "block"},
                {"process": "children:/opt/direct", "target": "direct"}]}))
        .unwrap(),
        None,
    )
    .unwrap();
    // FakeDNS answers every name but the ones whose address is the point.
    let fake_dns: RouteModel = serde_json::from_value(json!({
        "rules": [], "dnsServers": ["192.0.2.53"], "fakeDns": true, "fallbackAction": "proxy"}))
    .unwrap();
    let (fake_dns, _) = compile_xray_outbound_config_with_options(
        client("node"),
        &fake_dns,
        10890,
        PacketBackend::XrayTun,
        1500,
        &RuntimeOptions::default(),
    )
    .unwrap();
    // Per-app changes while the desktop TUN runs, one after another, each prepared as the app
    // prepares a reload (desktop_proxy_catalog.dart _prepareConfig): every server name resolves to
    // the loopback. libXray's xray/reload_test.go checks that the running core takes each change
    // without a restart.
    let server = |host: &str| {
        json!({"outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"address": host,
            "port": 443, "id": "00000000-0000-4000-8000-000000000002", "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls"}}]})
    };
    let per_app_change = |processes: &[&str], targets: Value| {
        let runtime: RuntimeOptions = serde_json::from_value(json!({"perAppMode": "bypass",
            "perAppProcesses": processes, "perAppTargets": targets}))
        .unwrap();
        let (config, _) = compile_xray_outbound_config_with_options(
            client("node"),
            &routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &runtime,
        )
        .unwrap();
        let config: Value = serde_json::from_slice(&config).unwrap();
        let resolved: BTreeMap<String, String> = profile_endpoints(&config)
            .unwrap()
            .into_iter()
            .filter(|endpoint| endpoint.physical)
            .map(|endpoint| (endpoint.address_path, "127.0.0.1".to_owned()))
            .collect();
        prepare_config(config, &resolved, &BTreeSet::new(), true, &BTreeSet::new()).unwrap()
    };
    let app = |process: &str, host: &str| json!({"process": process, "target": "server", "server": server(host)});
    let proxy = |port: u16| json!({"process": "curl", "target": "proxy", "proxy": format!("socks://127.0.0.1:{port}")});
    let listed = ["telegram", "steam", "/opt/x", "curl"];
    let children = ["telegram", "steam", "children:/opt/x", "curl"];
    let per_app_changes = [
        per_app_change(
            &listed,
            json!([
                app("telegram", "a.test"),
                app("steam", "b.test"),
                app("/opt/x", "c.test"),
                proxy(1088)
            ]),
        ),
        // An app loses its server.
        per_app_change(
            &listed,
            json!([app("steam", "b.test"), app("/opt/x", "c.test"), proxy(1088)]),
        ),
        // "Include programs it starts": the editor moves the rule's target to the end.
        per_app_change(
            &children,
            json!([
                app("steam", "b.test"),
                proxy(1088),
                app("children:/opt/x", "c.test")
            ]),
        ),
        // A local proxy on another port.
        per_app_change(
            &children,
            json!([
                app("steam", "b.test"),
                proxy(1089),
                app("children:/opt/x", "c.test")
            ]),
        ),
        // An app gets its server back, at the head of the targets.
        per_app_change(
            &children,
            json!([
                app("telegram", "a.test"),
                app("steam", "b.test"),
                proxy(1089),
                app("children:/opt/x", "c.test")
            ]),
        ),
    ];
    // Per-app rules as Android gets them, whichever system this runs on.
    let android = |mode: &str| {
        let mut config = tun(&RuntimeOptions::default());
        let own_subnets = config["routing"]["rules"].as_array_mut().unwrap().remove(0);
        let runtime = serde_json::from_value(json!({"perAppMode": mode,
            "perAppProcesses": ["10123"], "privateDnsHost": "dot.example"}))
        .unwrap();
        apply_per_app_routing_on(&mut config, &runtime, "elarni-", PerAppSystem::Android).unwrap();
        let rules = config["routing"]["rules"].as_array_mut().unwrap();
        rules.insert(0, own_subnets);
        config
    };
    let mut fixtures = json!({
        "rule-sets": rule_sets_fixture(),
        "reserve-missing-anchor": reserve_missing_anchor_fixture(),
        "fake-dns": serde_json::from_slice::<Value>(&fake_dns).unwrap(),
        "tun": tun(&RuntimeOptions::default()),
        "tun-per-app": tun(&RuntimeOptions {
            per_app_mode: PerAppMode::ProxyOnly,
            per_app_processes: vec!["com.example.listed".into()],
            ..RuntimeOptions::default()
        }),
        "android-bypass": android("bypass"),
        "android-only-listed": android("proxyOnly"),
        "tun-profile": serde_json::from_slice::<Value>(&tun_profile.config).unwrap(),
        "outbound": serde_json::from_slice::<Value>(&outbound).unwrap(),
        "profile": serde_json::from_slice::<Value>(&profile.config).unwrap(),
        "automatic-ip": serde_json::from_slice::<Value>(&automatic_ip).unwrap(),
        "per-app": serde_json::from_slice::<Value>(&per_app.config).unwrap(),
        "policy-fakedns-inherited-dual-stack": policy_fakedns_inherited_dual_stack_fixture(),
        "policy-dns-pin-variants": policy_dns_pin_variants_fixture(),
        "doh-spellings": doh_spellings_fixture(),
        "policy-explain-parity": policy_explain_parity_fixture(),
    });
    for (index, config) in per_app_changes.into_iter().enumerate() {
        fixtures[format!("per-app-change-{index}")] = config;
    }
    fixtures
}

/// Servers that stand behind the selected one under rules of their own: the tunnel with its
/// rule sets, and the tunnel each server's own start compiles, every config prepared as the app
/// prepares a start. libXray's xray/rule_sets_compiled_test.go starts the tunnel in the real
/// core and asks it, on each server, what it asks that server's own tunnel.
fn rule_sets_fixture() -> Value {
    let server = |host: &str| {
        json!({"tag": "proxy", "protocol": "vless", "settings": {"address": host, "port": 443,
            "id": "00000000-0000-4000-8000-000000000003", "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls"}})
    };
    // Every name the router is asked about is in the hosts of every DNS here, so no question
    // leaves the host; what the hosts say of a name differs from one DNS to another.
    let names = [
        "blocked.test",
        "other-blocked.test",
        "direct-range.test",
        "outside.test",
        "named-in-range.test",
        "moves.test",
    ];
    let hosts = |moves: &str| {
        json!({"blocked.test": ["192.0.2.1"], "other-blocked.test": ["192.0.2.2"],
            "direct-range.test": ["198.51.100.7"], "outside.test": ["203.0.113.9"],
            "named-in-range.test": ["198.51.100.8"], "moves.test": [moves]})
    };
    // The selected server's routing profile, and another one: other rules, other resolvers,
    // and another address for a name.
    let own = json!({
        "rules": [
            {"action": "block", "domains": ["full:blocked.test"], "ips": []},
            {"action": "direct", "domains": [], "ips": ["198.51.100.0/24"]},
            {"action": "proxy", "domains": ["full:named-in-range.test"], "ips": []}],
        "dnsServers": ["192.0.2.53"],
        "dnsPolicy": {"remote": {"address": "192.0.2.53"}, "domestic": {"address": "192.0.2.54"}},
        "staticHosts": hosts("198.51.100.50"),
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch"});
    let other = json!({
        "rules": [
            {"action": "block", "domains": ["full:other-blocked.test"], "ips": []},
            {"action": "direct", "domains": [], "ips": ["203.0.113.0/24"]}],
        "dnsServers": ["192.0.2.63"],
        "dnsPolicy": {"remote": {"address": "192.0.2.63"}, "domestic": {"address": "192.0.2.64"}},
        "staticHosts": hosts("192.0.2.50"),
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch"});
    // A provider's profile with rules and an outbound of its own, under a third routing
    // profile: what that one sends to the server re-enters the provider's rules.
    let provider = json!({
        "outbounds": [server("provider.rules.test"),
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "domain": ["full:outside.test"], "outboundTag": "direct"},
            {"type": "field", "ip": ["192.0.2.0/24"], "outboundTag": "direct"}]}});
    let third = json!({
        "rules": [{"action": "block", "domains": ["full:blocked.test"], "ips": []}],
        "dnsServers": ["192.0.2.73"],
        "dnsPolicy": {"remote": {"address": "192.0.2.73"}, "domestic": {"address": "192.0.2.74"}},
        "staticHosts": hosts("198.51.100.50"),
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch"});
    let profile = |host: &str| json!({"outbounds": [server(host)]});
    // The selected server first; each with the routing profile its own start is under.
    let members = [
        (profile("selected.rules.test"), Some(&own)),
        (profile("same.rules.test"), Some(&own)),
        (profile("other.rules.test"), Some(&other)),
        (profile("other-too.rules.test"), Some(&other)),
        (provider, Some(&third)),
    ];
    let compile = |profile: &Value, routes: Option<&Value>, runtime: Value| {
        let routes: Option<RouteModel> =
            routes.map(|routes| serde_json::from_value(routes.clone()).unwrap());
        let compiled = compile_profile(
            profile.clone(),
            routes.as_ref(),
            10890,
            PacketBackend::XrayTun,
            1500,
            &serde_json::from_value::<RuntimeOptions>(runtime).unwrap(),
            None,
        )
        .unwrap();
        // As the app prepares a start: every server name resolves to the loopback.
        let config: Value = serde_json::from_slice(&compiled.config).unwrap();
        let resolved: BTreeMap<String, String> = compiled
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.physical)
            .map(|endpoint| (endpoint.address_path.clone(), "127.0.0.1".to_owned()))
            .collect();
        let prepared =
            prepare_config(config, &resolved, &BTreeSet::new(), true, &BTreeSet::new()).unwrap();
        (prepared, compiled.failover, compiled.left_out)
    };
    let candidates: Vec<Value> = members[1..]
        .iter()
        .map(|(profile, routes)| json!({"server": profile, "routes": routes}))
        .collect();
    let (combined, failover, left_out) = compile(
        &members[0].0,
        members[0].1,
        json!({"failoverCandidates": candidates}),
    );
    assert!(left_out.is_empty(), "{left_out:?}");
    let failover = serde_json::to_value(failover.unwrap()).unwrap();
    // A server under the tunnel's own rules, two that share a rule set, one with its own.
    let sets: Vec<&Value> = failover["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| &member["set"])
        .collect();
    assert_eq!(
        sets,
        [
            &Value::Null,
            &Value::Null,
            &json!("elarni-rules-1"),
            &json!("elarni-rules-1"),
            &json!("elarni-rules-2")
        ]
    );
    let alone: Vec<Value> = members
        .iter()
        .map(|(profile, routes)| compile(profile, *routes, json!({})).0)
        .collect();
    json!({
        "combined": combined,
        "failover": failover,
        "alone": alone,
        "names": names,
        "addresses": ["198.51.100.20", "203.0.113.10", "192.0.2.99", "192.0.2.53", "192.0.2.63",
            "10.0.0.5", "127.0.0.1"],
    })
}

/// A provider's reserve group (anchor A, primary B, reserve R) that starts while the names of A
/// and B have no address, prepared as the app prepares it with its failover balancer. libXray's
/// xray/reserve_prepared_test.go loads it into the real core and moves the selector to R.
fn reserve_missing_anchor_fixture() -> Value {
    let server = |host: &str| {
        json!({"outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"address": host,
            "port": 443, "id": "00000000-0000-4000-8000-000000000004", "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls"}}]})
    };
    let routes: RouteModel = serde_json::from_value(json!({
        "rules": [], "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy"}))
    .unwrap();
    let candidates: Vec<Value> = ["b.reserve.test", "r.reserve.test"]
        .iter()
        .map(|host| json!({"server": server(host), "sameRoutes": true}))
        .collect();
    let compiled = compile_profile(
        server("a.reserve.test"),
        Some(&routes),
        10890,
        PacketBackend::XrayTun,
        1500,
        &serde_json::from_value::<RuntimeOptions>(json!({"failoverCandidates": candidates}))
            .unwrap(),
        None,
    )
    .unwrap();
    assert!(compiled.left_out.is_empty(), "{:?}", compiled.left_out);
    let failover = compiled.failover.unwrap();
    let members: BTreeSet<String> = failover
        .members
        .iter()
        .map(|member| member.tag.clone())
        .collect();
    assert_eq!(members.len(), 3);
    let (missing, resolved): (Vec<_>, Vec<_>) = compiled
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.physical)
        .partition(|endpoint| endpoint.host != "r.reserve.test");
    let prepared = prepare_config_with_failover(
        serde_json::from_slice(&compiled.config).unwrap(),
        &resolved
            .iter()
            .map(|endpoint| (endpoint.address_path.clone(), "127.0.0.1".to_owned()))
            .collect(),
        &missing
            .iter()
            .map(|endpoint| endpoint.host.clone())
            .collect(),
        true,
        &BTreeSet::new(),
        Some((&failover.balancer, &members)),
    )
    .unwrap();
    json!({"config": prepared, "failover": failover})
}

fn policy_fakedns_inherited_dual_stack_fixture() -> Value {
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, PolicyGroupRuntime,
        PolicyRoutingRuntime, PolicyServerTarget, ProfileDnsMode, ROUTE_MODEL_V2_VERSION,
        RouteDomainStrategy, RouteModelV2,
    };
    use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};
    use crate::profile::compile_profile_v2;

    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let provider = json!({
        "outbounds": [
            vless("proxy", "primary.fixture.test", "00000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "dns": {"servers": ["fakedns", "192.0.2.53"], "queryStrategy": "UseIP"},
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 256}]
    });
    let routes_v2 = RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![EffectiveRuleV2 {
            id: "group-rule".into(),
            target: EffectiveTarget::Group { slot: 0 },
            domains: vec!["full:app.policy.test".into()],
            ips: vec![],
            origin: EffectiveRouteOrigin::Custom { index: 0 },
        }],
        dns_servers: vec!["192.0.2.53".into()],
        static_hosts: BTreeMap::new(),
        fallback_action: None,
        domain_strategy: Some(RouteDomainStrategy::AsIs),
        fake_dns: false,
        dns_policy: None,
    };
    let runtime = RuntimeOptions {
        profile_dns_mode: ProfileDnsMode::Inherit,
        policy_routing: Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(1),
            budget_class: DeviceClass::Desktop,
            servers: vec![
                PolicyServerTarget {
                    slot: 0,
                    server: vless(
                        "member-a",
                        "member-a.fixture.test",
                        "00000000-0000-4000-8000-000000000010",
                    ),
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                },
                PolicyServerTarget {
                    slot: 1,
                    server: vless(
                        "member-b",
                        "member-b.fixture.test",
                        "00000000-0000-4000-8000-000000000011",
                    ),
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                },
            ],
            groups: vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0, 1],
                selected: Some(0),
            }],
        }),
        ..RuntimeOptions::default()
    };
    let compiled = compile_profile_v2(
        provider,
        &routes_v2,
        10890,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        None,
    )
    .unwrap();
    json!({
        "config": serde_json::from_slice::<Value>(&compiled.config).unwrap(),
        "manifest": serde_json::to_value(compiled.policy_manifest.unwrap()).unwrap(),
    })
}

fn policy_dns_pin_variants_fixture() -> Value {
    use crate::model::{ProfileDnsMode, ROUTE_MODEL_V2_VERSION, RouteDomainStrategy, RouteModelV2};
    use crate::profile::compile_profile_v2;

    let vless = json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {"address": "primary.fixture.test", "port": 443,
            "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"},
        "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": "primary.fixture.test"}}
    });
    let routes_v2 = RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![],
        dns_servers: vec!["192.0.2.53".into()],
        static_hosts: BTreeMap::new(),
        fallback_action: None,
        domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
        fake_dns: false,
        dns_policy: None,
    };
    let runtime = RuntimeOptions {
        profile_dns_mode: ProfileDnsMode::Inherit,
        ..RuntimeOptions::default()
    };
    let compile_case = |provider: Value| -> Value {
        let compiled = compile_profile_v2(
            provider,
            &routes_v2,
            10890,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        serde_json::from_slice(&compiled.config).unwrap()
    };
    json!({
        "custom-tag": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53", {"address": "192.0.2.54", "tag": "dns-sec"}]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-main"], "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "skip-fallback-domain": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53", {"address": "192.0.2.55", "domains": ["domain:scoped.example"], "skipFallback": true}]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}]
            }
        })),
        "network-array-tcp": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-main"], "network": ["tcp"], "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "network-array-comma": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-main"], "network": ["tcp,udp"], "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "domains-plural-restrict": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-main"], "domains": "full:other.test", "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "direct-comma-ip": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "ip": "192.0.2.53,192.0.2.54", "outboundTag": "direct"},
                    {"type": "field", "inboundTag": ["dns-main"], "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "direct-local-os": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "localOS": "darwin,linux,windows,ios,android", "outboundTag": "direct"},
                    {"type": "field", "inboundTag": ["dns-main"], "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "protected-empty-local-os": compile_case(json!({
            "outbounds": [vless, {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["192.0.2.53"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["dns-main"], "localOS": "", "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        // Queries other than A and AAAA enter as "dns-main".
        "forward-port": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": [{"address": "udp://192.0.2.53:5353", "tag": "dns-sec"}]},
            "routing": {
                "rules": [
                    {"type": "field", "inboundTag": ["dns-main"], "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })),
        "skip-fallback-first": compile_case(json!({
            "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"tag": "dns-main", "servers": ["tls://192.0.2.54", {"address": "192.0.2.53", "skipFallback": true}]},
            "routing": {
                "rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}]
            }
        })),
    })
}

/// By the address as the user saved it: a tunnel whose own rules send everything Direct, so that only
/// the resolver's rule leads to the server.
fn doh_spellings_fixture() -> Value {
    use crate::model::{
        DnsLookup, DnsPolicy, DnsResolver, ROUTE_MODEL_V2_VERSION, RouteAction, RouteModelV2,
    };

    // A saved address of the server itself in another spelling, beside a wildcard.
    let saved_hosts = [("*.lan", "192.0.2.10"), ("full:dns.example", "192.0.2.53")]
        .map(|(name, address)| (name.to_owned(), vec![address.to_owned()]));
    let compile_case = |address: &str| -> Value {
        let named = !address.contains("://192.") && !address.contains("://[");
        let resolver = DnsResolver {
            address: address.to_owned(),
            bootstrap_ips: named.then(|| "192.0.2.53".to_owned()).into_iter().collect(),
        };
        let routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec![],
            static_hosts: BTreeMap::from(saved_hosts.clone()),
            fallback_action: Some(RouteAction::Direct),
            domain_strategy: None,
            fake_dns: false,
            dns_policy: Some(DnsPolicy {
                remote: resolver.clone(),
                domestic: resolver.clone(),
                domestic_domains: None,
                lookups: vec![DnsLookup {
                    address: resolver.address,
                    bootstrap_ips: resolver.bootstrap_ips,
                    domains: None,
                    lists: vec![],
                }],
                system_domains: vec![],
            }),
        };
        let (compiled, _) = crate::compiler::compile_xray_outbound_config_v2_with_manifest(
            json!({"tag": "node", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 1,
                "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}}),
            &routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
        )
        .unwrap_or_else(|error| panic!("{address:?}: {error:?}"));
        serde_json::from_slice(&compiled.config).unwrap()
    };
    [
        "https://dns.example/dns-query",
        " https://dns.example/dns-query\n",
        "https://dns.example:/dns-query",
        "https://192.0.2.1:/dns-query",
        "https://[2001:db8::1]:/dns-query",
        "https://[64:ff9b::192.0.2.1]/dns-query",
        "https://[::ffff:192.0.2.1]/dns-query",
        "https://DNS.Example:8443/dns-query",
        "https://dns.example./dns-query",
        "https://dns.M\u{dc}nchen.example/dns-query",
        "https://dns.M\u{dc}nchen.example:8443/tenant/%2e%2e/My Phone",
        "https://dns.example/a%2Fb/My Phone",
        "https://dns.example/a%2Fb/{\u{e9}}",
        "https://dns.example/dns-query?name=My Phone%2F",
    ]
    .into_iter()
    .map(|address| (address.to_owned(), compile_case(address)))
    .collect::<serde_json::Map<_, _>>()
    .into()
}

#[test]
fn go_router_fixture_matches_the_compiler() {
    let expected = serde_json::to_string_pretty(&compiled_fixtures()).unwrap() + "\n";
    assert_golden(FIXTURE, &expected, "go_router_fixture", |_| {
        unreachable!("no request cases")
    });
}

#[test]
fn fixed_server_policy_router_fixture_verifies_ordering_arms_and_tag_placement() {
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, PolicyRoutingRuntime,
        PolicyServerTarget, ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2,
    };
    use crate::policy::{ROUTING_POLICY_VERSION, UnavailableReason};
    use crate::profile::compile_profile_v2;

    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let http_node = json!({
        "tag": "http-node",
        "protocol": "http",
        "settings": {"servers": [{"address": "http.fixture.test", "port": 8080}]}
    });
    let provider = json!({
        "outbounds": [
            vless("proxy", "primary.fixture.test", "00000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "domain": ["full:provider-only.test"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let routes_v2 = RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![
            EffectiveRuleV2 {
                id: "custom-vless".into(),
                target: EffectiveTarget::Server { slot: 0 },
                domains: vec!["full:fixed-a.test".into()],
                ips: vec!["203.0.113.0/24".into()],
                origin: EffectiveRouteOrigin::Custom { index: 0 },
            },
            EffectiveRuleV2 {
                id: "custom-http".into(),
                target: EffectiveTarget::Server { slot: 1 },
                domains: vec!["domain:fixed-http.test".into()],
                ips: vec!["198.51.100.0/24".into()],
                origin: EffectiveRouteOrigin::Custom { index: 1 },
            },
            EffectiveRuleV2 {
                id: "managed:dead".into(),
                target: EffectiveTarget::Unavailable {
                    reason: UnavailableReason::Missing,
                },
                domains: vec!["full:unavailable.test".into()],
                ips: vec![],
                origin: EffectiveRouteOrigin::Managed {
                    source_id: "dead".into(),
                    index: 2,
                },
            },
            EffectiveRuleV2 {
                id: "builtin:direct".into(),
                target: EffectiveTarget::Direct,
                domains: vec!["full:direct.test".into()],
                ips: vec![],
                origin: EffectiveRouteOrigin::Builtin {
                    action: RouteAction::Direct,
                    index: 3,
                },
            },
        ],
        dns_servers: vec!["https://192.0.2.53/dns-query".into()],
        static_hosts: BTreeMap::new(),
        fallback_action: None,
        domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
        fake_dns: false,
        dns_policy: None,
    };
    let runtime = RuntimeOptions {
        policy_routing: Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: None,
            budget_class: DeviceClass::Desktop,
            servers: vec![
                PolicyServerTarget {
                    slot: 0,
                    server: vless(
                        "proxy",
                        "primary.fixture.test",
                        "00000000-0000-4000-8000-000000000001",
                    ),
                    preferred_ip: Some(PreferredIp::Ipv4),
                    dns_hosts: BTreeMap::new(),
                },
                PolicyServerTarget {
                    slot: 1,
                    server: http_node,
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                },
            ],
            groups: Vec::new(),
        }),
        ..RuntimeOptions::default()
    };

    let compiled = compile_profile_v2(
        provider,
        &routes_v2,
        10890,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        Some(PreferredIp::Ipv4),
    )
    .unwrap();
    let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    let outbounds = cfg["outbounds"].as_array().unwrap();

    // Exact compiled rule order on ingress followed by provider rules and primary fallback.
    let mut cursor = rules
        .iter()
        .position(|r| r["ruleTag"] == "elarni-policy-fixed-rule-0-domain")
        .expect("fixed rule 0 domain arm");
    let fixed_vless_tag = rules[cursor]["outboundTag"].as_str().unwrap().to_owned();
    assert!(fixed_vless_tag.starts_with("elarni-policy-fixed-"));
    assert_ne!(fixed_vless_tag, "proxy");

    // Rule 0 IP arm immediately follows Rule 0 Domain arm.
    cursor += 1;
    assert_eq!(rules[cursor]["ruleTag"], "elarni-policy-fixed-rule-0-ip");
    assert_eq!(rules[cursor]["outboundTag"], fixed_vless_tag);

    // Rule 1 HTTP: Domain TCP -> Domain UDP drop -> IP TCP -> IP UDP drop.
    cursor += 1;
    assert_eq!(
        rules[cursor]["ruleTag"],
        "elarni-policy-fixed-rule-1-domain-tcp"
    );
    let fixed_http_tag = rules[cursor]["outboundTag"].as_str().unwrap().to_owned();
    assert!(fixed_http_tag.starts_with("elarni-policy-fixed-"));
    assert_ne!(fixed_http_tag, fixed_vless_tag);
    assert_eq!(rules[cursor]["network"], "tcp");

    cursor += 1;
    assert_eq!(
        rules[cursor]["ruleTag"],
        "elarni-policy-fixed-rule-1-domain-udp-drop"
    );
    assert_eq!(rules[cursor]["network"], "udp");
    assert_eq!(rules[cursor]["outboundTag"], "elarni-policy-block");

    cursor += 1;
    assert_eq!(
        rules[cursor]["ruleTag"],
        "elarni-policy-fixed-rule-1-ip-tcp"
    );
    assert_eq!(rules[cursor]["network"], "tcp");
    assert_eq!(rules[cursor]["outboundTag"], fixed_http_tag);

    cursor += 1;
    assert_eq!(
        rules[cursor]["ruleTag"],
        "elarni-policy-fixed-rule-1-ip-udp-drop"
    );
    assert_eq!(rules[cursor]["network"], "udp");
    assert_eq!(rules[cursor]["outboundTag"], "elarni-policy-block");

    // Rule 2 unavailable -> explicit policy block.
    cursor += 1;
    assert_eq!(
        rules[cursor]["ruleTag"],
        "elarni-policy-unavailable-rule-2-domain"
    );
    assert_eq!(rules[cursor]["outboundTag"], "elarni-policy-block");

    // Rule 3 built-in direct.
    cursor += 1;
    assert_eq!(rules[cursor]["domain"], json!(["full:direct.test"]));
    assert_eq!(rules[cursor]["outboundTag"], "elarni-direct");

    // Overlay fallback barrier loops into elarni-provider before provider rules and MATCH.
    cursor += 1;
    assert_eq!(rules[cursor]["fallback"], json!(true));
    assert_eq!(rules[cursor]["outboundTag"], "elarni-proxy");
    assert_eq!(
        rules[cursor]["inboundTag"],
        json!(["elarni-tun", "elarni-socks"])
    );

    // Provider rules remain intact and scoped to Default Proxy / provider outbounds only.
    cursor += 1;
    assert_eq!(rules[cursor]["domain"], json!(["full:provider-only.test"]));
    assert_eq!(rules[cursor]["outboundTag"], "direct");
    cursor += 1;
    assert_eq!(rules[cursor]["network"], "tcp,udp");
    assert_eq!(rules[cursor]["outboundTag"], "proxy");
    assert!(rules[cursor].get("fallback").is_none());
    cursor += 1;
    assert_eq!(rules[cursor]["fallback"], json!(true));
    assert_eq!(rules[cursor]["outboundTag"], "proxy");
    assert_eq!(cursor + 1, rules.len());

    // All placed tags exist in outbounds and prepare_config leaves clean Xray JSON.
    assert!(outbounds.iter().any(|o| o["tag"] == fixed_vless_tag));
    assert!(outbounds.iter().any(|o| o["tag"] == fixed_http_tag));
    assert!(outbounds.iter().any(|o| o["tag"] == "elarni-policy-block"));
    let resolved: BTreeMap<String, String> = compiled
        .endpoints
        .iter()
        .filter(|e| e.physical)
        .map(|e| (e.address_path.clone(), "127.0.0.1".into()))
        .collect();
    let prepared =
        prepare_config(cfg, &resolved, &BTreeSet::new(), true, &BTreeSet::new()).unwrap();
    assert!(prepared.get("elarniPolicyHosts").is_none());
    assert!(prepared.get("elarniPolicyStrategies").is_none());
}

/// PR 22: Compiles policy v2 configs from `resolve_effective_route_model_v2` alongside Rust
/// `routing_check_policy` verdicts and embedded `geosite.dat`/`geoip.dat` bytes so Go's
/// `compiled_routing_test.go` asserts Rust vs real Xray `Router.PickRoute` parity across
/// geosite, CIDR, IDN, equal-text conflicts, two groups sharing one active member, missing lists,
/// alternate matches, `IPOnDemand` uncertainty, `outsideVpn`, unavailable/blocked targets, and
/// fixed server vs provider Default Proxy.
fn policy_explain_parity_fixture() -> Value {
    use base64::{Engine as _, engine::general_purpose};

    use crate::geodata::SiteMatch;
    use crate::geodata_tests::{TempDir, cidr, domain, file, ip, site};
    use crate::model::{DeviceClass, PolicyGroupRuntime, PolicyRoutingRuntime, PolicyServerTarget};
    use crate::policy::{
        CatalogNode, ManagedListState, NodeEligibility, PolicyCatalogContext, PolicyGroup,
        PolicyGroupMember, PolicyGroupStrategy, ROUTING_POLICY_VERSION, RouteModelV2Options,
        RoutingPolicy, ServerRef, ValidationMode, resolve_effective_route_model_v2,
    };
    use crate::profile::compile_profile_v2;
    use crate::routing::{RoutingImport, decode_routing};
    use crate::routing_explain::{
        PolicyExplainRequest, routing_check_policy, routing_overview_policy,
    };

    let geosite_bytes = file(&[site(
        "YOUTUBE",
        &[
            domain(SiteMatch::Domain, "youtube.com", &[]),
            domain(SiteMatch::Domain, "youtube.ru", &[]),
            domain(SiteMatch::Full, "yt.be", &[]),
        ],
    )]);
    let geoip_bytes = file(&[ip("RU", &[cidr("77.88.0.0", 18)], false)]);
    let dir = TempDir::new("policy-explain-parity");
    let sites_path = dir.write("geosite.dat", &geosite_bytes);
    let networks_path = dir.write("geoip.dat", &geoip_bytes);

    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let provider = json!({
        "outbounds": [
            vless("proxy", "primary.parity.test", "00000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "domain": ["full:provider-only.test"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });

    let srv = |sub: &str, node: &str| ServerRef {
        subscription_id: sub.into(),
        node_id: node.into(),
    };
    let s_fixed = srv("sub1", "n-fixed");
    let s_member_a = srv("sub1", "n-member-a");
    let s_shared = srv("sub2", "n-shared");
    let s_member_c = srv("sub2", "n-member-c");

    let catalog_json = json!({
        "servers": [
            {"server": s_fixed, "label": "Fixed Office", "sourceLabel": "Corp"},
            {"server": s_member_a, "label": "Media US", "sourceLabel": "Sub1"},
            {"server": s_shared, "label": "Shared EU", "sourceLabel": "Sub2"},
            {"server": s_member_c, "label": "Work JP", "sourceLabel": "Sub2"},
        ],
        "groups": [
            {
                "id": "g-media", "name": "Media", "strategy": "select", "selectedMemberId": "m-shared",
                "members": [
                    {"id": "m-a", "server": s_member_a},
                    {"id": "m-shared", "server": s_shared},
                ],
            },
            {
                "id": "g-work", "name": "Work", "strategy": "fallback",
                "members": [
                    {"id": "w-shared", "server": s_shared},
                    {"id": "w-c", "server": s_member_c},
                ],
            },
            {
                "id": "g-blocked", "name": "BlockedGroup", "strategy": "select", "selectedMemberId": "b-c",
                "members": [
                    {"id": "b-c", "server": s_member_c},
                ],
            },
        ],
    });
    let policy_catalog = PolicyCatalogContext::from_nodes_and_groups(
        [&s_fixed, &s_member_a, &s_shared, &s_member_c]
            .into_iter()
            .map(|s| {
                (
                    s.clone(),
                    CatalogNode {
                        hidden: false,
                        eligibility: NodeEligibility::Eligible,
                    },
                )
            }),
        vec![
            PolicyGroup {
                id: "g-media".into(),
                name: "Media".into(),
                strategy: PolicyGroupStrategy::Select,
                members: vec![
                    PolicyGroupMember {
                        id: "m-a".into(),
                        server: s_member_a.clone(),
                    },
                    PolicyGroupMember {
                        id: "m-shared".into(),
                        server: s_shared.clone(),
                    },
                ],
                selected_member_id: Some("m-shared".into()),
                blocked_reason: None,
            },
            PolicyGroup {
                id: "g-work".into(),
                name: "Work".into(),
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![
                    PolicyGroupMember {
                        id: "w-shared".into(),
                        server: s_shared.clone(),
                    },
                    PolicyGroupMember {
                        id: "w-c".into(),
                        server: s_member_c.clone(),
                    },
                ],
                selected_member_id: None,
                blocked_reason: None,
            },
            PolicyGroup {
                id: "g-blocked".into(),
                name: "BlockedGroup".into(),
                strategy: PolicyGroupStrategy::Select,
                members: vec![PolicyGroupMember {
                    id: "b-c".into(),
                    server: s_member_c.clone(),
                }],
                selected_member_id: Some("b-c".into()),
                blocked_reason: None,
            },
        ],
        ValidationMode::TrustedRepair,
    )
    .unwrap();

    // --- Scenario A: Full policy graph (IPIfNonMatch) ---
    let main_profile_str = json!({
        "Name": "Parity Main",
        "GlobalProxy": "true",
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "IPIfNonMatch",
        "DirectSites": ["domain:ru"],
        "DirectIp": ["geoip:ru", "198.51.100.0/24"],
        "DnsHosts": {
            "provider-only.test": "192.0.2.200",
            "default-proxy.test": "192.0.2.201",
        },
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://192.0.2.53/dns-query",
        "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://192.0.2.54/dns-query",
        "DomesticDNSIP": "192.0.2.54",
        "ManagedSources": [
            {"id": "list-media", "url": "https://lists.example/media.txt", "destination": "block", "matchMode": "subdomains"},
        ],
    })
    .to_string();
    let main_policy_json = json!({
        "version": 1,
        "rules": [
            {"kind": "custom", "id": "r-conflict-a", "domains": ["domain:conflict.test", "full:Пример.рф"], "ips": ["203.0.113.0/24", "2001:db8:1::/48"], "target": {"kind": "server", "server": s_fixed}},
            {"kind": "custom", "id": "r-conflict-b", "domains": ["domain:conflict.test"], "ips": [], "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "builtin", "action": "direct"},
            {"kind": "custom", "id": "r-media", "domains": ["geosite:youtube"], "ips": [], "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "custom", "id": "r-work", "domains": ["full:work-shared.test"], "ips": [], "target": {"kind": "group", "groupId": "g-work"}},
            {"kind": "managed", "sourceId": "list-media", "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "custom", "id": "r-blocked-grp", "domains": ["full:blocked-group.test"], "ips": [], "target": {"kind": "group", "groupId": "g-blocked"}},
            {"kind": "custom", "id": "r-unavail", "domains": ["full:unavailable.test"], "ips": [], "target": {"kind": "unavailable", "reason": "missing"}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "proxy"},
        ],
    });
    let main_profile = match decode_routing(&main_profile_str).unwrap() {
        RoutingImport::Add { profile, .. } => profile,
        _ => unreachable!(),
    };
    let main_policy: RoutingPolicy = serde_json::from_value(main_policy_json.clone()).unwrap();
    let main_managed_states = BTreeMap::from([(
        "list-media".to_owned(),
        ManagedListState::Ready(vec!["domain:managed-media.test".into()]),
    )]);
    let resolved_main = resolve_effective_route_model_v2(
        &main_profile,
        Some(&main_policy),
        &main_managed_states,
        &RouteModelV2Options {
            validation_mode: ValidationMode::TrustedRepair,
            catalog: Some(&policy_catalog),
            ..Default::default()
        },
    )
    .unwrap();

    let server_outbound = |s: &ServerRef| -> Value {
        if s == &s_fixed {
            vless(
                "fixed",
                "fixed-a.parity.test",
                "00000000-0000-4000-8000-000000000010",
            )
        } else if s == &s_member_a {
            vless(
                "m-a",
                "member-a.parity.test",
                "00000000-0000-4000-8000-000000000011",
            )
        } else if s == &s_shared {
            vless(
                "shared",
                "shared.parity.test",
                "00000000-0000-4000-8000-000000000012",
            )
        } else {
            vless(
                "m-c",
                "member-c.parity.test",
                "00000000-0000-4000-8000-000000000013",
            )
        }
    };
    let main_runtime = RuntimeOptions {
        policy_routing: Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(1),
            budget_class: DeviceClass::Desktop,
            servers: resolved_main
                .slots
                .servers()
                .iter()
                .enumerate()
                .map(|(idx, s)| PolicyServerTarget {
                    slot: idx as u32,
                    server: server_outbound(s),
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                })
                .collect(),
            groups: resolved_main
                .slots
                .groups()
                .iter()
                .enumerate()
                .map(|(idx, gid)| {
                    let g = &policy_catalog.groups[gid];
                    PolicyGroupRuntime {
                        slot: idx as u32,
                        strategy: g.strategy,
                        members: g
                            .members
                            .iter()
                            .map(|m| resolved_main.slots.server_slot(&m.server).unwrap())
                            .collect(),
                        selected: g
                            .selected_member_id
                            .as_deref()
                            .map(|sel| g.members.iter().position(|m| m.id == sel).unwrap() as u32),
                    }
                })
                .collect(),
        }),
        ..RuntimeOptions::default()
    };
    let compiled_main = compile_profile_v2(
        provider.clone(),
        &resolved_main.route_model,
        10890,
        PacketBackend::XrayTun,
        1500,
        &main_runtime,
        None,
    )
    .unwrap();
    let main_cfg: Value = serde_json::from_slice(&compiled_main.config).unwrap();
    let main_manifest = compiled_main.policy_manifest.unwrap();
    let fixed_tag = main_cfg["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleTag"] == "elarni-policy-fixed-rule-0-domain")
        .unwrap()["outboundTag"]
        .as_str()
        .unwrap()
        .to_owned();
    let g_media_slot = resolved_main.slots.group_slot("g-media").unwrap() as usize;
    let g_work_slot = resolved_main.slots.group_slot("g-work").unwrap() as usize;
    let g_blocked_slot = resolved_main.slots.group_slot("g-blocked").unwrap() as usize;
    let media_member_a_tag = main_manifest.groups[g_media_slot].members[0].tag.clone();
    let media_shared_tag = main_manifest.groups[g_media_slot].members[1].tag.clone();
    let work_shared_tag = main_manifest.groups[g_work_slot].members[0].tag.clone();
    assert_eq!(media_shared_tag, work_shared_tag);

    // The live status as `policyLiveStatus` names it.
    let snapshot = |sequence: u64, media_generation: u64, media_a: &str, media_shared: &str| {
        let active = if media_a == "active" {
            "m-a"
        } else {
            "m-shared"
        };
        json!({
            "revision": 1,
            "policySequence": sequence,
            "groups": [
                {
                    "groupId": "g-media", "strategy": "select", "generation": media_generation, "state": "ready", "activeMemberId": active,
                    "members": [
                        {"memberId": "m-a", "server": s_member_a, "state": media_a},
                        {"memberId": "m-shared", "server": s_shared, "state": media_shared},
                    ],
                },
                {
                    "groupId": "g-work", "strategy": "fallback", "generation": 1, "state": "ready", "activeMemberId": "w-shared",
                    "members": [
                        {"memberId": "w-shared", "server": s_shared, "state": "active"},
                        {"memberId": "w-c", "server": s_member_c, "state": "available"},
                    ],
                },
                {
                    "groupId": "g-blocked", "strategy": "select", "generation": 1, "state": "blocked",
                    "members": [{"memberId": "b-c", "server": s_member_c, "state": "unavailable", "reason": "unresolved"}],
                },
            ],
        })
    };
    let snapshot_initial = snapshot(1, 1, "available", "active");
    let snapshot_switched = snapshot(2, 2, "active", "available");

    let map_choice_to_tag = |check: &Value| -> String {
        let decision = &check["decision"];
        if decision["blocked"] == true {
            return main_manifest.block_tag.clone();
        }
        match decision["actualChoice"]["kind"].as_str().unwrap() {
            "direct" => "elarni-direct".to_owned(),
            "proxy" => "elarni-proxy".to_owned(),
            "block" => "elarni-block".to_owned(),
            "server" => fixed_tag.clone(),
            "groupMember" => {
                let gslot = decision["actualChoice"]["groupSlot"].as_u64().unwrap() as usize;
                let mslot = decision["actualChoice"]["member"]["slot"].as_u64().unwrap() as usize;
                main_manifest.groups[gslot].members[mslot].tag.clone()
            }
            other => panic!("unexpected choice kind: {other}"),
        }
    };

    let run_main_check = |target: &str, snap: &Value, routes: Option<Value>| -> Value {
        let mut req_json = json!({
            "policyVersion": 1,
            "profile": main_profile_str,
            "policy": main_policy_json,
            "catalog": catalog_json,
            "managedLists": {"list-media": {"state": "ready", "domains": ["domain:managed-media.test"]}},
            "files": {"sites": sites_path, "networks": networks_path},
            "defaultProxy": {"kind": "providerProfile", "label": "Provider"},
            "runtimeSnapshot": snap,
            "target": target,
        });
        if let Some(routes) = routes {
            req_json["routes"] = routes;
        }
        let req: PolicyExplainRequest = serde_json::from_value(req_json).unwrap();
        serde_json::to_value(routing_check_policy(&req).unwrap()).unwrap()
    };

    let main_cases_spec = [
        (
            "geosite-youtube",
            "www.youtube.com",
            "www.youtube.com",
            false,
        ),
        (
            "alternate-match-youtube-ru",
            "youtube.ru",
            "youtube.ru",
            false,
        ),
        ("cidr-ipv4-fixed", "203.0.113.42", "203.0.113.42", true),
        ("cidr-ipv6-fixed", "2001:db8:1::9", "2001:db8:1::9", true),
        ("geoip-ru-direct", "77.88.8.8", "77.88.8.8", true),
        (
            "idn-punycode-fixed",
            "https://Пример.РФ。/path",
            "xn--e1afmkfd.xn--p1ai",
            false,
        ),
        (
            "equal-text-conflict",
            "conflict.test",
            "conflict.test",
            false,
        ),
        (
            "shared-member-work-group",
            "work-shared.test",
            "work-shared.test",
            false,
        ),
        (
            "managed-list-group",
            "sub.managed-media.test",
            "sub.managed-media.test",
            false,
        ),
        (
            "blocked-group",
            "blocked-group.test",
            "blocked-group.test",
            false,
        ),
        (
            "unavailable-target",
            "unavailable.test",
            "unavailable.test",
            false,
        ),
        (
            "provider-default-proxy",
            "provider-only.test",
            "provider-only.test",
            false,
        ),
        (
            "default-proxy-fallback",
            "default-proxy.test",
            "default-proxy.test",
            false,
        ),
    ];
    let mut main_cases = Vec::new();
    for (name, rust_input, xray_target, is_ip) in main_cases_spec {
        let rust = run_main_check(rust_input, &snapshot_initial, None);
        assert_eq!(rust["outsideVpn"], false, "{name}");
        let expected_tag = map_choice_to_tag(&rust);
        main_cases.push(json!({
            "name": name,
            "xrayTarget": xray_target,
            "isIp": is_ip,
            "wantTag": expected_tag,
            "ruleId": rust["hit"]["ruleId"],
            "blocked": rust["decision"]["blocked"],
            "alsoMatchCount": rust["alsoMatch"].as_array().unwrap().len(),
            "firstAlsoKind": rust["alsoMatch"].as_array().unwrap().first().map(|a| a["kind"].clone()),
            "groupId": rust["decision"]["actualChoice"]["groupId"],
            "defaultProxyKind": rust["decision"]["target"]["defaultProxyKind"],
        }));
    }

    // Verify switched g-media in Rust before embedding Go expectations.
    let yt_after_switch = run_main_check("www.youtube.com", &snapshot_switched, None);
    let work_after_switch = run_main_check("work-shared.test", &snapshot_switched, None);
    assert_eq!(map_choice_to_tag(&yt_after_switch), media_member_a_tag);
    assert_eq!(map_choice_to_tag(&work_after_switch), work_shared_tag);

    // Verify outsideVpn and missing managed list in Rust.
    let outside = run_main_check(
        "192.168.1.10",
        &snapshot_initial,
        Some(json!({"included": ["0.0.0.0/0", "::/0"], "excluded": ["192.168.0.0/16"]})),
    );
    assert_eq!(outside["outsideVpn"], true);
    assert_eq!(outside["decision"], Value::Null);
    let missing_managed_req: PolicyExplainRequest = serde_json::from_value(json!({
        "policyVersion": 1,
        "profile": main_profile_str,
        "policy": main_policy_json,
        "catalog": catalog_json,
        "managedLists": {"list-media": {"state": "missing"}},
        "files": {"sites": sites_path, "networks": networks_path},
        "runtimeSnapshot": snapshot_initial,
        "target": "sub.managed-media.test",
    }))
    .unwrap();
    let missing_managed_chk = routing_check_policy(&missing_managed_req).unwrap();
    assert!(missing_managed_chk.uncertain);
    assert_eq!(
        missing_managed_chk.unchecked[0].rule_id,
        "managed:list-media"
    );

    // Verify missing geosite code in Rust Overview + compile config for Xray load refusal check.
    let missing_geo_profile_str = json!({
        "RouteOrder": "block-proxy-direct",
        "BlockSites": ["geosite:nonexistent"],
    })
    .to_string();
    let missing_geo_ov_req: PolicyExplainRequest = serde_json::from_value(json!({
        "policyVersion": 1,
        "profile": missing_geo_profile_str,
        "files": {"sites": sites_path, "networks": networks_path},
    }))
    .unwrap();
    let missing_geo_ov =
        serde_json::to_value(routing_overview_policy(&missing_geo_ov_req).unwrap()).unwrap();
    assert_eq!(
        missing_geo_ov["assets"]["referencedLists"][0]["state"],
        "missing"
    );
    let missing_geo_profile = match decode_routing(&missing_geo_profile_str).unwrap() {
        RoutingImport::Add { profile, .. } => profile,
        _ => unreachable!(),
    };
    let resolved_missing_geo = resolve_effective_route_model_v2(
        &missing_geo_profile,
        None,
        &BTreeMap::new(),
        &RouteModelV2Options::default(),
    )
    .unwrap();
    let compiled_missing_geo = compile_profile_v2(
        provider.clone(),
        &resolved_missing_geo.route_model,
        10890,
        PacketBackend::XrayTun,
        1500,
        &RuntimeOptions::default(),
        None,
    )
    .unwrap();

    // --- Scenario B: IPOnDemand uncertainty parity ---
    let ondemand_profile_str = json!({
        "Name": "Parity IPOnDemand",
        "GlobalProxy": "true",
        "RouteOrder": "direct-proxy-block",
        "DomainStrategy": "IPOnDemand",
        "DirectIp": ["198.51.100.0/24"],
        "DnsHosts": {
            "ondemand-hit-ip.test": "198.51.100.42",
            "ondemand-miss-ip.test": "203.0.113.42",
        },
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://192.0.2.53/dns-query",
        "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://192.0.2.54/dns-query",
        "DomesticDNSIP": "192.0.2.54",
    })
    .to_string();
    let ondemand_policy_json = json!({
        "version": 1,
        "rules": [
            {"kind": "builtin", "action": "direct"},
            {"kind": "custom", "id": "r-ondemand-fixed", "domains": ["full:ondemand-hit-ip.test", "full:ondemand-miss-ip.test", "full:ondemand-remote.test"], "ips": [], "target": {"kind": "server", "server": s_fixed}},
            {"kind": "builtin", "action": "proxy"},
            {"kind": "builtin", "action": "block"},
        ],
    });
    let ondemand_profile = match decode_routing(&ondemand_profile_str).unwrap() {
        RoutingImport::Add { profile, .. } => profile,
        _ => unreachable!(),
    };
    let ondemand_policy: RoutingPolicy =
        serde_json::from_value(ondemand_policy_json.clone()).unwrap();
    let resolved_ondemand = resolve_effective_route_model_v2(
        &ondemand_profile,
        Some(&ondemand_policy),
        &BTreeMap::new(),
        &RouteModelV2Options {
            validation_mode: ValidationMode::TrustedRepair,
            catalog: Some(&policy_catalog),
            ..Default::default()
        },
    )
    .unwrap();
    let ondemand_runtime = RuntimeOptions {
        policy_routing: Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(2),
            budget_class: DeviceClass::Desktop,
            servers: vec![PolicyServerTarget {
                slot: 0,
                server: server_outbound(&s_fixed),
                preferred_ip: None,
                dns_hosts: BTreeMap::new(),
            }],
            groups: Vec::new(),
        }),
        ..RuntimeOptions::default()
    };
    let compiled_ondemand = compile_profile_v2(
        provider,
        &resolved_ondemand.route_model,
        10890,
        PacketBackend::XrayTun,
        1500,
        &ondemand_runtime,
        None,
    )
    .unwrap();
    let ondemand_cfg: Value = serde_json::from_slice(&compiled_ondemand.config).unwrap();
    let ondemand_fixed_tag = ondemand_cfg["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleTag"] == "elarni-policy-fixed-rule-1-domain")
        .unwrap()["outboundTag"]
        .as_str()
        .unwrap()
        .to_owned();
    let ondemand_chk_req: PolicyExplainRequest = serde_json::from_value(json!({
        "policyVersion": 1,
        "profile": ondemand_profile_str,
        "policy": ondemand_policy_json,
        "catalog": catalog_json,
        "target": "ondemand-hit-ip.test",
    }))
    .unwrap();
    let ondemand_chk =
        serde_json::to_value(routing_check_policy(&ondemand_chk_req).unwrap()).unwrap();
    assert_eq!(ondemand_chk["note"], "addressFirst");
    assert_eq!(ondemand_chk["uncertain"], true);
    assert_eq!(ondemand_chk["dns"]["path"], "fixedHost");
    let ondemand_remote_req: PolicyExplainRequest = serde_json::from_value(json!({
        "policyVersion": 1,
        "profile": ondemand_profile_str,
        "policy": ondemand_policy_json,
        "catalog": catalog_json,
        "target": "ondemand-remote.test",
    }))
    .unwrap();
    let ondemand_remote_chk =
        serde_json::to_value(routing_check_policy(&ondemand_remote_req).unwrap()).unwrap();
    assert_eq!(ondemand_remote_chk["note"], "addressFirst");
    assert_eq!(ondemand_remote_chk["uncertain"], true);
    assert_eq!(ondemand_remote_chk["dns"]["preliminaryLookup"], true);
    assert_eq!(
        ondemand_remote_chk["dns"]["path"],
        "preliminaryPrimaryRemote"
    );

    json!({
        "geositeBase64": general_purpose::STANDARD.encode(&geosite_bytes),
        "geoipBase64": general_purpose::STANDARD.encode(&geoip_bytes),
        "main": {
            "config": main_cfg,
            "manifest": serde_json::to_value(&main_manifest).unwrap(),
            "mediaBalancer": main_manifest.groups[g_media_slot].balancer,
            "workBalancer": main_manifest.groups[g_work_slot].balancer,
            "blockedBalancer": main_manifest.groups[g_blocked_slot].balancer,
            "mediaMemberATag": media_member_a_tag,
            "sharedMemberTag": media_shared_tag,
            "cases": main_cases,
        },
        "missingGeoConfig": serde_json::from_slice::<Value>(&compiled_missing_geo.config).unwrap(),
        "onDemand": {
            "config": ondemand_cfg,
            "fixedTag": ondemand_fixed_tag,
            "rustNote": ondemand_chk["note"],
            "rustUncertain": ondemand_chk["uncertain"],
        },
    })
}
