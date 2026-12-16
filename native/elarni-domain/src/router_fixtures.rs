//! Compiled configs that Vendor/libXray/share/compiled_routing_test.go loads into
//! Xray's router, so routing changes here are checked against the real matcher.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::compiler::compile_xray_outbound_config_with_options;
use crate::model::{PacketBackend, PerAppMode, PreferredIp, RouteModel, RuntimeOptions};
use crate::profile::{compile_profile, prepare_config, profile_endpoints};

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
    let mut fixtures = json!({
        "rule-sets": rule_sets_fixture(),
        "fake-dns": serde_json::from_slice::<Value>(&fake_dns).unwrap(),
        "tun": tun(&RuntimeOptions::default()),
        "tun-per-app": tun(&RuntimeOptions {
            per_app_mode: PerAppMode::ProxyOnly,
            per_app_processes: vec!["com.example.listed".into()],
            ..RuntimeOptions::default()
        }),
        "tun-profile": serde_json::from_slice::<Value>(&tun_profile.config).unwrap(),
        "outbound": serde_json::from_slice::<Value>(&outbound).unwrap(),
        "profile": serde_json::from_slice::<Value>(&profile.config).unwrap(),
        "automatic-ip": serde_json::from_slice::<Value>(&automatic_ip).unwrap(),
        "per-app": serde_json::from_slice::<Value>(&per_app.config).unwrap(),
        "policy-fakedns-inherited-dual-stack": policy_fakedns_inherited_dual_stack_fixture(),
        "policy-dns-pin-variants": policy_dns_pin_variants_fixture(),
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
    })
}

#[test]
fn go_router_fixture_matches_the_compiler() {
    let expected = compiled_fixtures();
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(
            FIXTURE,
            serde_json::to_string_pretty(&expected).unwrap() + "\n",
        )
        .unwrap();
    }
    let committed: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    assert_eq!(
        committed, expected,
        "stale fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain go_router_fixture"
    );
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
