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
    });
    for (index, config) in per_app_changes.into_iter().enumerate() {
        fixtures[format!("per-app-change-{index}")] = config;
    }
    fixtures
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
