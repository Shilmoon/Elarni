use crate::compiler::{CompileError, PerAppSystem, compile_xray_outbound_config_with_options};
use crate::model::{PacketBackend, PreferredIp, RouteModel, RuntimeOptions};
use crate::profile::{CompiledProfile, compile_profile};
use crate::test_support::outbound;
use serde_json::{Value, json};

pub(crate) fn node(tag: &str, address: &str) -> Value {
    json!({"tag": tag, "protocol": "vless", "settings": {
        "address": address, "port": 443, "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"
    }, "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": "peer.example.com"}}})
}

/// [profile] compiled with [runtime] for the native TUN backend, SOCKS port 1080 and MTU 1500.
pub(crate) fn compile_with(
    profile: Value,
    routes: Option<&RouteModel>,
    runtime: &RuntimeOptions,
) -> Result<CompiledProfile, CompileError> {
    let backend = PacketBackend::NativeTun2Proxy;
    compile_profile(profile, routes, 1080, backend, 1500, runtime, None)
}

/// [outbound] compiled alone, as [compile_with] compiles a profile.
pub(crate) fn compile_outbound_with(
    outbound: Value,
    routes: &RouteModel,
    runtime: &RuntimeOptions,
) -> Result<(Vec<u8>, String), CompileError> {
    let backend = PacketBackend::NativeTun2Proxy;
    compile_xray_outbound_config_with_options(outbound, routes, 1080, backend, 1500, runtime)
}

fn compile(profile: Value, routes: Option<&RouteModel>) -> Value {
    let result = compile_with(profile, routes, &RuntimeOptions::default()).unwrap();
    serde_json::from_slice(&result.config).unwrap()
}

#[test]
fn app_domain_strategy_overrides_provider_independently_of_dns_and_backend() {
    use crate::model::ProfileDnsMode;
    for provider in [None, Some("AsIs"), Some("IPIfNonMatch"), Some("IPOnDemand")] {
        for requested in [None, Some("AsIs"), Some("IPIfNonMatch"), Some("IPOnDemand")] {
            for provider_dns in [false, true] {
                for mode in [
                    ProfileDnsMode::Inherit,
                    ProfileDnsMode::Routing,
                    ProfileDnsMode::Default,
                ] {
                    for backend in [PacketBackend::NativeTun2Proxy, PacketBackend::XrayTun] {
                        let mut profile = json!({"outbounds": [node("provider", "edge.example.com")], "routing": {"rules": []}});
                        if let Some(strategy) = provider {
                            profile["routing"]["domainStrategy"] = json!(strategy);
                        }
                        if provider_dns {
                            profile["dns"] = json!({"servers": ["192.0.2.53"]});
                        }
                        let routes: RouteModel = serde_json::from_value(json!({"rules": [], "dnsServers": ["198.51.100.53"], "domainStrategy": requested})).unwrap();
                        let runtime = RuntimeOptions {
                            profile_dns_mode: mode,
                            ..RuntimeOptions::default()
                        };
                        for overlay in [None, Some(&routes)] {
                            let compiled = compile_profile(
                                profile.clone(),
                                overlay,
                                1080,
                                backend,
                                1500,
                                &runtime,
                                None,
                            )
                            .unwrap();
                            let config: Value = serde_json::from_slice(&compiled.config).unwrap();
                            let expected = overlay.and(requested).or(provider);
                            assert_eq!(
                                config["routing"]["domainStrategy"],
                                json!(expected),
                                "provider={provider:?}, requested={requested:?}, overlay={}, provider_dns={provider_dns}, mode={mode:?}, backend={backend:?}",
                                overlay.is_some()
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn tuic_endpoints_are_udp_and_preserve_tls_identity_when_pinned() {
    let source = json!({"outbounds":[{"tag":"proxy","protocol":"tuic","settings":{
        "address":"tuic.example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001",
        "password":"synthetic"},"streamSettings":{"security":"tls","tlsSettings":{"alpn":["h3"]}}}]});
    let config = compile(source, None);
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints.len(), 1);
    assert!(!endpoints[0].supports_tcp_probe);
    let pinned = crate::profile::pin_config(
        config,
        &[("tuic.example.com".into(), "2001:db8::1".into())].into(),
    )
    .unwrap();
    assert_eq!(pinned["outbounds"][0]["settings"]["address"], "2001:db8::1");
    assert_eq!(
        pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
        "tuic.example.com"
    );
    assert_eq!(
        pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"],
        json!(["h3"])
    );
}

// A ShadowQUIC server carries its own server name and takes no stream settings: pinning its
// address must leave both as they were.
#[test]
fn shadowquic_endpoints_are_udp_and_pinning_changes_only_the_address() {
    let settings = json!({"address":"sq.example.com","port":8443,"username":"user","password":"synthetic",
        "serverName":"cover.example.com","zeroRtt":false,"udpOverStream":true});
    let source =
        json!({"outbounds":[{"tag":"proxy","protocol":"shadowquic","settings":settings.clone()}]});
    let config = compile(source, None);
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(
        (endpoints[0].host.as_str(), endpoints[0].port),
        ("sq.example.com", 8443)
    );
    assert!(endpoints[0].physical);
    assert!(!endpoints[0].supports_tcp_probe);
    let pinned = crate::profile::pin_config(
        config,
        &[("sq.example.com".into(), "2001:db8::1".into())].into(),
    )
    .unwrap();
    let mut expected = settings;
    expected["address"] = json!("2001:db8::1");
    assert_eq!(
        pinned["outbounds"][0],
        json!({"tag":"proxy","protocol":"shadowquic","settings":expected})
    );
}

#[test]
fn per_app_policy_gates_tun_then_preserves_provider_and_app_routing() {
    use crate::model::PerAppMode;
    let profile = json!({
        "inbounds":[{"tag":"provider-in"}],
        "outbounds":[node("elarni-apps-0", "edge.example.com"),
            {"tag":"reject", "protocol":"blackhole", "settings":{}}],
        "routing":{"rules":[{"type":"field", "inboundTag":["provider-in"],
            "domain":["full:provider.example"], "outboundTag":"reject"}]}
    });
    let routes: RouteModel = serde_json::from_value(json!({"rules":[{
        "action":"block", "domains":["full:blocked.example"], "ips":[]}],
        "dnsServers":["1.1.1.1"]}))
    .unwrap();
    for mode in [PerAppMode::Bypass, PerAppMode::ProxyOnly] {
        let runtime = RuntimeOptions {
            per_app_mode: mode,
            per_app_processes: vec!["curl".into(), "C:/Apps/Browser/browser.exe".into()],
            ..RuntimeOptions::default()
        };
        let result = compile_profile(
            profile.clone(),
            Some(&routes),
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        let config: Value = serde_json::from_slice(&result.config).unwrap();
        let rules = after_own_subnet_block(&config);
        let entry = rules[0]["outboundTag"].as_str().unwrap();
        assert_ne!(entry, "elarni-apps-0");
        assert_eq!(rules[0]["port"], 53);
        // In "Only listed" a flow whose owner the lookup could not find ("-1") stays proxied.
        // A program's path comes before a bare name.
        let mut listed = vec!["C:/Apps/Browser/browser.exe".to_owned(), "curl".to_owned()];
        if mode == PerAppMode::ProxyOnly {
            listed.push("-1".into());
        }
        assert_eq!(rules[1]["process"], json!(listed));
        assert_eq!(rules[1]["inboundTag"], json!(["elarni-tun"]));
        assert_eq!(rules[2]["outboundTag"] == entry, mode == PerAppMode::Bypass);
        // The connections view names the per-app rule that took a connection.
        for (rule, tag) in rules.iter().zip([
            "elarni-per-app-dns",
            "elarni-per-app-listed-0",
            "elarni-per-app-other",
        ]) {
            assert_eq!(rule["ruleTag"], tag);
        }
        assert_eq!(
            rules[1]["outboundTag"] == entry,
            mode == PerAppMode::ProxyOnly
        );
        for domain in ["full:provider.example", "full:blocked.example"] {
            let rule = rules
                .iter()
                .find(|r| r["domain"] == json!([domain]))
                .unwrap();
            let ingress = rule["inboundTag"].as_array().unwrap();
            assert!(ingress.contains(&json!(entry)));
            assert!(ingress.contains(&json!("elarni-socks")));
            assert!(!ingress.contains(&json!("elarni-tun")));
        }
        let loopback = outbound(&config, entry);
        assert_eq!(loopback["protocol"], "loopback");
        assert_eq!(loopback["settings"]["inboundTag"], entry);
        assert!(compile_with(profile.clone(), None, &runtime).is_err());
    }
}

// The TUN's own-subnet block (compiler.rs block_tun_own_subnets) precedes the per-app gate.
fn after_own_subnet_block(config: &Value) -> &[Value] {
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["inboundTag"], json!(["elarni-tun"]));
    assert_eq!(rules[0]["port"], "1-52,54-65535");
    // Android, the desktop TUN, and the Mac and iPhone tunnel (TunnelSettingsFactory.swift).
    for subnet in [
        "198.51.100.252/30",
        "fdfe:dcba:9876::/126",
        "fd76:6f75:7465::/126",
        "192.0.2.0/30",
        "2001:db8::/126",
    ] {
        assert!(
            rules[0]["ip"].as_array().unwrap().contains(&json!(subnet)),
            "{subnet} is not blocked"
        );
    }
    let block = outbound(config, rules[0]["outboundTag"].as_str().unwrap());
    assert_eq!(block["protocol"], "blackhole");
    &rules[1..]
}

// With the native backend the block of the Mac and iPhone tunnel's own subnets sits at the
// SOCKS inbound (compiler.rs block_tun_own_subnets), ahead of every other rule.
pub(crate) fn after_socks_own_subnet_block(config: &Value) -> &[Value] {
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["inboundTag"], json!(["elarni-socks"]));
    assert_eq!(rules[0]["ip"], json!(["192.0.2.0/30", "2001:db8::/126"]));
    assert_eq!(rules[0]["port"], "1-52,54-65535");
    assert!(
        rules[0]["outboundTag"]
            .as_str()
            .is_some_and(|tag| tag.ends_with("-block"))
    );
    &rules[1..]
}

// N2-36: the iPhone always, and the Mac by default, run the native backend, where tun2proxy
// carries the tunnel's packets into the SOCKS inbound. A Private DNS probe to the tunnel's own
// 192.0.2.1:853 or a broadcast to 192.0.2.3 arrives there, so the block of the tunnel's own
// subnets has to sit at that inbound too, or such probes leave by the profile's rules and hang.
#[test]
fn native_backend_blocks_the_apple_tunnel_subnets_at_the_socks_inbound() {
    let routes: RouteModel = serde_json::from_value(json!({"rules": [],
        "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"}))
    .unwrap();
    let compile_outbound = |backend| {
        let (config, _) = crate::compiler::compile_xray_outbound_config_with_options(
            node("node", "edge.example.com"),
            &routes,
            1080,
            backend,
            1500,
            &RuntimeOptions::default(),
        )
        .unwrap();
        serde_json::from_slice::<Value>(&config).unwrap()
    };
    let profile = json!({"outbounds": [node("provider", "edge.example.com")]});
    let block = json!({"type": "field", "inboundTag": ["elarni-socks"], "network": "tcp,udp",
        "ip": ["192.0.2.0/30", "2001:db8::/126"], "port": "1-52,54-65535",
        "outboundTag": "elarni-block"});
    for config in [
        compile_outbound(PacketBackend::NativeTun2Proxy),
        compile(profile.clone(), Some(&routes)),
    ] {
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0], block);
        // DNS to the tunnel's resolver on 53 keeps its own route.
        assert_eq!(rules[1]["port"], 53);
        assert_eq!(rules[1]["outboundTag"], "elarni-dns");
        assert!(
            config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|outbound| outbound["tag"] == "elarni-block"
                    && outbound["protocol"] == "blackhole")
        );
    }
    // With the TUN backend the SOCKS inbound only serves local apps; the block is the TUN's.
    let tun_profile = compile_profile(
        profile,
        Some(&routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &RuntimeOptions::default(),
        None,
    )
    .unwrap();
    for config in [
        compile_outbound(PacketBackend::XrayTun),
        serde_json::from_slice::<Value>(&tun_profile.config).unwrap(),
    ] {
        after_own_subnet_block(&config);
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert!(!rules.contains(&block));
    }
}

fn per_app_runtime(targets: Value) -> RuntimeOptions {
    serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["curl", "game.exe", "telegram", "browser", "steam"],
        "perAppTargets": targets,
    }))
    .unwrap()
}

fn compile_per_app(runtime: &RuntimeOptions) -> Result<Value, crate::compiler::CompileError> {
    compile_per_app_profile(
        json!({"outbounds":[node("proxy", "edge.example.com"),
            {"tag":"direct", "protocol":"freedom", "settings":{}}]}),
        runtime,
    )
}

fn compile_per_app_profile(
    profile: Value,
    runtime: &RuntimeOptions,
) -> Result<Value, crate::compiler::CompileError> {
    let result = compile_profile(
        profile,
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        runtime,
        None,
    )?;
    let mut config: Value = serde_json::from_slice(&result.config).unwrap();
    config["endpoints"] = json!(
        result
            .endpoints
            .iter()
            .map(|e| e.host.clone())
            .collect::<Vec<_>>()
    );
    Ok(config)
}

// Apps sent to the same server or local proxy share one outbound; a second handler for the
// same target would open its own connections to it. Their rules keep the list's order.
#[test]
fn per_app_targets_that_are_the_same_share_one_outbound() {
    let server = json!({"outbounds":[node("proxy", "nl.example.com")]});
    let config = compile_per_app(&per_app_runtime(json!([
        {"process":"curl", "target":"proxy", "proxy":"socks://127.0.0.1:1088"},
        {"process":"telegram", "target":"server", "server": server},
        {"process":"browser", "target":"proxy", "proxy":"socks5://localhost:1088"},
        {"process":"steam", "target":"server", "server": server},
        {"process":"game.exe", "target":"proxy", "proxy":"http://127.0.0.1:1088"},
    ])))
    .unwrap();
    let rules = after_own_subnet_block(&config);
    let listed: Vec<(&Value, &str)> = rules
        .iter()
        .filter(|rule| {
            rule["ruleTag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("elarni-per-app-listed"))
        })
        .map(|rule| (&rule["process"], rule["outboundTag"].as_str().unwrap()))
        .collect();
    let processes: Vec<&Value> = listed.iter().map(|(processes, _)| *processes).collect();
    assert_eq!(
        processes,
        [
            &json!(["curl"]),
            &json!(["game.exe"]),
            &json!(["telegram"]),
            &json!(["browser"]),
            &json!(["steam"]),
        ]
    );
    let tag = |index: usize| listed[index].1;
    // curl and browser use one local proxy, telegram and steam one server.
    assert_eq!(tag(0), tag(3));
    assert_eq!(tag(2), tag(4));
    // Each of them the right one: the local proxy over SOCKS or HTTP, the server's own outbound.
    for (process, protocol) in [
        ("curl", "socks"),
        ("browser", "socks"),
        ("game.exe", "http"),
    ] {
        let outbound = per_app_outbound_of(&config, process);
        assert_eq!(outbound["protocol"], protocol, "{process}");
        assert_eq!(
            outbound["settings"]["servers"],
            json!([{"address": "127.0.0.1", "port": 1088}]),
            "{process}"
        );
    }
    for process in ["telegram", "steam"] {
        let outbound = per_app_outbound_of(&config, process);
        assert_eq!(outbound["protocol"], "vless", "{process}");
        assert_eq!(
            outbound["settings"]["address"], "nl.example.com",
            "{process}"
        );
    }
    // The same address over another protocol is another target.
    let mut distinct = vec![tag(0), tag(1), tag(2)];
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 3, "{listed:?}");
    // One outbound each, in the order of their tags.
    let app_tags: Vec<&str> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|outbound| outbound["tag"].as_str())
        .filter(|tag| tag.starts_with("elarni-app-"))
        .collect();
    assert_eq!(app_tags, distinct);
}

/// The outbounds a per-app config adds for its server and local proxy targets, in its order.
fn per_app_target_outbounds(config: &Value) -> Vec<&Value> {
    config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| {
            outbound["tag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("elarni-app-"))
        })
        .collect()
}

/// The listed per-app rules in the router's order: each rule's programs and its outbound's tag.
fn per_app_rule_tags(config: &Value) -> Vec<(Value, String)> {
    after_own_subnet_block(config)
        .iter()
        .filter(|rule| {
            rule["ruleTag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("elarni-per-app-listed-"))
        })
        .map(|rule| {
            (
                rule["process"].clone(),
                rule["outboundTag"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// The outbound of the listed rule that names `process`.
fn per_app_outbound_of<'a>(config: &'a Value, process: &str) -> &'a Value {
    let (_, tag) = per_app_rule_tags(config)
        .into_iter()
        .find(|(processes, _)| processes.as_array().unwrap().contains(&json!(process)))
        .unwrap();
    outbound(config, &tag)
}

fn server_target(process: &str, address: &str) -> Value {
    json!({"process": process, "target": "server",
        "server": {"outbounds": [node("proxy", address)]}})
}

// The running tunnel takes a per-app change without a restart only while every outbound it keeps
// has the tag and the settings it had (libXray's reload.go). A target's outbound is therefore
// named after its settings, not after its place in the targets list.
#[test]
fn per_app_target_outbounds_do_not_follow_the_targets_order() {
    let nl = server_target("telegram", "nl.example.com");
    let de = server_target("steam", "de.example.com");
    let forward = compile_per_app(&per_app_runtime(json!([nl.clone(), de.clone()]))).unwrap();
    let reversed = compile_per_app(&per_app_runtime(json!([de, nl]))).unwrap();
    assert_eq!(per_app_target_outbounds(&forward).len(), 2);
    assert_eq!(forward["outbounds"], reversed["outbounds"]);
    assert_eq!(per_app_rule_tags(&forward), per_app_rule_tags(&reversed));
    assert_eq!(forward, reversed);
}

// An app that loses its server target leaves the other apps' servers as they were.
#[test]
fn removing_a_per_app_target_keeps_the_other_targets_outbound() {
    let nl = server_target("telegram", "nl.example.com");
    let de = server_target("steam", "de.example.com");
    let both = compile_per_app(&per_app_runtime(json!([nl, de.clone()]))).unwrap();
    let second = compile_per_app(&per_app_runtime(json!([de]))).unwrap();
    assert_eq!(
        per_app_outbound_of(&both, "steam"),
        per_app_outbound_of(&second, "steam")
    );
    let removed = &per_app_outbound_of(&both, "telegram")["tag"];
    assert_eq!(per_app_target_outbounds(&second).len(), 1);
    assert!(
        second["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|outbound| outbound["tag"] != *removed)
    );
}

// A local proxy on another port is another outbound; the running tunnel adds it and closes the
// old one, and the other targets keep theirs.
#[test]
fn a_per_app_proxy_on_another_port_gets_another_outbound() {
    let proxy = |port: u16| json!({"process": "curl", "target": "proxy", "proxy": format!("socks://127.0.0.1:{port}")});
    let nl = server_target("telegram", "nl.example.com");
    let de = server_target("steam", "de.example.com");
    let before = compile_per_app(&per_app_runtime(json!([
        proxy(1088),
        nl.clone(),
        de.clone()
    ])))
    .unwrap();
    let after = compile_per_app(&per_app_runtime(json!([proxy(1089), nl, de]))).unwrap();
    let (old, new) = (
        per_app_outbound_of(&before, "curl"),
        per_app_outbound_of(&after, "curl"),
    );
    assert_eq!(new["settings"]["servers"][0]["port"], 1089);
    assert_ne!(old["tag"], new["tag"]);
    assert!(
        after["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|outbound| outbound["tag"] != old["tag"])
    );
    for process in ["telegram", "steam"] {
        assert_eq!(
            per_app_outbound_of(&before, process),
            per_app_outbound_of(&after, process),
            "{process}"
        );
    }
}

// "Include programs it starts" turns an app's rule X into "children:X", and the editor moves the
// rule's target to the end of the targets (per_app_routing.dart _replaceRule), behind another
// app's. The server keeps its outbound.
#[test]
fn including_the_programs_an_app_starts_keeps_its_servers_outbound() {
    let nl = |app: &str| server_target(app, "nl.example.com");
    let de = server_target("/usr/bin/app", "de.example.com");
    let runtime = |processes: [&str; 2], targets: Value| -> RuntimeOptions {
        serde_json::from_value(json!({"perAppMode": "bypass",
            "perAppProcesses": processes, "perAppTargets": targets}))
        .unwrap()
    };
    let own = compile_per_app(&runtime(
        ["/opt/x", "/usr/bin/app"],
        json!([nl("/opt/x"), de.clone()]),
    ))
    .unwrap();
    let children = compile_per_app(&runtime(
        ["children:/opt/x", "/usr/bin/app"],
        json!([de, nl("children:/opt/x")]),
    ))
    .unwrap();
    assert_eq!(
        per_app_target_outbounds(&own),
        per_app_target_outbounds(&children)
    );
    let tag_of = |config: &Value, process: &str| {
        per_app_outbound_of(config, process)["tag"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let server = tag_of(&own, "/opt/x");
    assert_eq!(tag_of(&children, "/opt/x"), server);
    assert_eq!(tag_of(&children, "children:/opt/x"), server);
    assert_eq!(
        tag_of(&children, "/usr/bin/app"),
        tag_of(&own, "/usr/bin/app")
    );
    assert_ne!(tag_of(&own, "/usr/bin/app"), server);
}

// The tag is "elarni-app-" and 16 hex digits of the outbound's FNV-1a hash without its tag and
// with its secrets replaced, over its JSON with the keys in order; the outbounds follow in the
// order of their tags.
#[test]
fn per_app_target_outbounds_are_named_after_their_settings() {
    use crate::compiler::{PER_APP_NAME_PLACEHOLDER, fnv1a_64};
    // The reference values of 64-bit FNV-1a.
    assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
    let config = compile_per_app(&per_app_runtime(json!([
        server_target("telegram", "nl.example.com"),
        server_target("steam", "de.example.com"),
        {"process": "curl", "target": "proxy", "proxy": "socks://127.0.0.1:1088"},
    ])))
    .unwrap();
    let outbounds = per_app_target_outbounds(&config);
    assert_eq!(outbounds.len(), 3);
    let tags: Vec<&str> = outbounds
        .iter()
        .map(|outbound| outbound["tag"].as_str().unwrap())
        .collect();
    assert!(tags.is_sorted(), "{tags:?}");
    for outbound in outbounds {
        let tag = outbound["tag"].as_str().unwrap();
        let id = tag.strip_prefix("elarni-app-").unwrap();
        assert!(
            id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{tag}"
        );
        let mut settings = outbound.clone();
        settings.as_object_mut().unwrap().remove("tag");
        // The servers' VLESS id and encryption; the local proxy has no secret.
        for pointer in ["/settings/id", "/settings/encryption"] {
            if let Some(secret) = settings.pointer_mut(pointer) {
                *secret = json!(PER_APP_NAME_PLACEHOLDER);
            }
        }
        assert_eq!(
            id,
            format!("{:016x}", fnv1a_64(settings.to_string().as_bytes()))
        );
    }
    // Two servers are two names.
    assert_ne!(
        per_app_outbound_of(&config, "telegram")["tag"],
        per_app_outbound_of(&config, "steam")["tag"]
    );
}

// A name the config already holds is not taken: the outbound gets the first free "-1", "-2", ...
#[test]
fn a_per_app_target_name_the_config_holds_gets_a_suffix() {
    let runtime = per_app_runtime(json!([server_target("telegram", "nl.example.com")]));
    let profile = |names: &[String]| {
        let hosts: serde_json::Map<String, Value> = names
            .iter()
            .map(|name| (name.clone(), json!("192.0.2.1")))
            .collect();
        json!({"outbounds": [node("proxy", "edge.example.com"),
                {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"servers": ["192.0.2.53"], "hosts": hosts}})
    };
    let plain = compile_per_app_profile(profile(&[]), &runtime).unwrap();
    let outbound = per_app_outbound_of(&plain, "telegram");
    let tag = outbound["tag"].as_str().unwrap().to_owned();
    let taken = compile_per_app_profile(profile(std::slice::from_ref(&tag)), &runtime).unwrap();
    let both =
        compile_per_app_profile(profile(&[tag.clone(), format!("{tag}-1")]), &runtime).unwrap();
    for (config, expected) in [(&taken, format!("{tag}-1")), (&both, format!("{tag}-2"))] {
        let mut renamed = per_app_outbound_of(config, "telegram").clone();
        assert_eq!(renamed["tag"], expected.as_str());
        renamed["tag"] = json!(tag);
        assert_eq!(&renamed, outbound);
    }
}

// Outbound tags show in core logs and in the connections data, so a target's tag is no hash over
// its secrets, which would let a reader test guesses of a password: a change of a secret alone
// keeps the tag, while the outbound keeps the secret it is given.
#[test]
fn a_per_app_targets_name_leaves_out_its_secrets() {
    let tls = json!({"network": "raw", "security": "tls",
        "tlsSettings": {"serverName": "peer.example.com"}});
    let shapes = [
        (
            json!({"protocol": "vless", "settings": {"address": "edge.example.com", "port": 443,
                "id": "00000000-0000-4000-8000-000000000001", "encryption": "none",
                "flow": "xtls-rprx-vision"},
                "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                    "serverName": "peer.example.com", "fingerprint": "chrome",
                    "password": "reality-key", "shortId": "0123abcd",
                    "mldsa65Verify": "verify-key"}}}),
            vec![
                "/settings/id",
                "/streamSettings/realitySettings/password",
                "/streamSettings/realitySettings/shortId",
                "/streamSettings/realitySettings/mldsa65Verify",
            ],
        ),
        (
            json!({"protocol": "vmess", "settings": {"vnext": [{"address": "edge.example.com",
                "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000002",
                "security": "auto", "email": "user@example.com"}]}]}, "streamSettings": tls}),
            vec![
                "/settings/vnext/0/users/0/id",
                "/settings/vnext/0/users/0/email",
            ],
        ),
        (
            json!({"protocol": "trojan", "settings": {"servers": [{"address": "edge.example.com",
                "port": 443, "password": "trojan-password"}]}, "streamSettings": tls}),
            vec!["/settings/servers/0/password"],
        ),
        (
            json!({"protocol": "shadowsocks", "settings": {"address": "edge.example.com",
                "port": 8388, "method": "aes-256-gcm", "password": "ss-password"}}),
            vec!["/settings/password"],
        ),
        (
            json!({"protocol": "socks", "settings": {"servers": [{"address": "edge.example.com",
                "port": 1080, "users": [{"user": "socks-user", "pass": "socks-password"}]}]}}),
            vec![
                "/settings/servers/0/users/0/user",
                "/settings/servers/0/users/0/pass",
            ],
        ),
        (
            json!({"protocol": "tuic", "settings": {"address": "edge.example.com", "port": 443,
                "uuid": "00000000-0000-4000-8000-000000000003", "password": "tuic-password"},
                "streamSettings": tls}),
            vec!["/settings/uuid", "/settings/password"],
        ),
        (
            json!({"protocol": "wireguard", "settings": {"secretKey": "wireguard-secret",
                "address": ["10.0.0.2/32"], "peers": [{"endpoint": "edge.example.com:51820",
                "publicKey": "wireguard-peer", "preSharedKey": "wireguard-psk"}]}}),
            vec![
                "/settings/secretKey",
                "/settings/peers/0/publicKey",
                "/settings/peers/0/preSharedKey",
            ],
        ),
    ];
    let compiled = |server: &Value| {
        let config = compile_per_app(&per_app_runtime(json!([{"process": "telegram",
            "target": "server", "server": server}])))
        .unwrap_or_else(|error| panic!("{}: {error}", server["protocol"]));
        per_app_outbound_of(&config, "telegram").clone()
    };
    // The messages name the protocol only: these settings hold credentials.
    for (server, fields) in shapes {
        let first = compiled(&server);
        for pointer in fields {
            let mut changed = server.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("another-secret");
            let outbound = compiled(&changed);
            assert_eq!(
                outbound["tag"], first["tag"],
                "{pointer} of {}",
                server["protocol"]
            );
            assert_eq!(
                outbound.pointer(pointer),
                Some(&json!("another-secret")),
                "{pointer}"
            );
        }
        // The rest of the settings still names it: another port is another name.
        let port = [
            "/settings/port",
            "/settings/servers/0/port",
            "/settings/vnext/0/port",
            "/settings/peers/0/endpoint",
        ]
        .into_iter()
        .find(|pointer| server.pointer(pointer).is_some())
        .unwrap();
        let mut elsewhere = server.clone();
        *elsewhere.pointer_mut(port).unwrap() = if port.ends_with("endpoint") {
            json!("edge.example.com:51821")
        } else {
            json!(4443)
        };
        assert_ne!(
            compiled(&elsewhere)["tag"],
            first["tag"],
            "{}",
            server["protocol"]
        );
    }
}

// Two servers that differ only in a secret (two accounts on one server) hash alike: the later
// target in the targets' order takes the first free suffix, and each app keeps its account.
#[test]
fn per_app_servers_that_differ_only_in_a_secret_get_two_names() {
    let account = |process: &str, password: &str| {
        json!({"process": process, "target": "server", "server": {"outbounds": [{"tag": "proxy",
            "protocol": "trojan", "settings": {"address": "edge.example.com", "port": 443,
            "password": password}, "streamSettings": {"security": "tls"}}]}})
    };
    let alone = compile_per_app(&per_app_runtime(json!([account("telegram", "first")]))).unwrap();
    let name = per_app_outbound_of(&alone, "telegram")["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    // Alone, either account has that name: a new password keeps it.
    let other = compile_per_app(&per_app_runtime(json!([account("telegram", "second")]))).unwrap();
    assert_eq!(
        per_app_outbound_of(&other, "telegram")["tag"],
        name.as_str()
    );
    for (first, second) in [("telegram", "steam"), ("steam", "telegram")] {
        let both = compile_per_app(&per_app_runtime(json!([
            account(first, "first"),
            account(second, "second")
        ])))
        .unwrap();
        let (earlier, later) = (
            per_app_outbound_of(&both, first),
            per_app_outbound_of(&both, second),
        );
        assert_eq!(earlier["tag"], name.as_str(), "{first} first");
        assert_eq!(later["tag"], format!("{name}-1"), "{first} first");
        assert_eq!(earlier["settings"]["password"], "first");
        assert_eq!(later["settings"]["password"], "second");
        assert_eq!(per_app_target_outbounds(&both).len(), 2);
    }
}

// Xray refuses a config with two rules of one tag, and the connections view and the live rule
// reload tell Elarni's per-app rules by their tags, so a provider's rule cannot carry one.
#[test]
fn provider_rule_tags_stay_out_of_the_per_app_names() {
    let tagged = |tag: &str| json!({"type": "field", "domain": [format!("full:{tag}.example")], "outboundTag": "direct", "ruleTag": tag});
    let profile = json!({"outbounds": [node("proxy", "edge.example.com"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [tagged("elarni-per-app-listed-0"), tagged("elarni-per-app-other"),
            tagged("elarni-per-app-dns"), tagged("provider-elarni-per-app-dns"), tagged("ads")]}});
    let per_app: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass", "perAppProcesses": ["curl", "steam"],
        "perAppTargets": [{"process": "steam", "target": "block"}]}))
    .unwrap();
    for (runtime, own) in [
        (RuntimeOptions::default(), vec![]),
        (
            per_app,
            vec![
                "elarni-per-app-dns",
                "elarni-per-app-listed-0",
                "elarni-per-app-listed-1",
                "elarni-per-app-other",
            ],
        ),
    ] {
        let result = compile_profile(
            profile.clone(),
            None,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        let config: Value = serde_json::from_slice(&result.config).unwrap();
        let rules = config["routing"]["rules"].as_array().unwrap();
        let tag_of = |domain: &str| {
            rules
                .iter()
                .find(|rule| rule["domain"] == json!([format!("full:{domain}.example")]))
                .unwrap()["ruleTag"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        // A provider's own rules keep a name, away from Elarni's and from each other's.
        assert_eq!(tag_of("ads"), "ads");
        assert_eq!(
            tag_of("provider-elarni-per-app-dns"),
            "provider-elarni-per-app-dns"
        );
        let mut tags: Vec<&str> = rules
            .iter()
            .filter_map(|rule| rule["ruleTag"].as_str())
            .collect();
        let generated: Vec<&str> = rules
            .iter()
            .filter(|rule| rule.get("domain").is_none())
            .filter_map(|rule| rule["ruleTag"].as_str())
            .collect();
        assert_eq!(generated, own);
        assert_eq!(
            tags.iter()
                .filter(|tag| tag.starts_with("elarni-per-app-"))
                .count(),
            own.len(),
            "{tags:?}"
        );
        let count = tags.len();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), count, "{tags:?}");
        assert_eq!(count, own.len() + 5);
    }
    // Xray reads the key in any case, so another spelling would pass by the check.
    let mut miscased = profile.clone();
    miscased["routing"]["rules"][0] = json!({"type": "field", "domain": ["full:a.example"],
        "outboundTag": "direct", "RuleTag": "elarni-per-app-other"});
    assert!(
        compile_profile(
            miscased,
            None,
            1080,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
            None
        )
        .is_err()
    );
}

// Each listed app can have its own target; the others keep the mode's.
#[test]
fn per_app_targets_send_each_listed_app_to_its_own_outbound() {
    let server = json!({"outbounds":[node("proxy", "nl.example.com"), {"tag":"direct", "protocol":"freedom", "settings":{}}]});
    let config = compile_per_app(&per_app_runtime(json!([
        {"process":"game.exe", "target":"block"},
        {"process":"telegram", "target":"server", "server": server},
        {"process":"browser", "target":"proxy", "proxy":"socks://127.0.0.1:1088"},
        {"process":"steam", "target":"routing"},
    ])))
    .unwrap();
    let rules = after_own_subnet_block(&config);
    let reentry = rules[0]["outboundTag"].as_str().unwrap();
    assert_eq!(rules[0]["port"], 53);
    let target = |process: &str| {
        let rule = rules
            .iter()
            .find(|rule| rule["process"] == json!([process]))
            .unwrap();
        assert_eq!(rule["inboundTag"], json!(["elarni-tun"]));
        rule["outboundTag"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        outbound(&config, &target("game.exe"))["protocol"],
        "blackhole"
    );
    assert_eq!(target("steam"), reentry);
    // Xray refuses two rules with one tag.
    let tags: Vec<&str> = rules
        .iter()
        .filter_map(|rule| rule["ruleTag"].as_str())
        .collect();
    let unique: std::collections::HashSet<&&str> = tags.iter().collect();
    assert_eq!(unique.len(), tags.len(), "{tags:?}");
    // Unlisted targets keep the mode's: bypass sends them directly.
    assert_eq!(target("curl"), "elarni-direct");
    let nl = outbound(&config, &target("telegram"));
    assert_eq!(
        (nl["protocol"].as_str(), nl["settings"]["address"].as_str()),
        (Some("vless"), Some("nl.example.com"))
    );
    assert!(nl["tag"] != "proxy" && nl["tag"] != "elarni-proxy");
    let local = outbound(&config, &target("browser"));
    assert_eq!(local["protocol"], "socks");
    assert_eq!(
        local["settings"]["servers"],
        json!([{"address":"127.0.0.1", "port":1088}])
    );
    assert_eq!(rules.last().unwrap()["outboundTag"], "proxy");
    let remaining = rules
        .iter()
        .position(|rule| {
            rule["inboundTag"] == json!(["elarni-tun"])
                && rule.get("process").is_none()
                && rule.get("port").is_none()
        })
        .unwrap();
    assert!(
        rules[..remaining]
            .iter()
            .filter(|rule| rule.get("process").is_some())
            .count()
            == 5
    );
    assert_eq!(rules[remaining]["outboundTag"], reentry);
    // The other server's address is pinned like the selected one's.
    assert!(
        config["endpoints"]
            .as_array()
            .unwrap()
            .contains(&json!("nl.example.com"))
    );
    // A mode that is off ignores targets.
    let mut off = per_app_runtime(json!([{"process":"game.exe", "target":"block"}]));
    off.per_app_mode = crate::model::PerAppMode::Off;
    assert!(
        compile_per_app(&off).unwrap()["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("process").is_none())
    );
}

// "-1" names the owner of a flow the lookup could not find. In "Only listed" that flow
// could belong to a listed app, so it must not go direct.
#[test]
fn only_listed_keeps_unattributed_flows_in_the_tunnel() {
    use crate::model::PerAppMode;
    let mut runtime = per_app_runtime(json!([
        {"process":"curl", "target":"direct"}, {"process":"game.exe", "target":"block"},
        {"process":"telegram", "target":"direct"}, {"process":"browser", "target":"direct"},
        {"process":"steam", "target":"direct"},
    ]));
    runtime.per_app_mode = PerAppMode::ProxyOnly;
    let config = compile_per_app(&runtime).unwrap();
    let rules = after_own_subnet_block(&config);
    let reentry = &rules[0]["outboundTag"];
    let miss = rules
        .iter()
        .find(|rule| rule["process"] == json!(["-1"]))
        .unwrap();
    assert_eq!(miss["inboundTag"], json!(["elarni-tun"]));
    assert_eq!(miss["outboundTag"], *reentry);
    // Unlisted apps still go direct.
    assert_eq!(
        rules
            .iter()
            .find(|rule| rule["inboundTag"] == json!(["elarni-tun"])
                && rule.get("process").is_none()
                && rule.get("port").is_none())
            .unwrap()["outboundTag"],
        "elarni-direct"
    );
    // Bypass already proxies what no rule names.
    runtime.per_app_mode = PerAppMode::Bypass;
    let config = compile_per_app(&runtime).unwrap();
    assert!(
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| !rule["process"]
                .as_array()
                .is_some_and(|names| names.contains(&json!("-1"))))
    );
}

#[test]
fn per_app_targets_refuse_what_they_cannot_honour() {
    let chained = json!({"outbounds":[{"tag":"hop", "protocol":"vless", "settings": node("x", "nl.example.com")["settings"],
        "streamSettings":{"sockopt":{"dialerProxy":"direct"}}}, {"tag":"direct", "protocol":"freedom", "settings":{}}]});
    for targets in [
        json!([{"process":"notlisted", "target":"block"}]),
        json!([{"process":"curl", "target":"block"}, {"process":"curl", "target":"direct"}]),
        json!([{"process":"curl", "target":"tor"}]),
        json!([{"process":"curl", "target":"server"}]),
        json!([{"process":"curl", "target":"block", "proxy":"socks://127.0.0.1:1088"}]),
        json!([{"process":"curl", "target":"server", "server": chained}]),
        json!([{"process":"curl", "target":"server", "server": {"outbounds":[{"tag":"direct", "protocol":"freedom", "settings":{}}]}}]),
        json!([{"process":"curl", "target":"proxy", "proxy":"socks://192.0.2.1:1080"}]),
        json!([{"process":"curl", "target":"proxy", "proxy":"socks://user:pass@127.0.0.1:1088"}]),
        json!([{"process":"curl", "target":"proxy", "proxy":"ftp://127.0.0.1:21"}]),
        json!([{"process":"curl", "target":"proxy", "proxy":"socks://127.0.0.1"}]),
        // Elarni's own SOCKS listener would loop.
        json!([{"process":"curl", "target":"proxy", "proxy":"socks://127.0.0.1:1080"}]),
    ] {
        assert!(
            compile_per_app(&per_app_runtime(targets.clone())).is_err(),
            "{targets}"
        );
    }
    assert!(
        serde_json::from_value::<RuntimeOptions>(
            json!({"perAppTargets":[{"process":"curl", "target":"block", "extra":1}]})
        )
        .is_err()
    );
    // Credentials in a server target stay out of debug output.
    let runtime = per_app_runtime(
        json!([{"process":"curl", "target":"server", "server": node("proxy", "nl.example.com")}]),
    );
    assert!(!format!("{runtime:?}").contains("00000000-0000-4000-8000-000000000001"));
    assert!(
        compile_per_app(&runtime).is_ok(),
        "a bare outbound is a server target too"
    );
}

// The apps name a chained server as the reason, so the user knows which target to change;
// any other server a target cannot use stays an invalid outbound.
#[test]
fn a_chained_per_app_server_is_refused_as_chained() {
    use crate::compiler::CompileError;
    let settings = node("x", "nl.example.com")["settings"].clone();
    let profile = json!({"outbounds":[{"tag":"hop", "protocol":"vless", "settings": settings,
        "streamSettings":{"sockopt":{"dialerProxy":"direct"}}}, {"tag":"direct", "protocol":"freedom", "settings":{}}]});
    let bare = json!({"protocol":"vless", "settings": settings, "streamSettings":{"sockopt":{"dialerProxy":"hop"}}});
    let compile = |server: Value| {
        compile_per_app(&per_app_runtime(
            json!([{"process":"curl", "target":"server", "server": server}]),
        ))
    };
    for server in [profile, bare] {
        let result = compile(server.clone());
        assert!(
            matches!(result, Err(CompileError::PerAppTargetChained)),
            "{server}: {result:?}"
        );
    }
    for server in [
        json!({"outbounds":[]}),
        json!({"outbounds":[{"tag":"direct", "protocol":"freedom", "settings":{}}]}),
    ] {
        let result = compile(server.clone());
        assert!(
            matches!(result, Err(CompileError::InvalidOutbound)),
            "{server}: {result:?}"
        );
    }
}

#[test]
fn tcp_probe_eligibility_uses_the_endpoint_transport() {
    for (protocol, stream, supported) in [
        ("vless", json!({}), true),
        ("vmess", json!({"network": "tcp"}), true),
        ("trojan", json!({"network": "ws"}), true),
        ("shadowsocks", json!({"network": "raw"}), true),
        ("socks", json!({}), true),
        ("http", json!({}), true),
        ("vless", json!({"network": "websocket"}), true),
        ("vless", json!({"network": "httpupgrade"}), true),
        ("vless", json!({"network": "grpc"}), true),
        ("vless", json!({"method": null, "network": "grpc"}), true),
        ("vless", json!({"method": null, "network": "kcp"}), false),
        ("vless", json!({"network": "kcp"}), false),
        ("vless", json!({"network": "mKCP"}), false),
        ("vless", json!({"network": "quic"}), false),
        ("vless", json!({"network": "unknown"}), false),
        ("vless", json!({"network": "hysteria"}), false),
        ("hysteria", json!({}), false),
        ("hysteria", json!({"network": "hysteria"}), false),
        ("tuic", json!({}), false),
        ("shadowquic", json!({}), false),
        ("vless", json!({"network": "raw", "method": "kcp"}), false),
        ("vless", json!({"network": "kcp", "method": "raw"}), true),
        (
            "vless",
            json!({"network": "xhttp", "security": "tls", "tlsSettings": {"alpn": ["h3"]}}),
            false,
        ),
        (
            "vless",
            json!({"network": "splithttp", "security": "tls", "tlsSettings": {"alpn": ["h3"]}}),
            false,
        ),
        (
            "vless",
            json!({"network": "xhttp", "security": "tls", "tlsSettings": {"alpn": ["h2", "h3"]}}),
            true,
        ),
        (
            "vless",
            json!({"network": "xhttp", "security": "reality", "tlsSettings": {"alpn": ["h3"]}}),
            true,
        ),
    ] {
        let mut outbound = node("edge", "edge.example.com");
        outbound["protocol"] = json!(protocol);
        outbound["streamSettings"] = stream.clone();
        let endpoints =
            crate::profile::profile_endpoints(&json!({"outbounds": [outbound]})).unwrap();
        assert_eq!(
            serde_json::to_value(&endpoints[0]).unwrap()["supportsTcpProbe"],
            supported,
            "{protocol} {stream}"
        );
    }
    for protocol in ["wireguard", "amneziawg"] {
        let config = json!({"outbounds": [{"protocol": protocol, "settings": {"peers": [{"endpoint": "edge.example.com:51820"}]}}]});
        assert!(!crate::profile::profile_endpoints(&config).unwrap()[0].supports_tcp_probe);
    }
    let mut destination = node("destination", "destination.example.com");
    destination["proxySettings"] = json!({"tag": "edge"});
    let mut edge = node("edge", "edge.example.com");
    edge["streamSettings"]["network"] = json!("kcp");
    let endpoints =
        crate::profile::profile_endpoints(&json!({"outbounds": [destination, edge]})).unwrap();
    let physical = endpoints.iter().find(|endpoint| endpoint.physical).unwrap();
    assert_eq!(physical.host, "edge.example.com");
    assert!(!physical.supports_tcp_probe);
}

#[test]
fn provider_default_and_address_family_survive_without_overrides() {
    let source = node("default", "2001:db8::1");
    let config = compile(
        json!({"outbounds": [source.clone()], "dns": {"servers": ["2001:db8::53"]}}),
        None,
    );
    assert_eq!(config["outbounds"][0], source);
    assert!(config["outbounds"][0].get("targetStrategy").is_none());
    assert_eq!(config["dns"]["servers"], json!(["2001:db8::53"]));
    let last = config["routing"]["rules"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    assert_eq!(last["outboundTag"], "default");
    assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
}

#[test]
fn clash_select_groups_resolve_nested_user_choices_without_mutating_members() {
    let mut profile = json!({"outbounds": [node("one", "one.example.com"), node("two", "two.example.com"),
        {"tag": "PROXY", "protocol": "blackhole"}, {"tag": "NESTED", "protocol": "blackhole"}],
        "elarniGroups": [
            {"name": "PROXY", "type": "select", "options": ["one", "NESTED"], "selected": "NESTED"},
            {"name": "NESTED", "type": "select", "options": ["two"], "selected": "two"}],
        "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}});
    let compiled = compile(profile.clone(), None);
    assert_eq!(
        compiled["outbounds"][0]["settings"]["address"],
        "one.example.com"
    );
    assert_eq!(
        compiled["outbounds"][2]["settings"]["address"],
        "two.example.com"
    );
    assert_eq!(compiled["outbounds"][2]["tag"], "PROXY");
    assert!(compiled.get("elarniGroups").is_none());
    profile["elarniGroups"][1]["options"] = json!(["PROXY"]);
    profile["elarniGroups"][1]["selected"] = json!("PROXY");
    assert!(compile_with(profile, None, &RuntimeOptions::default()).is_err());
}

#[test]
fn fake_dns_servers_enable_sniffing_in_any_case() {
    // Xray normalizes via net.ParseAddress and url.Parse (which percent-encodes non-ASCII
    // runes before strings.EqualFold), so ASCII case variants match FakeDNS while Kelvin-sign
    // and long-s spellings fall through to UDP and must not enable FakeDNS sniffing.
    for name in ["FakeDNS", "[FakeDNS]", " FAKEDNS# "] {
        for server in [json!(name), json!({"address": name})] {
            let profile = json!({"outbounds": [node("server", "server.example.com")], "dns": {"servers": [server]},
                "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 256}]});
            assert_eq!(
                compile(profile, None)["inbounds"][0]["sniffing"],
                json!({"enabled": true, "destOverride": ["fakedns", "http", "tls", "quic"], "routeOnly": true}),
                "{name}"
            );
        }
    }
    for name in ["fa\u{212A}edns", "[fa\u{212A}edns]", "fakedn\u{017F}"] {
        for server in [json!(name), json!({"address": name})] {
            let profile = json!({"outbounds": [node("server", "server.example.com")], "dns": {"servers": [server]},
                "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 256}]});
            assert_eq!(
                compile(profile, None)["inbounds"][0]["sniffing"],
                json!({"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}),
                "{name} must not enable FakeDNS sniffing"
            );
        }
    }
}

#[test]
fn provider_dns_inherits_independently_of_app_routing_rules() {
    let profile = json!({"outbounds": [node("server", "server.example.com")], "dns": {"servers": ["fakedns", "2001:db8::53"]},
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 256}]});
    let routes: RouteModel = serde_json::from_value(json!({"rules": [{"action": "block", "domains": ["full:blocked.example.com"], "ips": []}], "dnsServers": ["192.0.2.53"]})).unwrap();
    let inherited = compile(profile.clone(), Some(&routes));
    assert_eq!(
        inherited["dns"]["servers"],
        json!(["fakedns", "2001:db8::53"])
    );
    assert_eq!(
        inherited["inbounds"][0]["sniffing"],
        json!({"enabled": true, "destOverride": ["fakedns", "http", "tls", "quic"], "routeOnly": true})
    );
    for (mode, expected) in [
        (crate::model::ProfileDnsMode::Routing, "192.0.2.53"),
        (crate::model::ProfileDnsMode::Default, "1.1.1.1"),
    ] {
        let options = RuntimeOptions {
            profile_dns_mode: mode,
            ..RuntimeOptions::default()
        };
        let compiled = compile_with(profile.clone(), Some(&routes), &options).unwrap();
        let config: Value = serde_json::from_slice(&compiled.config).unwrap();
        assert_eq!(config["dns"]["servers"], json!([expected]));
        assert!(config.get("fakedns").is_none());
        assert!(
            config["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["domain"] == json!(["full:blocked.example.com"]))
        );
    }
}

/// The core takes a resolver with a scheme it does not know for a host name, port and scheme included,
/// and does not start with "192.0.2.53:53".
#[test]
fn provider_resolvers_reach_the_core_in_a_form_it_reads() {
    let servers = |servers: Value| {
        let profile = json!({"outbounds": [node("server", "server.example.com")], "dns": {"servers": servers}});
        compile(profile, None)["dns"]["servers"].clone()
    };
    let with_port = |host: &str, port: u16| json!({"address": host, "port": port});
    for (written, read) in [
        (json!("udp://192.0.2.53"), json!("192.0.2.53")),
        (
            json!("udp://192.0.2.53:5353"),
            with_port("192.0.2.53", 5353),
        ),
        (json!("UDP://192.0.2.53:53/"), with_port("192.0.2.53", 53)),
        (json!("[ udp://192.0.2.53 ]"), json!("192.0.2.53")),
        (
            json!("udp://[2001:db8::53]:5353"),
            with_port("2001:db8::53", 5353),
        ),
        (json!("udp://[2001:db8::53]"), json!("2001:db8::53")),
        (
            json!("udp://dns.example:5353"),
            with_port("dns.example", 5353),
        ),
        (json!("192.0.2.53:53"), with_port("192.0.2.53", 53)),
        (json!("[2001:db8::53]:53"), with_port("2001:db8::53", 53)),
        (json!("dns.example:53"), with_port("dns.example", 53)),
        (json!("[2001:db8::53]"), json!("2001:db8::53")),
        (json!("\u{a0}192.0.2.53"), json!("192.0.2.53")),
        (json!("tcp://192.0.2.53:54 "), json!("tcp://192.0.2.53:54")),
        (
            json!({"address": " https://dns.example:/a%2Fb/My Phone", "timeoutMs": 900}),
            json!({"address": "https://dns.example/a%2Fb/My%20Phone", "timeoutMs": 900}),
        ),
        // Hosts named like a scheme.
        (json!("tcp:5353"), with_port("tcp", 5353)),
        (json!("https:5353"), with_port("https", 5353)),
        (json!("h2c:5353"), with_port("h2c", 5353)),
        (
            json!({"address": "udp://192.0.2.53", "port": 5353, "domains": ["domain:a.example"]}),
            json!({"address": "192.0.2.53", "port": 5353, "domains": ["domain:a.example"]}),
        ),
        (
            json!({"address": "udp://192.0.2.53:54", "port": 5353, "skipFallback": true}),
            json!({"address": "192.0.2.53", "port": 54, "skipFallback": true}),
        ),
    ] {
        assert_eq!(
            servers(json!([written, "192.0.2.1"])),
            json!([read, "192.0.2.1"]),
            "{written}"
        );
    }
    for kept in [
        json!("192.0.2.53"),
        json!("dns.example"),
        json!(" FakeDNS "),
        json!("tcp://dns.example:53"),
        json!("HTTPS://dns.example/dns-query"),
        json!(" h2c://192.0.2.53/dns-query"),
        with_port("192.0.2.53", 5353),
    ] {
        assert_eq!(servers(json!([kept])), json!([kept]));
    }
    let own = servers(json!([]));
    assert_eq!(own.as_array().unwrap().len(), 1);
    for unknown in [
        "",
        "tls://192.0.2.53",
        "tls://192.0.2.53:853",
        "doq://dns.example",
        "h3://dns.example/dns-query",
        "http://192.0.2.53/dns-query",
        "dhcp://auto",
        "sdns://AgcAAAAAAAAA",
        "udp://",
        "udp://192.0.2.53:0",
        "udp://192.0.2.53:65536",
        "udp://192.0.2.53/dns-query",
        "udp:192.0.2.53",
        "192.0.2.53#53",
        "192.0.2.53/dns-query",
        "::1:65535:1:2:3:4:5:6:7",
        // Without the port the core would ask the system resolver, outside the tunnel, or FakeDNS.
        "localhost:53",
        "udp://localhost",
        "udp://LocalHost:53",
        "udp://fakedns",
    ] {
        for unknown in [json!(unknown), json!({"address": unknown})] {
            assert_eq!(
                servers(json!([unknown, "192.0.2.1"])),
                json!(["192.0.2.1"]),
                "{unknown}"
            );
            assert_eq!(servers(json!([unknown])), own, "{unknown}");
        }
    }
}

/// The core trims an address, so record types other than A and AAAA go to that server as well.
#[test]
fn a_resolver_with_space_around_it_is_forwarded_to_as_well() {
    for address in [
        "\u{a0}https://192.0.2.53/dns-query",
        "\u{a0}h2c://192.0.2.53/dns-query",
        "\u{a0}tcp://192.0.2.53",
        "\u{a0}192.0.2.53",
    ] {
        let config = compile(
            json!({"outbounds": [node("server", "server.example.com")], "dns": {"servers": [address]}}),
            None,
        );
        let forwarder = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["protocol"] == "dns")
            .unwrap();
        assert_eq!(
            forwarder["settings"]["address"], "192.0.2.53",
            "{address:?}"
        );
    }
}

// Xray's "localhost" server, and a DNS block with no servers at all, ask the system
// resolver over a socket the platform keeps outside the tunnel: the ISP's DNS.
#[test]
fn inherited_provider_dns_never_uses_the_system_resolver() {
    // "+local" schemes dial outside routing too; plain tcp:// is routed, and quic:// is no scheme the
    // core knows.
    // Xray's net.ParseAddress strips one enclosing `[...]` pair and boundary whitespace,
    // and url.Parse omits an empty trailing `#`, so all normalized spellings must be stripped.
    let profile = json!({"outbounds": [node("server", "server.example.com")],
    "dns": {"servers": [
        "localhost",
        "[localhost]",
        " localhost ",
        "[ localhost ]",
        "\tLOCALHOST\n",
        "localhost#",
        "[localhost#]",
        {"address": "LocalHost", "domains": ["geosite:private"]},
        {"address": "[localhost]", "domains": ["geosite:private"]},
        {"address": " localhost ", "domains": ["geosite:private"]},
        "192.0.2.53",
        "tcp+local://192.0.2.54",
        "[tcp+local://192.0.2.54]",
        " tcp+local://192.0.2.54 ",
        {"address": "HTTPS+Local://dns.example/dns-query"},
        {"address": "[ https+local://dns.example/dns-query ]"},
        "h2c+local://dns.example/dns-query",
        "[h2c+local://dns.example/dns-query]",
        "quic+local://dns.example",
        " \tquic+local://dns.example\n ",
        "quic://dns.example",
        {"address": "[ QUIC://192.0.2.56:853 ]"},
        "tcp://192.0.2.55"
    ]}});
    assert_eq!(
        compile(profile, None)["dns"]["servers"],
        json!(["192.0.2.53", "tcp://192.0.2.55"])
    );
    for dns in [
        json!({"servers": ["localhost"], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": ["[localhost]"], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": [" localhost "], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": ["[ localhost# ]"], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": [{"address": "[localhost]"}], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": ["tcp+local://192.0.2.54"], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": ["[https+local://dns.example/dns-query]"], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": ["quic://dns.example"], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"servers": [], "hosts": {"private.provider": "192.0.2.3"}}),
        json!({"hosts": {"private.provider": "192.0.2.3"}}),
    ] {
        let profile = json!({"outbounds": [node("server", "private.provider")], "dns": dns});
        let config = compile(profile, None);
        let servers = config["dns"]["servers"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            !servers.is_empty(),
            "{dns}: no servers means the system resolver"
        );
        assert!(
            servers.iter().all(|server| {
                let address = server.as_str().or(server["address"].as_str()).unwrap_or("");
                !address.to_ascii_lowercase().contains("localhost")
                    && !address.to_ascii_lowercase().contains("+local")
                    && !address.starts_with("quic")
            }),
            "{dns}: {servers:?}"
        );
        assert_eq!(
            config["dns"]["hosts"]["private.provider"],
            json!("192.0.2.3"),
            "{dns}"
        );
    }

    // Non-ASCII long-s spelling is percent-encoded by Go url.Parse ("localho%C5%BFt"), so Xray
    // treats it as a routed UDP resolver rather than NewLocalNameServer and Rust must retain it.
    let unicode_resolver = json!({
        "outbounds": [node("server", "server.example.com")],
        "dns": {"servers": ["localho\u{017F}t"]}
    });
    assert_eq!(
        compile(unicode_resolver, None)["dns"]["servers"],
        json!(["localho\u{017F}t"])
    );

    // Normalized FakeDNS spellings (`[fakedns]`, `" fakedns "`, `[ FakeDNS# ]`) must still
    // trigger FakeDNS sniffing so the inbound sniffer matches Xray's FakeDNS server selection.
    for fake in [
        json!("[fakedns]"),
        json!(" fakedns "),
        json!("[ FakeDNS# ]"),
        json!({"address": "[fakedns]"}),
    ] {
        let profile = json!({
            "outbounds": [node("server", "server.example.com")],
            "dns": {"servers": [fake.clone(), "192.0.2.53"]},
            "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 256}]
        });
        let config = compile(profile, None);
        assert_eq!(
            config["inbounds"][0]["sniffing"],
            json!({"enabled": true, "destOverride": ["fakedns", "http", "tls", "quic"], "routeOnly": true}),
            "{fake} did not enable FakeDNS sniffing"
        );
    }
}

// The provider's hosts may be the only address of its own servers in every mode
// that replaces its DNS servers.
#[test]
fn provider_hosts_survive_every_dns_mode_that_replaces_its_servers() {
    let profile = json!({"outbounds": [node("server", "private.provider")],
        "dns": {"servers": ["192.0.2.53"], "hosts": {"private.provider": "192.0.2.3"}}});
    let routes: RouteModel = serde_json::from_value(
        json!({"rules": [], "dnsServers": ["198.51.100.53"], "staticHosts": {"private.provider": ["198.51.100.3"]}}),
    )
    .unwrap();
    for mode in [
        crate::model::ProfileDnsMode::Routing,
        crate::model::ProfileDnsMode::Default,
    ] {
        let options = RuntimeOptions {
            profile_dns_mode: mode,
            ..RuntimeOptions::default()
        };
        for (routes, expected) in [
            (None, json!("192.0.2.3")),
            (Some(&routes), json!(["198.51.100.3"])),
        ] {
            let compiled = compile_with(profile.clone(), routes, &options).unwrap();
            let config: Value = serde_json::from_slice(&compiled.config).unwrap();
            assert_ne!(config["dns"]["servers"], json!(["192.0.2.53"]), "{mode:?}");
            assert_eq!(
                config["dns"]["hosts"]["private.provider"], expected,
                "{mode:?}"
            );
        }
    }
}

// Imported routing profiles always carry a DNS policy; the fallback route models
// above do not, so only an enabled profile takes DNS over from the provider.
#[test]
fn enabled_routing_profile_dns_outranks_provider_dns_and_keeps_provider_hosts() {
    let profile = json!({"outbounds": [node("server", "private.provider")],
        "dns": {"servers": ["fakedns", "192.0.2.53"], "hosts": {"private.provider": "192.0.2.3", "shared.example.com": "192.0.2.4"}},
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 256}]});
    let routes: RouteModel = serde_json::from_value(json!({"rules": [], "dnsServers": ["198.51.100.53", "203.0.113.53"],
        "staticHosts": {"shared.example.com": ["198.51.100.4"]},
        "dnsPolicy": {"remote": {"address": "198.51.100.53"}, "domestic": {"address": "203.0.113.53"}}})).unwrap();
    let config = compile(profile.clone(), Some(&routes));
    assert_eq!(
        config["dns"]["servers"],
        json!([{"address": "198.51.100.53", "timeoutMs": 2000}, {"address": "203.0.113.53"}])
    );
    assert_eq!(
        config["dns"]["hosts"]["shared.example.com"],
        json!(["198.51.100.4"])
    );
    assert!(config.get("fakeDns").is_none());
    assert!(
        !config["inbounds"][0]["sniffing"]["destOverride"]
            .as_array()
            .is_some_and(|sniffers| sniffers.contains(&json!("fakedns")))
    );
    // The provider's hosts may be the only address of its own servers.
    assert_eq!(config["dns"]["hosts"]["private.provider"], "192.0.2.3");
    assert_eq!(
        crate::profile::profile_endpoints(&config).unwrap()[0].addresses,
        vec!["192.0.2.3"]
    );
    let mut invalid = profile;
    invalid["dns"]["hosts"] = json!(["192.0.2.3"]);
    assert!(compile_with(invalid, Some(&routes), &RuntimeOptions::default()).is_err());
}

#[test]
fn profile_runtime_fragmentation_and_mux_apply_without_forcing_ipv4() {
    let options = RuntimeOptions {
        fragmentation_enabled: true,
        fragment_packets: "1-3".into(),
        fragment_length: "50-150".into(),
        fragment_interval: "2-5".into(),
        mux_enabled: true,
        ..RuntimeOptions::default()
    };
    let compiled = compile_with(
        json!({"outbounds": [node("server", "server.example.com")]}),
        None,
        &options,
    )
    .unwrap();
    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    let client = &config["outbounds"][0];
    assert_eq!(client["mux"]["enabled"], true);
    let fragment_tag = &client["streamSettings"]["sockopt"]["dialerProxy"];
    let helper = outbound(&config, fragment_tag.as_str().unwrap());
    assert_eq!(
        helper["settings"]["fragment"],
        json!({"packets":"1-3", "length":"50-150", "interval":"2-5"})
    );
    assert_eq!(helper["settings"]["domainStrategy"], "AsIs");
    assert!(compiled.endpoints[0].physical);
    for invalid in ["0", "200-100", "1-65536", "1-2-3", "-1"] {
        let mut bad = options.clone();
        bad.fragment_length = invalid.into();
        assert!(
            compile_with(
                json!({"outbounds": [node("server", "server.example.com")]}),
                None,
                &bad
            )
            .is_err()
        );
    }
}

// Xray resolves a dial strategy through its own DNS, which the tunnel routes
// through this same server; the platform's lookup must replace it.
#[test]
fn servers_dialed_with_a_domain_strategy_use_the_platform_lookup() {
    let fragmented = RuntimeOptions {
        fragmentation_enabled: true,
        ..RuntimeOptions::default()
    };
    let mut socket = node("server", "server.example.com");
    socket["streamSettings"]["sockopt"] = json!({"domainStrategy": "UseIPv6"});
    for (outbound, runtime, preferred, pinned) in [
        (
            node("server", "server.example.com"),
            &fragmented,
            Some(PreferredIp::Ipv4),
            true,
        ),
        (
            node("server", "server.example.com"),
            &fragmented,
            Some(PreferredIp::Ipv6),
            true,
        ),
        (socket, &RuntimeOptions::default(), None, true),
        (
            node("server", "server.example.com"),
            &fragmented,
            None,
            false,
        ),
    ] {
        let compiled = compile_profile(
            json!({"outbounds": [outbound]}),
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            runtime,
            preferred,
        )
        .unwrap();
        let path = compiled.endpoints[0].address_path.clone();
        let prepared = crate::profile::prepare_config(
            serde_json::from_slice(&compiled.config).unwrap(),
            &[(path.clone(), "192.0.2.10".into())].into(),
            &Default::default(),
            false,
            &Default::default(),
        )
        .unwrap();
        let address = if pinned {
            "192.0.2.10"
        } else {
            "server.example.com"
        };
        assert_eq!(prepared.pointer(&path).unwrap(), address, "{preferred:?}");
        assert_eq!(
            prepared["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
            "peer.example.com"
        );
    }
}

// Common provider profiles pair a fragmentable primary with WS, chained or
// Trojan backups; those backups connect without fragments, and so does a primary.
#[test]
fn fragmentation_skips_backups_that_cannot_carry_it() {
    let options = RuntimeOptions {
        fragmentation_enabled: true,
        mux_enabled: true,
        ..RuntimeOptions::default()
    };
    let mut ws = node("ws", "ws.example.com");
    ws["streamSettings"]["network"] = json!("ws");
    let mut chained = node("chained", "chained.example.com");
    chained["proxySettings"] = json!({"tag": "ws"});
    let mut trojan = node("trojan", "trojan.example.com");
    trojan["protocol"] = json!("trojan");
    let backups = [ws, chained, trojan];
    let mut outbounds = vec![node("primary", "primary.example.com")];
    outbounds.extend(backups.iter().cloned());
    let compiled = compile_with(json!({"outbounds": outbounds}), None, &options).unwrap();
    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    let tagged = |tag: &str| outbound(&config, tag).clone();
    assert!(tagged("primary")["streamSettings"]["sockopt"]["dialerProxy"].is_string());
    for backup in &backups {
        let tag = backup["tag"].as_str().unwrap();
        let mut stream = backup["streamSettings"].clone();
        if tag == "chained" {
            stream["sockopt"] = json!({"dialerProxy": "ws"});
        }
        assert_eq!(tagged(tag)["streamSettings"], stream, "{tag}");
    }
    assert_eq!(tagged("ws")["mux"]["enabled"], true);
    // A primary that cannot carry fragments connects without them; mux still applies.
    let reversed = json!({"outbounds": backups.iter().rev().cloned().collect::<Vec<_>>()});
    let compiled = compile_with(reversed.clone(), None, &options).unwrap();
    let unfragmented: Value = serde_json::from_slice(&compiled.config).unwrap();
    let outbounds = unfragmented["outbounds"].as_array().unwrap();
    assert_eq!(outbounds[0]["tag"], "trojan");
    for backup in &backups {
        let tag = backup["tag"].as_str().unwrap();
        let mut stream = backup["streamSettings"].clone();
        if tag == "chained" {
            stream["sockopt"] = json!({"dialerProxy": "ws"});
        }
        let outbound = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == tag)
            .unwrap();
        assert_eq!(outbound["streamSettings"], stream, "{tag}");
    }
    assert!(
        !outbounds
            .iter()
            .any(|outbound| outbound["settings"]["fragment"].is_object())
    );
    let ws = outbounds
        .iter()
        .find(|outbound| outbound["tag"] == "ws")
        .unwrap();
    assert_eq!(ws["mux"]["enabled"], true);
    // Invalid fragment settings are still refused.
    let invalid = RuntimeOptions {
        fragment_length: "0".into(),
        ..options
    };
    assert!(matches!(
        compile_with(reversed, None, &invalid),
        Err(crate::compiler::CompileError::InvalidFragmentation)
    ));
}

#[test]
fn fragmentation_follows_the_selected_group_member_not_the_first_outbound() {
    let options = RuntimeOptions {
        fragmentation_enabled: true,
        ..RuntimeOptions::default()
    };
    let mut trojan = node("B", "trojan.example.com");
    trojan["protocol"] = json!("trojan");
    let profile = |members: [Value; 2], selected: &str| {
        let options: Vec<Value> = members.iter().map(|member| member["tag"].clone()).collect();
        json!({
            "outbounds": [members[0], members[1], {"tag": "PROXY", "protocol": "blackhole"}],
            "elarniGroups": [{"name": "PROXY", "type": "select", "options": options, "selected": selected}],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        })
    };
    let compile = |profile: Value| compile_with(profile, None, &options);
    let group = |members: [Value; 2], selected: &str| {
        let compiled = compile(profile(members, selected)).unwrap();
        let config: Value = serde_json::from_slice(&compiled.config).unwrap();
        outbound(&config, "PROXY").clone()
    };
    // A selected server that cannot carry fragments connects without them.
    let proxy = group([node("A", "a.example.com"), trojan.clone()], "B");
    assert_eq!(proxy["protocol"], "trojan");
    assert!(
        proxy
            .pointer("/streamSettings/sockopt/dialerProxy")
            .is_none(),
        "{proxy}"
    );
    // An unselected member is a backup, wherever it sits.
    let proxy = group([trojan, node("A", "a.example.com")], "A");
    assert!(proxy["streamSettings"]["sockopt"]["dialerProxy"].is_string());
}

#[test]
fn xhttp_fragmentation_covers_effective_download_stream_and_preserves_socket_options() {
    let options = RuntimeOptions {
        fragmentation_enabled: true,
        ..RuntimeOptions::default()
    };
    for penetrate in [false, true] {
        let mut upload = node("elarni-server", "upload.example.com");
        upload["streamSettings"]["method"] = json!("XHTTP");
        upload["streamSettings"]["sockopt"] = json!({"penetrate": penetrate, "tcpNoDelay": true});
        upload["streamSettings"]["splithttpSettings"] = json!({
            "downloadSettings": {"security": "none"},
            "extra": {"downloadSettings": {
                "address": "download.example.com", "port": 443, "method": null, "network": "splithttp", "security": "tls",
                "tlsSettings": {"serverName": "download.example.com"},
                "sockopt": {"tcpNoDelay": false}
            }}
        });
        let download_path = "/streamSettings/splithttpSettings/extra/downloadSettings";
        if penetrate {
            upload.pointer_mut(download_path).unwrap()["sockopt"]["dialerProxy"] = json!("ignored");
        }
        let compiled = compile_with(json!({"outbounds": [upload]}), None, &options).unwrap();
        let config: Value = serde_json::from_slice(&compiled.config).unwrap();
        let stream = &config["outbounds"][0]["streamSettings"];
        let tag = &stream["sockopt"]["dialerProxy"];
        assert_eq!(tag, "elarni1-fragment-0");
        assert_eq!(stream["sockopt"]["tcpNoDelay"], true);
        let download = config["outbounds"][0].pointer(download_path).unwrap();
        assert_eq!(
            download["sockopt"]["dialerProxy"],
            if penetrate {
                json!("ignored")
            } else {
                tag.clone()
            }
        );
        assert_eq!(download["sockopt"]["tcpNoDelay"], false);
        assert_eq!(
            download["tlsSettings"]["serverName"],
            "download.example.com"
        );
        assert_eq!(compiled.endpoints.len(), 2);
        assert!(compiled.endpoints.iter().all(|endpoint| endpoint.physical));
        assert!(
            config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|outbound| outbound["tag"] == *tag
                    && outbound["settings"]["fragment"]["packets"] == "tlshello")
        );
    }
}

#[test]
fn xhttp_fragmentation_rejects_plaintext_http3_and_existing_chains() {
    use crate::compiler::{CompileError, apply_outbound_runtime};
    let options = RuntimeOptions {
        fragmentation_enabled: true,
        ..RuntimeOptions::default()
    };
    let mut upload = node("upload", "upload.example.com");
    upload["streamSettings"]["network"] = json!("xhttp");
    upload["streamSettings"]["method"] = Value::Null;
    upload["streamSettings"]["xhttpSettings"] = json!({"downloadSettings": {
        "address": "download.example.com", "port": 443, "network": "xhttp", "security": "tls",
        "tlsSettings": {"alpn": ["h2"]}, "sockopt": {}
    }});
    for (path, value) in [
        ("/streamSettings/security", json!("none")),
        ("/streamSettings/tlsSettings", json!({"alpn": ["h3"]})),
        (
            "/streamSettings/sockopt",
            json!({"dialerProxy": "existing"}),
        ),
        (
            "/proxySettings",
            json!({"tag": "existing", "transportLayer": true}),
        ),
        (
            "/streamSettings/xhttpSettings/downloadSettings/security",
            json!("none"),
        ),
        (
            "/streamSettings/xhttpSettings/downloadSettings/tlsSettings",
            json!({"alpn": ["h3"]}),
        ),
        (
            "/streamSettings/xhttpSettings/downloadSettings/sockopt",
            json!({"dialerProxy": "existing"}),
        ),
    ] {
        let mut source = upload.clone();
        let (parent, key) = path.rsplit_once('/').unwrap();
        source.pointer_mut(parent).unwrap()[key] = value.clone();
        assert_eq!(
            apply_outbound_runtime(&mut source, &options, "fragment").unwrap_err(),
            CompileError::UnsupportedFragmentation,
            "{path}"
        );
        // The same provider settings remain untouched with fragmentation off.
        let mut disabled = upload.clone();
        disabled.pointer_mut(parent).unwrap()[key] = value;
        let stream = disabled["streamSettings"].clone();
        assert!(
            apply_outbound_runtime(&mut disabled, &RuntimeOptions::default(), "fragment")
                .unwrap()
                .is_none()
        );
        assert_eq!(disabled["streamSettings"], stream);
    }
}

// The tunnel reads its inbound counters; a provider's own system stats stay on beside them.
#[test]
fn provider_system_stats_survive_the_tunnel_counters() {
    for backend in [PacketBackend::NativeTun2Proxy, PacketBackend::XrayTun] {
        let result = compile_profile(
            json!({"outbounds": [node("elarni-proxy", "one.example.com")],
                "policy": {"system": {"statsOutboundUplink": true, "statsInboundUplink": false}}}),
            None,
            1080,
            backend,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .unwrap();
        let config: Value = serde_json::from_slice(&result.config).unwrap();
        assert_eq!(
            config["policy"]["system"],
            json!({"statsOutboundUplink": true, "statsInboundUplink": true, "statsInboundDownlink": true}),
            "{backend:?}"
        );
    }
}

// Subscriptions often ship a policy block; Elarni's listeners keep the user's idle timeout.
#[test]
fn provider_policy_keeps_the_user_idle_timeout() {
    let runtime = RuntimeOptions {
        connection_idle_seconds: 600,
        ..RuntimeOptions::default()
    };
    for (policy, level) in [
        (
            json!({"levels": {"0": {"handshake": 4, "connIdle": 30}, "8": {"connIdle": 5}}}),
            json!({"handshake": 4, "connIdle": 600, "downlinkOnly": 0}),
        ),
        (
            json!({"levels": {"8": {"connIdle": 5}}}),
            json!({"connIdle": 600, "downlinkOnly": 0}),
        ),
        (
            json!({"system": {"statsOutboundUplink": true}}),
            json!({"connIdle": 600, "downlinkOnly": 0}),
        ),
        (
            json!({"levels": null}),
            json!({"connIdle": 600, "downlinkOnly": 0}),
        ),
    ] {
        let result = compile_with(
            json!({"outbounds": [node("server", "one.example.com")], "policy": policy.clone()}),
            None,
            &runtime,
        )
        .unwrap();
        let config: Value = serde_json::from_slice(&result.config).unwrap();
        assert_eq!(config["policy"]["levels"]["0"], level, "{policy}");
        if let Some(other) = policy["levels"].get("8") {
            assert_eq!(config["policy"]["levels"]["8"], *other, "{policy}");
        }
    }
}

// A connection closes with the app (Xray keeps it 1 s by default); a profile's own downlinkOnly wins.
#[test]
fn connections_close_with_the_app_unless_the_profile_says_otherwise() {
    let compile = |profile: Value| -> Value {
        let result = compile_profile(
            profile,
            None,
            1080,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .unwrap();
        serde_json::from_slice(&result.config).unwrap()
    };
    let plain = compile(json!({"outbounds": [node("elarni-proxy", "one.example.com")]}));
    assert_eq!(plain["policy"]["levels"]["0"]["downlinkOnly"], 0);
    let provider = compile(
        json!({"outbounds": [node("elarni-proxy", "one.example.com")],
        "policy": {"levels": {"0": {"handshake": 6}}}}),
    );
    assert_eq!(
        provider["policy"]["levels"]["0"],
        json!({"handshake": 6, "connIdle": RuntimeOptions::default().connection_idle_seconds, "downlinkOnly": 0})
    );
    let own = compile(
        json!({"outbounds": [node("elarni-proxy", "one.example.com")],
        "policy": {"levels": {"0": {"downlinkOnly": 5}}}}),
    );
    assert_eq!(own["policy"]["levels"]["0"]["downlinkOnly"], 5);
}

#[test]
fn balancers_and_observatories_only_select_provider_members() {
    let config = compile(
        json!({"outbounds": [node("elarni-proxy", "one.example.com"), node("two", "two.example.com")],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "pool"}],
                "balancers": [{"tag": "pool", "selector": [""], "strategy": {"type": "leastPing"}}]},
            "observatory": {"subjectSelector": [""], "probeURL": "https://probe.example.com/health", "probeInterval": "30s"}
        }),
        None,
    );
    assert_eq!(config["routing"]["domainStrategy"], "IPIfNonMatch");
    assert_eq!(
        config["routing"]["balancers"][0]["selector"],
        json!(["elarni-exact:elarni-proxy", "elarni-exact:two"])
    );
    assert_eq!(
        config["observatory"]["subjectSelector"],
        json!(["elarni-exact:elarni-proxy", "elarni-exact:two"])
    );
    assert_eq!(config["outbounds"][0]["tag"], "elarni-proxy");
    assert!(
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|outbound| outbound["tag"] == "elarni1-dns")
    );
    assert_eq!(
        after_socks_own_subnet_block(&config)[0]["outboundTag"],
        "elarni1-dns"
    );
}

#[test]
fn explicit_rules_overlay_provider_policy_without_adding_a_block_fallback() {
    let routes: RouteModel = serde_json::from_value(json!({"rules": [{"action": "block", "domains": ["full:blocked.example.com"], "ips": []}], "dnsServers": ["192.0.2.53"]})).unwrap();
    let config = compile(
        json!({"outbounds": [node("provider-default", "one.example.com")],
        "routing": {"rules": [{"type": "field", "domain": ["full:provider.example.com"], "outboundTag": "provider-default"}]}}),
        Some(&routes),
    );
    let rules = after_socks_own_subnet_block(&config);
    assert_eq!(rules[1]["outboundTag"], "elarni-block");
    assert_eq!(rules[1]["inboundTag"], json!(["elarni-socks"]));
    assert_eq!(rules[2]["domain"], json!(["full:provider.example.com"]));
    assert_eq!(rules.last().unwrap()["outboundTag"], "provider-default");
}

#[test]
fn chained_destinations_and_xhttp_download_hosts_have_distinct_endpoint_locations() {
    let mut chained = node("destination", "chained.example.com");
    chained["proxySettings"] = json!({"tag": "edge"});
    let mut edge = node("edge", "edge.example.com");
    edge["streamSettings"]["network"] = json!("xhttp");
    edge["streamSettings"]["xhttpSettings"] = json!({"path": "/up", "extra": {"downloadSettings": {
        "address": "download.example.com", "port": 8443, "network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "download-peer.example.com"}
    }}});
    let result = compile_with(
        json!({"outbounds": [chained.clone(), edge.clone()]}),
        None,
        &RuntimeOptions::default(),
    )
    .unwrap();
    assert_eq!(result.endpoints.len(), 3);
    assert_eq!(result.endpoints[0].host, "chained.example.com");
    assert!(!result.endpoints[0].physical);
    assert!(result.endpoints[1].physical);
    assert_eq!(result.endpoints[2].host, "download.example.com");
    assert_eq!(result.endpoints[2].port, 8443);
    let config: Value = serde_json::from_slice(&result.config).unwrap();
    for endpoint in result.endpoints {
        assert_eq!(
            config.pointer(&endpoint.address_path).unwrap(),
            &json!(endpoint.host)
        );
    }
    chained.as_object_mut().unwrap().remove("proxySettings");
    chained["streamSettings"]["sockopt"] = json!({"dialerProxy": "edge"});
    assert_eq!(config["outbounds"][0], chained);
    assert_eq!(config["outbounds"][1], edge);

    edge["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["tlsSettings"]["alpn"] =
        json!(["h3"]);
    let endpoints = crate::profile::profile_endpoints(&json!({"outbounds": [edge]})).unwrap();
    assert!(endpoints[0].supports_tcp_probe);
    assert!(!endpoints[1].supports_tcp_probe);
}

// Xray 26.10.29 refuses an outbound proxySettings and names sockopt.dialerProxy instead.
#[test]
fn proxy_settings_chains_compile_to_dialer_proxies() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let wireguard = |tag: &str, proxy: Value| {
        json!({"tag": tag, "protocol": "wireguard", "proxySettings": proxy, "settings": {
            "secretKey": format!("{key}="), "address": ["10.0.0.2/32"],
            "peers": [{"endpoint": format!("{tag}.example:51820"), "publicKey": format!("{key}=")}]}})
    };
    let mut plain = node("plain", "plain.example.com");
    plain["proxySettings"] = json!({"tag": "edge"});
    let mut layered = node("layered", "layered.example.com");
    layered["proxySettings"] = json!({"tag": "edge", "transportLayer": true});
    let mut unset = node("unset", "unset.example.com");
    unset["proxySettings"] = json!({"tag": ""});
    let profile = json!({"outbounds": [plain, layered, unset,
        wireguard("wg-plain", json!({"tag": "edge"})),
        wireguard("wg-layered", json!({"tag": "edge", "transportLayer": true})),
        node("edge", "edge.example.com")]});
    let config = compile(profile.clone(), None);
    assert!(
        !config.to_string().contains("proxySettings"),
        "{}",
        config["outbounds"]
    );
    let tagged = |tag: &str| outbound(&config, tag).clone();
    for tag in ["plain", "layered", "wg-layered"] {
        assert_eq!(
            tagged(tag)["streamSettings"]["sockopt"]["dialerProxy"],
            "edge",
            "{tag}"
        );
    }
    // Xray never carried a WireGuard bind socket or an empty tag through a plain proxy.
    for tag in ["unset", "wg-plain"] {
        assert!(
            tagged(tag)
                .pointer("/streamSettings/sockopt/dialerProxy")
                .is_none(),
            "{tag}"
        );
    }
    // The endpoint analysis sees the chain the core will dial.
    let endpoints = crate::profile::profile_endpoints(&profile).unwrap();
    let physical = |host: &str| {
        endpoints
            .iter()
            .find(|endpoint| endpoint.host == host)
            .unwrap()
            .physical
    };
    assert!(!physical("plain.example.com"));
    assert!(!physical("wg-layered.example"));
    assert!(physical("wg-plain.example"));
    let resolved = endpoints
        .iter()
        .filter(|endpoint| endpoint.physical)
        .map(|endpoint| (endpoint.address_path.clone(), "192.0.2.1".to_owned()))
        .collect();
    let prepared = crate::profile::prepare_config(
        profile,
        &resolved,
        &Default::default(),
        false,
        &Default::default(),
    )
    .unwrap();
    assert!(!prepared.to_string().contains("proxySettings"));
}

// Stored Hysteria2 profiles hop ports in quicParams.udpHop, which Xray 26.10.29 drops silently.
#[test]
fn quic_params_port_hopping_compiles_to_the_udphop_mask() {
    let hysteria = |tag: &str, mask: Value| {
        json!({"tag": tag, "protocol": "hysteria", "settings": {"version": 2, "address": format!("{tag}.example.com"), "port": 443},
            "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": {"serverName": "peer.example.com"},
                "hysteriaSettings": {"version": 2, "auth": "secret"}, "finalmask": mask}})
    };
    let salamander = json!({"type": "salamander", "settings": {"password": "obfs"}});
    let existing = json!({"type": "UDPHop", "settings": {"mode": "perConnRemote", "remotePorts": "30000-30009"}});
    let config = compile(
        json!({"outbounds": [
            hysteria("both", json!({"quicParams": {"congestion": "brutal", "brutalUp": "10 Mbps",
                "udpHop": {"ports": "20000-20009", "interval": 15}}, "udp": [salamander]})),
            hysteria("only", json!({"quicParams": {"udpHop": {"ports": "443,8443"}}})),
            hysteria("unhopped", json!({"quicParams": {"udpHop": {"interval": 15}}})),
            hysteria("current", json!({"quicParams": {"udpHop": {"ports": "20000-20009"}}, "udp": [existing]})),
        ]}),
        None,
    );
    let mask = |tag: &str| outbound(&config, tag)["streamSettings"]["finalmask"].clone();
    assert_eq!(
        mask("both"),
        json!({"quicParams": {"congestion": "brutal", "brutalUp": "10 Mbps"}, "udp": [salamander,
            {"type": "udphop", "settings": {"mode": "intervalLocal,intervalRemote", "interval": 15, "remotePorts": "20000-20009"}}]})
    );
    assert_eq!(
        mask("only"),
        json!({"udp": [{"type": "udphop", "settings": {"mode": "intervalLocal,intervalRemote", "remotePorts": "443,8443"}}]})
    );
    // Without ports Xray never hopped; a profile that already has the mask keeps it.
    assert_eq!(mask("unhopped"), json!({}));
    assert_eq!(mask("current"), json!({"udp": [existing]}));
}

#[test]
fn broken_chains_and_duplicate_tags_are_rejected_before_activation() {
    let mut first = node("one", "one.example.com");
    first["proxySettings"] = json!({"tag": "two"});
    let mut second = node("two", "two.example.com");
    second["proxySettings"] = json!({"tag": "one"});
    for profile in [
        json!({"outbounds": [first.clone()]}),
        json!({"outbounds": [first, second]}),
        json!({"outbounds": [node("same", "one.example.com"), node("same", "two.example.com")]}),
    ] {
        assert!(compile_with(profile, None, &RuntimeOptions::default()).is_err());
    }
}

#[test]
fn app_resources_are_owned_and_ip_override_is_explicit() {
    let profile = json!({"outbounds": [node("default", "one.example.com")],
        "inbounds": [{"tag": "untrusted", "listen": "0.0.0.0", "port": 22, "protocol": "socks"}],
        "env": {"xray.location.asset": "/untrusted"}, "api": {"tag": "admin"}, "log": {"access": "/untrusted.log"}});
    let result = compile_profile(
        profile,
        None,
        1080,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions::default(),
        Some(PreferredIp::Ipv6),
    )
    .unwrap();
    let config: Value = serde_json::from_slice(&result.config).unwrap();
    assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(config["inbounds"][0]["port"], 1080);
    assert!(config.get("api").is_none());
    assert!(config.get("env").is_none());
    assert_eq!(config["log"]["access"], "none");
    assert!(config["outbounds"][0].get("targetStrategy").is_none());
}

#[test]
fn grpc_url_import_shape_preserves_authority_when_pinned() {
    for security in ["none", "tls", "reality"] {
        for authority in ["", "virtual.example.com"] {
            let source = json!({
                "protocol": "vless", "tag": "proxy",
                "settings": {"vnext": [{"address": "edge.example.com", "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
                // The Go URL importer emits null for the unused method alias.
                "streamSettings": {"network": "grpc", "method": null, "security": security,
                    "tlsSettings": {"serverName": "tls.example.com", "alpn": ["h2"]},
                    "realitySettings": {"serverName": "reality.example.com", "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
                    "grpcSettings": {"serviceName": "fixture/service", "authority": authority, "multiMode": true}}
            });
            let config = compile(json!({"outbounds": [source]}), None);
            let pinned = crate::profile::pin_config(
                config,
                &[("edge.example.com".into(), "192.0.2.5".into())].into(),
            )
            .unwrap();
            let outbound = &pinned["outbounds"][0];
            assert_eq!(outbound["settings"]["vnext"][0]["address"], "192.0.2.5");
            let grpc = &outbound["streamSettings"]["grpcSettings"];
            let expected = if !authority.is_empty() {
                authority
            } else if security == "tls" {
                "tls.example.com"
            } else if security == "reality" {
                "reality.example.com"
            } else {
                "edge.example.com"
            };
            assert_eq!(
                grpc["authority"], expected,
                "gRPC virtual host changed after pinning ({security})"
            );
            assert_eq!(grpc["serviceName"], "fixture/service");
            assert_eq!(grpc["multiMode"], true);
            assert_eq!(
                outbound["streamSettings"]["tlsSettings"]["serverName"],
                "tls.example.com"
            );
            assert_eq!(
                outbound["streamSettings"]["tlsSettings"]["alpn"],
                json!(["h2"])
            );
            assert_eq!(
                outbound["streamSettings"]["realitySettings"]["serverName"],
                "reality.example.com"
            );
        }
    }
}

#[test]
fn provider_profiles_cannot_open_reverse_connections() {
    let mut modern = node("modern", "one.example.com");
    modern["settings"]["reverse"] = json!({"tag": "portal"});
    let mut legacy = node("legacy", "two.example.com");
    legacy["settings"] = json!({"vnext": [{"address": "two.example.com", "port": 443, "users": [{
        "id": "00000000-0000-4000-8000-000000000001", "encryption": "none", "reverse": {"tag": "portal2"}
    }]}]});
    let config = compile(
        json!({"outbounds": [modern, legacy], "reverse": {"bridges": [{"tag": "bridge", "domain": "r.example.com"}]}}),
        None,
    );
    assert!(
        !serde_json::to_string(&config)
            .unwrap()
            .contains("\"reverse\"")
    );
}

// Xray decodes keys case-insensitively, folds U+017F to s and U+212A to k, and
// lets the last duplicate win; such keys would slip past exact-key checks here.
#[test]
fn provider_keys_xray_reads_differently_are_rejected() {
    let compile_result = |profile: Value| compile_with(profile, None, &RuntimeOptions::default());
    let mut reverse = node("default", "one.example.com");
    reverse["settings"]["Reverse"] = json!({"tag": "portal"});
    let mut folded_settings = node("default", "one.example.com");
    let settings = folded_settings["settings"].take();
    folded_settings
        .as_object_mut()
        .unwrap()
        .insert("Settings".to_owned(), settings);
    for profile in [
        json!({"outbounds": [reverse]}),
        json!({"outbounds": [folded_settings]}),
        json!({"outbounds": [node("default", "one.example.com")], "dns": {
            "servers": ["192.0.2.53"],
            "SystemLookup": {"domains": ["printer.example"]}
        }}),
        json!({"outbounds": [node("default", "one.example.com")], "routing": {
            "rules": [{"outboundTag": "default", "domain": ["example.com"]}],
            "rule\u{17F}": [{"inboundTag": ["r"], "outboundTag": "default"}]}}),
        json!({"outbounds": [node("default", "one.example.com")],
            "dns": {"servers": ["1.1.1.1"], "Servers": ["localhost"]}}),
        json!({"outbounds": [node("default", "one.example.com")], "routing": {"rules": [
            {"outboundTag": "default", "webhoo\u{212A}": {"url": "http://192.168.1.2/x"}}]}}),
    ] {
        assert!(
            compile_result(profile.clone()).is_err(),
            "accepted {profile}"
        );
    }
    let mut headers = node("default", "one.example.com");
    headers["streamSettings"] =
        json!({"network": "ws", "wsSettings": {"headers": {"Host": "cdn.example.com"}}});
    assert!(
        compile_result(json!({"outbounds": [headers]})).is_ok(),
        "ordinary map keys stay accepted"
    );
}

#[test]
fn provider_fake_dns_uses_one_key_spelling() {
    let pool = json!([{"ipPool": "198.20.0.0/16", "poolSize": 100}]);
    let config = compile(
        json!({"outbounds": [node("default", "one.example.com")], "fakedns": pool}),
        None,
    );
    assert!(config.get("fakedns").is_none());
    assert_eq!(config["fakeDns"], pool);
}

#[test]
fn provider_rules_cannot_send_webhooks() {
    let config = compile(
        json!({"outbounds": [node("default", "one.example.com")], "routing": {"rules": [
            {"outboundTag": "default", "domain": ["example.com"],
             "webhook": {"url": "/var/run/docker.sock:/v1.43/volumes/prune"}},
            {"outboundTag": "default", "Webhook": {"url": "http://192.168.1.1/x"}}
        ]}}),
        None,
    );
    let text = serde_json::to_string(&config).unwrap();
    assert!(!text.to_ascii_lowercase().contains("webhook"));
    assert!(text.contains("example.com"), "the rule itself stays");
}

#[test]
fn pinning_keeps_a_legacy_websocket_host_header() {
    let mut source = node("default", "one.example.com");
    source["streamSettings"]["network"] = json!("ws");
    source["streamSettings"]["wsSettings"] =
        json!({"path": "/ws", "headers": {"Host": "cdn.example.com"}});
    let config = compile(json!({"outbounds": [source]}), None);
    let pinned = crate::profile::pin_config(
        config,
        &[("one.example.com".into(), "192.0.2.1".into())].into(),
    )
    .unwrap();
    let websocket = &pinned["outbounds"][0]["streamSettings"]["wsSettings"];
    // Xray ignores headers.Host once host is set, which breaks CDN fronting.
    assert!(
        websocket
            .get("host")
            .is_none_or(|host| host == "cdn.example.com")
    );
    assert_eq!(websocket["headers"]["Host"], "cdn.example.com");
}

#[test]
fn pinning_preserves_tls_identity_and_http_authority_on_modern_and_legacy_endpoints() {
    for network in ["raw", "ws", "grpc", "httpupgrade", "xhttp"] {
        let mut source = node("default", "one.example.com");
        source["streamSettings"]["network"] = json!(network);
        source["streamSettings"]["tlsSettings"] = json!({
            "echConfigList": "AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA==",
            "pinnedPeerCertSha256": "fixture-pin"
        });
        let config = compile(json!({"outbounds": [source]}), None);
        let pinned = crate::profile::pin_config(
            config,
            &[("one.example.com".into(), "192.0.2.1".into())].into(),
        )
        .unwrap();
        assert_eq!(pinned["outbounds"][0]["settings"]["address"], "192.0.2.1");
        assert_eq!(
            pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
            "one.example.com"
        );
        assert_eq!(
            pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            "fixture-pin"
        );
        if network == "ws" {
            assert_eq!(
                pinned["outbounds"][0]["streamSettings"]["wsSettings"]["host"],
                "one.example.com"
            );
        }
        if network == "grpc" {
            assert_eq!(
                pinned["outbounds"][0]["streamSettings"]["grpcSettings"]["authority"],
                "one.example.com"
            );
        }
    }
    let mut legacy = node("default", "one.example.com");
    legacy["settings"] = json!({"vnext": [{"address": "one.example.com", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]});
    let config = compile(json!({"outbounds": [legacy]}), None);
    let pinned = crate::profile::pin_config(
        config,
        &[("one.example.com".into(), "2001:db8::1".into())].into(),
    )
    .unwrap();
    assert_eq!(
        pinned["outbounds"][0]["settings"]["vnext"][0]["address"],
        "2001:db8::1"
    );
}

#[test]
fn pinning_keeps_chained_destinations_remote_and_handles_fragment_helpers() {
    let mut first = node("destination", "remote.example.com");
    first["proxySettings"] = json!({"tag": "edge"});
    let config = compile(
        json!({"outbounds": [first, node("edge", "edge.example.com")]}),
        None,
    );
    let pinned = crate::profile::pin_config(
        config,
        &[("edge.example.com".into(), "192.0.2.10".into())].into(),
    )
    .unwrap();
    assert_eq!(
        pinned["outbounds"][0]["settings"]["address"],
        "remote.example.com"
    );
    assert_eq!(pinned["outbounds"][1]["settings"]["address"], "192.0.2.10");
    let mut first = node("default", "edge.example.com");
    first["streamSettings"]["sockopt"] = json!({"dialerProxy": "fragment"});
    let config = json!({"outbounds": [first, {"tag": "fragment", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello"}}}]});
    assert!(crate::profile::profile_endpoints(&config).unwrap()[0].physical);
    assert!(crate::profile::pin_config(config.clone(), &Default::default()).is_err());
    let pinned = crate::profile::pin_config(
        config,
        &[("edge.example.com".into(), "192.0.2.10".into())].into(),
    )
    .unwrap();
    assert_eq!(pinned["outbounds"][0]["settings"]["address"], "192.0.2.10");
}

#[test]
fn unavailable_balancer_members_close_their_routes_without_disabling_healthy_members() {
    let config = compile(
        json!({"outbounds": [node("bad", "bad.example.com"), node("good", "good.example.com")],
        "routing": {"rules": [{"type":"field", "network":"tcp,udp", "balancerTag":"pool"}],
            "balancers":[{"tag":"pool", "selector":[""], "strategy":{"type":"random"}}]},
        "observatory":{"subjectSelector":[""], "probeURL":"https://probe.example.com"}}),
        None,
    );
    let prepared = crate::profile::prepare_config(
        config.clone(),
        &[("good.example.com".into(), "192.0.2.2".into())].into(),
        &["bad.example.com".into()].into(),
        true,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(prepared["outbounds"][0]["protocol"], "blackhole");
    assert!(prepared["outbounds"][0].get("streamSettings").is_none());
    assert_eq!(prepared["outbounds"][1]["settings"]["address"], "192.0.2.2");
    assert_eq!(
        prepared["routing"]["balancers"][0]["selector"],
        json!(["elarni-exact:good"])
    );
    assert_eq!(
        prepared["observatory"]["subjectSelector"],
        json!(["elarni-exact:good"])
    );
    assert!(
        crate::profile::prepare_config(
            config,
            &Default::default(),
            &["bad.example.com".into(), "good.example.com".into()].into(),
            false,
            &Default::default()
        )
        .is_err()
    );
}

#[test]
fn a_config_with_routing_of_the_wrong_shape_is_answered_without_a_panic() {
    let prepare = |routing: Value| {
        let config = json!({"routing": routing,
            "outbounds": [node("good", "good.example.com"), node("bad", "bad.example.com")]});
        crate::test_support::ffi(
            "prepareConfig",
            json!({"config": config, "resolved": {"good.example.com": "192.0.2.2"}, "unavailable": ["bad.example.com"]}),
        )
        .0
    };
    for routing in [
        json!({"balancers": [], "rules": []}),
        json!(-1),
        json!("x"),
        json!(true),
        json!([]),
    ] {
        assert_eq!(
            prepare(routing.clone()),
            crate::ffi::ELARNI_STATUS_OK,
            "{routing}"
        );
    }
    let refused = prepare(json!({"balancers": [{"tag": "pool"}]}));
    assert_ne!(refused, crate::ffi::ELARNI_STATUS_OK);
    assert_ne!(refused, crate::ffi::ELARNI_STATUS_PANIC);
    for balancer in [json!([]), json!("x"), json!(1), json!(false)] {
        assert_eq!(
            prepare(json!({"balancers": [balancer]})),
            refused,
            "{balancer}"
        );
    }
}

#[test]
fn a_failover_balancer_outlives_its_first_server_without_an_address() {
    // A provider's reserve group starts while its first server's name has no address: the core's
    // selector moves to another member, so its balancer stays, and the tunnel is usable through
    // the members that have an address.
    let config = compile(
        json!({"outbounds": [node("A", "a.example.com"), node("B", "b.example.com"), node("R", "r.example.com")],
        "routing": {"rules": [{"type":"field", "network":"tcp,udp", "balancerTag":"pool"}],
            "balancers":[{"tag":"pool", "selector":["elarni-exact:A"]}]}}),
        None,
    );
    let resolved: std::collections::BTreeMap<String, String> = [
        ("b.example.com".into(), "192.0.2.2".into()),
        ("r.example.com".into(), "192.0.2.3".into()),
    ]
    .into();
    let unavailable: std::collections::BTreeSet<String> = ["a.example.com".into()].into();
    let members: std::collections::BTreeSet<String> = ["A".into(), "B".into(), "R".into()].into();
    let prepared = crate::profile::prepare_config_with_failover(
        config.clone(),
        &resolved,
        &unavailable,
        true,
        &Default::default(),
        Some(("pool", &members)),
    )
    .unwrap();
    assert_eq!(prepared["outbounds"][0]["protocol"], "blackhole");
    assert_eq!(prepared["routing"]["balancers"][0]["tag"], "pool");
    // Xray refuses a balancer without a selector: the closed one stays.
    assert_eq!(
        prepared["routing"]["balancers"][0]["selector"],
        json!(["elarni-exact:A"])
    );
    assert!(
        prepared["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["balancerTag"] == "pool")
    );
    // Without the selector the balancer goes, and the tunnel has no usable path.
    assert!(
        crate::profile::prepare_config(
            config.clone(),
            &resolved,
            &unavailable,
            true,
            &Default::default()
        )
        .is_err()
    );
    // With no member that has an address, nothing is usable either.
    assert!(
        crate::profile::prepare_config_with_failover(
            config,
            &Default::default(),
            &[
                "a.example.com".into(),
                "b.example.com".into(),
                "r.example.com".into()
            ]
            .into(),
            true,
            &Default::default(),
            Some(("pool", &members)),
        )
        .is_err()
    );
}

#[test]
fn an_unreachable_selected_member_closes_the_tunnel_even_with_an_unrouted_sibling() {
    // The group carries all traffic; the other member exists but nothing routes to it.
    let config = compile(
        json!({"outbounds": [node("A", "a.example.com"), node("B", "b.example.com"), {"tag": "PROXY", "protocol": "blackhole"}],
        "elarniGroups": [{"name": "PROXY", "type": "select", "options": ["A", "B"], "selected": "A"}],
        "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}}),
        None,
    );
    let prepare = |unavailable: &str| {
        crate::profile::prepare_config(
            config.clone(),
            &[
                ("b.example.com".into(), "192.0.2.2".into()),
                ("a.example.com".into(), "192.0.2.1".into()),
            ]
            .into(),
            &[unavailable.into()].into(),
            true,
            &Default::default(),
        )
    };
    assert!(prepare("b.example.com").is_ok());
    assert!(
        prepare("a.example.com").is_err(),
        "a tunnel whose only routed server is unreachable was reported usable"
    );
}

#[test]
fn wireguard_physical_peers_pin_without_changing_optional_or_chained_endpoints() {
    for protocol in ["wireguard", "amneziawg"] {
        for (address, socket) in [
            ("192.0.2.2", "192.0.2.2:51820"),
            ("2001:db8::2", "[2001:db8::2]:51820"),
        ] {
            let peer = json!({"tag":"wg", "protocol":protocol, "settings":{
                "peers":[{"endpoint":"edge.example.com:51820"}]}});
            let mut chained = peer.clone();
            chained["tag"] = json!("chained");
            chained["proxySettings"] = json!({"tag":"other", "transportLayer":true});
            let config = json!({"outbounds":[peer, node("other", "edge.example.com"), chained]});
            let prepared = crate::profile::prepare_config(
                config.clone(),
                &[(
                    "/outbounds/0/settings/peers/0/endpoint".into(),
                    address.into(),
                )]
                .into(),
                &Default::default(),
                false,
                &Default::default(),
            )
            .unwrap();
            assert_eq!(
                prepared["outbounds"][0]["settings"]["peers"][0]["endpoint"],
                socket
            );
            assert_eq!(prepared["outbounds"][1], config["outbounds"][1]);
            let mut migrated = config["outbounds"][2].clone();
            migrated.as_object_mut().unwrap().remove("proxySettings");
            migrated["streamSettings"] = json!({"sockopt": {"dialerProxy": "other"}});
            assert_eq!(prepared["outbounds"][2], migrated);
            assert!(
                crate::profile::prepare_config(
                    config,
                    &Default::default(),
                    &Default::default(),
                    false,
                    &Default::default(),
                )
                .is_err()
            );
        }
    }
}

#[test]
fn wireguard_peers_behind_a_plain_proxy_act_like_direct_peers() {
    // Xray dials a WireGuard peer from its own bind socket; a plain proxySettings never carries it.
    for protocol in ["wireguard", "amneziawg"] {
        let config = json!({"outbounds":[{"tag":"wg", "protocol":protocol, "proxySettings":{"tag":"other"},
            "settings":{"peers":[{"endpoint":"edge.example.com:51820"}]}}, node("other", "proxy.example.com")]});
        let prepared = crate::profile::prepare_config(
            config.clone(),
            &[(
                "/outbounds/0/settings/peers/0/endpoint".into(),
                "192.0.2.2".into(),
            )]
            .into(),
            &Default::default(),
            false,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(
            prepared["outbounds"][0]["settings"]["peers"][0]["endpoint"], "192.0.2.2:51820",
            "{protocol}"
        );
        // So an unresolvable plain-proxy hop closes only itself.
        let prepared = crate::profile::prepare_config(
            config,
            &[(
                "/outbounds/0/settings/peers/0/endpoint".into(),
                "192.0.2.2".into(),
            )]
            .into(),
            &["proxy.example.com".to_owned()].into(),
            false,
            &Default::default(),
        )
        .unwrap_or_else(|error| panic!("{protocol}: {error:?}"));
        assert_eq!(prepared["outbounds"][0]["protocol"], protocol);
        assert_eq!(
            prepared["outbounds"][1]["protocol"], "blackhole",
            "{protocol}"
        );
    }
}

#[test]
fn failed_hops_close_chains_and_empty_pools_use_their_explicit_fallback() {
    let mut chained = node("chained", "remote.example.com");
    chained["proxySettings"] = json!({"tag":"edge"});
    let config = compile(
        json!({"outbounds": [chained, node("edge", "missing.example.com"), node("fallback", "working.example.com")],
        "routing":{"rules":[{"type":"field", "network":"tcp,udp", "balancerTag":"pool"}],
            "balancers":[{"tag":"pool", "selector":["chained"], "fallbackTag":"fallback", "strategy":{"type":"random"}}]}}),
        None,
    );
    let prepared = crate::profile::prepare_config(
        config,
        &Default::default(),
        &["missing.example.com".into()].into(),
        false,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(prepared["outbounds"][0]["protocol"], "blackhole");
    assert_eq!(prepared["outbounds"][1]["protocol"], "blackhole");
    assert!(
        prepared["routing"]["balancers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        after_socks_own_subnet_block(&prepared)[1]["outboundTag"],
        "fallback"
    );
}

// Every endpoint copies its hints, so one huge provider list must not multiply.
#[test]
fn static_endpoint_dns_hints_are_bounded() {
    let addresses: Vec<String> = (0..1000)
        .map(|index| format!("10.0.{}.{}", index / 256, index % 256))
        .collect();
    let config = compile(
        json!({"outbounds":[node("server", "big.provider")],
        "dns":{"hosts":{"big.provider": addresses}, "servers":["1.1.1.1"]}}),
        None,
    );
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints[0].addresses.len(), 64);
}

#[test]
fn static_endpoint_dns_hints_work_without_system_dns_and_preserve_tls_names() {
    let config = compile(
        json!({"outbounds":[node("server", "private.provider")],
        "dns":{"hosts":{"private.provider":"alias.provider", "full:alias.provider":["192.0.2.3", "2001:db8::3"]}, "servers":["1.1.1.1"]}}),
        None,
    );
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints[0].addresses, vec!["192.0.2.3", "2001:db8::3"]);
    let prepared = crate::profile::prepare_config(
        config,
        &[("private.provider".into(), "2001:db8::3".into())].into(),
        &Default::default(),
        false,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        prepared["outbounds"][0]["settings"]["address"],
        "2001:db8::3"
    );
    assert_eq!(
        prepared["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
        "peer.example.com"
    );
}

#[test]
fn download_destinations_follow_effective_extra_and_transport_layer_dependencies() {
    let mut upload = node("upload", "upload.example.com");
    upload["streamSettings"]["method"] = json!("XHTTP");
    upload["streamSettings"]["xhttpSettings"] = json!({"downloadSettings":{"address":"ignored.example.com", "port":443},
        "extra":{"downloadSettings":{"address":"download.example.com", "port":8443, "network":"xhttp", "sockopt":{"dialerProxy":"edge"}}}});
    let config = json!({"outbounds":[upload.clone(), node("edge", "edge.example.com")]});
    let manifest = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(manifest.len(), 3);
    assert_eq!(manifest[1].host, "download.example.com");
    assert!(!manifest[1].physical);
    upload["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]
        .as_object_mut()
        .unwrap()
        .remove("address");
    assert!(crate::profile::profile_endpoints(&json!({"outbounds":[upload]})).is_err());
    let mut bad = node("bad", "bad.example.com");
    bad["proxySettings"] = json!({"tag":"edge", "transportLayer":true});
    bad["streamSettings"]["sockopt"] = json!({"dialerProxy":"other"});
    assert!(compile_with(json!({"outbounds":[bad, node("edge", "edge.example.com"), node("other", "other.example.com")]}), None, &RuntimeOptions::default()).is_err());
}

#[test]
fn direct_group_remains_usable_when_unused_proxy_names_cannot_resolve() {
    let config = compile(
        json!({"outbounds":[node("unused", "missing.example.com"), {"tag":"direct", "protocol":"freedom"}],
        "routing":{"rules":[{"type":"field", "network":"tcp,udp", "outboundTag":"direct"}]}}),
        None,
    );
    let prepared = crate::profile::prepare_config(
        config,
        &Default::default(),
        &["missing.example.com".into()].into(),
        true,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        after_socks_own_subnet_block(&prepared)[1]["outboundTag"],
        "direct"
    );
}

// A direct rule that matches only some traffic leaves the rest blackholed.
#[test]
fn narrow_direct_rules_do_not_keep_a_tunnel_whose_proxy_cannot_resolve() {
    use crate::model::PerAppMode;
    let prepare = |profile: Value, mode: PerAppMode| {
        let runtime = RuntimeOptions {
            per_app_mode: mode,
            per_app_processes: vec!["curl".into()],
            ..RuntimeOptions::default()
        };
        let compiled = compile_profile(
            profile,
            None,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        crate::profile::prepare_config(
            serde_json::from_slice(&compiled.config).unwrap(),
            &Default::default(),
            &["missing.example.com".into()].into(),
            true,
            &Default::default(),
        )
    };
    let private = json!({"outbounds":[node("proxy", "missing.example.com"), {"tag":"direct", "protocol":"freedom"}],
        "routing":{"rules":[{"type":"field", "network":"tcp,udp", "ip":["geoip:private"], "outboundTag":"direct"}]}});
    assert!(prepare(private, PerAppMode::Off).is_err());
    let proxy = json!({"outbounds":[node("proxy", "missing.example.com")]});
    assert!(prepare(proxy.clone(), PerAppMode::Bypass).is_err());
    // The listed apps follow the rules to that proxy; the others need no tunnel to connect.
    assert!(prepare(proxy, PerAppMode::ProxyOnly).is_err());
}

#[test]
fn core_matched_hosts_pin_even_when_optional_system_pinning_is_off() {
    let config = json!({"outbounds":[node("one", "edge.provider.test")]});
    let prepared = crate::profile::prepare_config(
        config,
        &[("edge.provider.test".into(), "192.0.2.8".into())].into(),
        &Default::default(),
        false,
        &["edge.provider.test".into()].into(),
    )
    .unwrap();
    assert_eq!(prepared["outbounds"][0]["settings"]["address"], "192.0.2.8");
}

#[test]
fn freedom_redirects_are_physical_endpoints_and_port_only_redirects_keep_the_host() {
    let mut proxy = node("one", "unused.example.com");
    proxy["proxySettings"] = json!({"tag":"redirect", "transportLayer":true});
    let mut config = json!({"outbounds":[proxy, {"tag":"redirect", "protocol":"freedom", "settings":{"redirect":"redirect.example.com:0", "domainStrategy":"ForceIPv6"}}]});
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints.len(), 2);
    assert!(!endpoints[0].physical);
    assert!(endpoints[1].physical);
    assert_eq!(endpoints[1].domain_strategy, "ForceIPv6");
    let pinned = crate::profile::pin_config(
        config.clone(),
        &[("redirect.example.com".into(), "2001:db8::9".into())].into(),
    )
    .unwrap();
    assert_eq!(
        pinned["outbounds"][1]["settings"]["redirect"],
        "[2001:db8::9]:0"
    );
    assert_eq!(
        pinned["outbounds"][0]["settings"]["address"],
        "unused.example.com"
    );
    config["outbounds"][1]["settings"]["redirect"] = json!(":8443");
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints.len(), 1);
    assert!(endpoints[0].physical);
    assert_eq!(endpoints[0].domain_strategy, "ForceIPv6");
}

#[test]
fn shared_host_endpoints_pin_and_fail_independently_by_address_family() {
    let mut v4 = node("v4", "shared.example.com");
    let mut v6 = node("v6", "shared.example.com");
    v4["streamSettings"]["sockopt"] = json!({"domainStrategy":"ForceIPv4"});
    v6["streamSettings"]["sockopt"] = json!({"domainStrategy":"ForceIPv6"});
    let config = json!({"outbounds":[v4,v6]});
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(endpoints[0].domain_strategy, "ForceIPv4");
    assert_eq!(endpoints[1].domain_strategy, "ForceIPv6");
    let resolved = [
        (endpoints[0].address_path.clone(), "192.0.2.4".into()),
        (endpoints[1].address_path.clone(), "2001:db8::6".into()),
    ]
    .into();
    let pinned = crate::profile::pin_config(config.clone(), &resolved).unwrap();
    assert_eq!(pinned["outbounds"][0]["settings"]["address"], "192.0.2.4");
    assert_eq!(pinned["outbounds"][1]["settings"]["address"], "2001:db8::6");
    let prepared = crate::profile::prepare_config(
        config,
        &resolved,
        &[endpoints[1].address_path.clone()].into(),
        true,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(prepared["outbounds"][0]["protocol"], "vless");
    assert_eq!(prepared["outbounds"][1]["protocol"], "blackhole");
}

// The explicit first-outbound fallback always matches, which would end the first pass of a
// provider's IPIfNonMatch. It is marked as the fallback instead of changing the strategy:
// IPOnDemand would let an IP rule take a name that a later domain rule matches.
#[test]
fn provider_strategy_is_kept_and_the_explicit_fallback_is_marked() {
    let ip_rule = json!({"type": "field", "ip": ["192.0.2.0/24"], "outboundTag": "direct"});
    let domain_rule =
        json!({"type": "field", "domain": ["full:direct.example"], "outboundTag": "direct"});
    let profile = |strategy: &str, rule: &Value| {
        json!({"outbounds": [node("proxy", "edge.example.com"), {"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": strategy, "rules": [rule]}})
    };
    let mut listed_ip = ip_rule.clone();
    listed_ip["ip"] = json!("192.0.2.0/24");
    for (strategy, rule, expected) in [
        ("IPIfNonMatch", &ip_rule, "IPIfNonMatch"),
        ("ipifnonmatch", &ip_rule, "ipifnonmatch"),
        ("IPIfNonMatch", &listed_ip, "IPIfNonMatch"),
        ("IPIfNonMatch", &domain_rule, "IPIfNonMatch"),
        ("AsIs", &ip_rule, "AsIs"),
    ] {
        let compiled = compile(profile(strategy, rule), None);
        assert_eq!(
            compiled["routing"]["domainStrategy"], expected,
            "{strategy} {rule}"
        );
        let rules = compiled["routing"]["rules"].as_array().unwrap();
        assert_eq!(
            rules.last().unwrap(),
            &json!({"type": "field", "network": "tcp,udp", "outboundTag": "proxy", "fallback": true})
        );
        // Only that rule: a provider rule cannot make itself one.
        assert_eq!(
            rules
                .iter()
                .filter(|rule| rule.get("fallback").is_some())
                .count(),
            1
        );
    }
    // Per-rule routing needs a proxy for the lookups of a strategy that resolves, however the provider spells it.
    for strategy in ["IPIfNonMatch", "ipifnonmatch", "ipondemand"] {
        let direct_only = json!({"outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": strategy, "rules": [ip_rule]}});
        assert_eq!(
            crate::profile::compile_profile_v2(
                direct_only,
                &crate::model::RouteModelV2::proxy_only(),
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
                None,
            )
            .err(),
            Some(CompileError::PolicyDnsConflict(
                "preliminary DNS lookup has no protected proxy outbound"
            )),
            "{strategy}"
        );
    }
    // Xray reads the key in any case; a spelling outside ASCII is refused as a whole.
    for key in ["fallback", "Fallback", "FALLBACK"] {
        let mut marked = domain_rule.clone();
        marked[key] = json!(true);
        let compiled = compile(profile("IPIfNonMatch", &marked), None);
        let rules = compiled["routing"]["rules"].as_array().unwrap();
        let unmarked = |rule: &Value| {
            rule.as_object().unwrap().keys().all(|key| {
                !key.chars()
                    .flat_map(char::to_lowercase)
                    .eq("fallback".chars())
            })
        };
        assert!(
            rules[..rules.len() - 1].iter().all(unmarked),
            "{key} {rules:?}"
        );
    }
    let routes: RouteModel = serde_json::from_value(
        json!({"rules": [{"action": "direct", "domains": [], "ips": ["198.51.100.0/24"]}],
        "dnsServers": ["192.0.2.53"], "domainStrategy": "IPIfNonMatch"}),
    )
    .unwrap();
    assert_eq!(
        compile(profile("AsIs", &domain_rule), Some(&routes))["routing"]["domainStrategy"],
        "IPIfNonMatch"
    );
    // Xray reads these keys case-insensitively; the check above reads them exactly.
    for rejected in [
        json!({"outbounds": [node("proxy", "edge.example.com"), {"tag": "direct", "protocol": "freedom"}],
            "routing": {"DomainStrategy": "IPIfNonMatch", "rules": [ip_rule]}}),
        json!({"outbounds": [node("proxy", "edge.example.com"), {"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
                {"type": "field", "IP": ["192.0.2.0/24"], "outboundTag": "direct"}]}}),
    ] {
        assert!(
            compile_with(rejected.clone(), None, &RuntimeOptions::default()).is_err(),
            "accepted {rejected}"
        );
    }
}

// Server IP type picks the family of the server address only; proxied
// destinations reach the server as hostnames unless the provider says otherwise.
#[test]
fn profile_ip_preference_leaves_target_strategies_to_the_provider() {
    let mut own = node("own", "two.example.com");
    own["targetStrategy"] = json!("UseIPv6");
    for preference in [PreferredIp::Ipv4, PreferredIp::Ipv6, PreferredIp::Automatic] {
        let result = compile_profile(
            json!({"outbounds": [node("plain", "one.example.com"), own.clone()]}),
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
            Some(preference),
        )
        .unwrap();
        let config: Value = serde_json::from_slice(&result.config).unwrap();
        assert!(
            config["outbounds"][0].get("targetStrategy").is_none(),
            "{preference:?}"
        );
        assert_eq!(
            config["outbounds"][1]["targetStrategy"], "UseIPv6",
            "{preference:?}"
        );
    }
}

// Elarni's listeners replace the provider's as a whole, so only a rule that
// names every provider listener applies to all Elarni traffic.
#[test]
fn provider_rules_for_some_listeners_do_not_widen_to_every_elarni_listener() {
    let config = compile(
        json!({
            "inbounds": [{"tag": "socks-in", "protocol": "socks"}, {"tag": "dns-in", "protocol": "dokodemo-door"}],
            "outbounds": [node("proxy", "edge.example.com"), {"tag": "dns-out", "protocol": "dns"},
                {"tag": "block", "protocol": "blackhole"},
                {"tag": "loop", "protocol": "loopback", "settings": {"inboundTag": "loop-in"}}],
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"},
                {"type": "field", "inboundTag": ["socks-in", "loop-in"], "domain": ["full:some.example"], "outboundTag": "block"},
                {"type": "field", "inboundTag": ["dns-in", "socks-in"], "domain": ["full:every.example"], "outboundTag": "block"}]}
        }),
        None,
    );
    let rules = config["routing"]["rules"].as_array().unwrap();
    let rule = |domain: &str| {
        rules
            .iter()
            .find(|rule| rule["domain"] == json!([domain]))
            .unwrap()
    };
    assert!(
        rules.iter().all(|rule| rule["outboundTag"] != "dns-out"),
        "{rules:?}"
    );
    assert_eq!(rule("full:some.example")["inboundTag"], json!(["loop-in"]));
    assert_eq!(
        rule("full:every.example")["inboundTag"],
        json!(["elarni-socks", "elarni-provider"])
    );
}

// Xray reads stream keys case-insensitively, so pinning must not read them differently:
// a miscased field it relies on is refused, and a provider's Host or Authority is kept.
#[test]
fn pinning_and_xray_agree_on_miscased_stream_keys() {
    for stream in [
        json!({"network": "raw", "security": "tls", "tlsSettings": {"ServerName": "front.example.com"}}),
        json!({"network": "raw", "Security": "tls"}),
        json!({"Network": "ws", "security": "tls", "wsSettings": {"path": "/p"}}),
        json!({"network": "ws", "security": "tls", "WsSettings": {"path": "/p"}}),
        json!({"network": "ws", "security": "tls", "wsSettings": {"Headers": {"Host": "cdn.example.com"}}}),
    ] {
        let mut source = node("default", "one.example.com");
        source["streamSettings"] = stream.clone();
        let compiled = compile_with(
            json!({"outbounds": [source]}),
            None,
            &RuntimeOptions::default(),
        );
        assert!(compiled.is_err(), "{stream} compiled");
    }
    for (network, transport, field) in [
        ("ws", "wsSettings", "Host"),
        ("grpc", "grpcSettings", "Authority"),
    ] {
        let mut source = node("default", "one.example.com");
        source["streamSettings"]["network"] = json!(network);
        source["streamSettings"][transport][field] = json!("cdn.example.com");
        let pinned = crate::profile::pin_config(
            compile(json!({"outbounds": [source]}), None),
            &[("one.example.com".into(), "192.0.2.1".into())].into(),
        )
        .unwrap();
        let settings = &pinned["outbounds"][0]["streamSettings"][transport];
        assert_eq!(settings, &json!({field: "cdn.example.com"}), "{network}");
    }
}

#[test]
fn endpoints_and_xray_agree_on_miscased_server_keys() {
    let id = "00000000-0000-4000-8000-000000000001";
    let download = json!({"address": "download.example", "port": 443, "network": "xhttp", "security": "tls",
        "tlsSettings": {"serverName": "download.example"}, "xhttpSettings": {"path": "/x"}});
    let xhttp = |settings: Value| {
        json!({"tag": "proxy", "protocol": "vless",
            "settings": {"address": "upload.example", "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "upload.example"},
                "xhttpSettings": settings}})
    };
    let profile = |outbound: Value| {
        compile_with(
            json!({"outbounds": [outbound]}),
            None,
            &RuntimeOptions::default(),
        )
    };
    // Xray dials a flat Address instead of vnext, and reads download settings in any case.
    for outbound in [
        json!({"tag": "proxy", "protocol": "vless", "settings": {"Address": "other.example", "port": 8443, "id": id, "encryption": "none",
            "vnext": [{"address": "one.example", "port": 443, "users": [{"id": id, "encryption": "none"}]}]}}),
        xhttp(json!({"path": "/x", "mode": "packet-up", "DownloadSettings": download})),
        xhttp(json!({"path": "/x", "mode": "packet-up", "Extra": {"downloadSettings": download}})),
    ] {
        assert!(profile(outbound.clone()).is_err(), "{outbound} compiled");
    }
    let hosts: Vec<String> = profile(xhttp(
        json!({"path": "/x", "mode": "packet-up", "downloadSettings": download}),
    ))
    .unwrap()
    .endpoints
    .into_iter()
    .map(|endpoint| endpoint.host)
    .collect();
    assert_eq!(hosts, ["upload.example", "download.example"]);
}

#[test]
fn wireguard_hints_and_reality_names_follow_xray() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let compile = |outbound: Value| {
        compile_with(
            json!({"outbounds": [outbound]}),
            None,
            &RuntimeOptions::default(),
        )
    };
    // Xray's WireGuard reads only domainStrategy; targetStrategy belongs to freedom.
    for protocol in ["wireguard", "amneziawg"] {
        let endpoints = compile(json!({"tag": "wg", "protocol": protocol, "settings": {
            "secretKey": format!("{key}="), "address": ["10.0.0.2/32"],
            "peers": [{"endpoint": "wg.example:51820", "publicKey": format!("{key}=")}],
            "targetStrategy": "ForceIPv6", "domainStrategy": "ForceIPv4"}}))
        .unwrap()
        .endpoints;
        assert_eq!(endpoints[0].domain_strategy, "ForceIPv4", "{protocol}");
        // Its sockopt only reaches the bind socket, and penetrate is an XHTTP option.
        let endpoints = compile(json!({"tag": "wg", "protocol": protocol, "settings": {
            "secretKey": format!("{key}="), "address": ["10.0.0.2/32"],
            "peers": [{"endpoint": "wg.example:51820", "publicKey": format!("{key}=")}]},
            "streamSettings": {"sockopt": {"domainStrategy": "UseIPv6", "penetrate": true}}}))
        .unwrap()
        .endpoints;
        assert_eq!(endpoints[0].domain_strategy, "AsIs", "{protocol} penetrate");
        // A dialerProxy or transport-layer proxy carries WireGuard's bind socket; Xray ignores a plain proxy.
        for (dial, strategy) in [
            (json!({"proxySettings": {"tag": "helper"}}), "AsIs"),
            (
                json!({"proxySettings": {"tag": "helper", "transportLayer": true}}),
                "ForceIPv6",
            ),
            (
                json!({"streamSettings": {"sockopt": {"dialerProxy": "helper"}}}),
                "ForceIPv6",
            ),
        ] {
            let mut wg = json!({"tag": "wg", "protocol": protocol, "settings": {
                "secretKey": format!("{key}="), "address": ["10.0.0.2/32"],
                "peers": [{"endpoint": "wg.example:51820", "publicKey": format!("{key}=")}]}});
            wg.as_object_mut()
                .unwrap()
                .extend(dial.as_object().unwrap().clone());
            let endpoints = compile_with(json!({"outbounds": [wg,
                    {"tag": "helper", "protocol": "freedom", "settings": {"domainStrategy": "ForceIPv6"}}]}), None, &RuntimeOptions::default())
            .unwrap()
            .endpoints;
            assert_eq!(endpoints[0].domain_strategy, strategy, "{protocol} {dial}");
        }
    }
    // Xray reads a null Dest or Target as a REALITY server and refuses the client.
    let reality = |name: &str| {
        let mut proxy = node("proxy", "vless.example");
        proxy["streamSettings"] = json!({"network": "raw", "security": "reality", "realitySettings": {
            "fingerprint": "chrome", "publicKey": key, "shortId": "01234567", "serverName": "sni.example", name: null}});
        compile(proxy)
    };
    for name in ["Dest", "Target"] {
        assert!(reality(name).is_err(), "{name}");
    }
    for name in ["dest", "target"] {
        assert!(reality(name).is_ok(), "{name}");
    }
}

#[test]
fn endpoints_and_xray_agree_on_miscased_dial_keys() {
    let compile = |outbounds: Value, runtime: &RuntimeOptions| {
        compile_with(json!({"outbounds": outbounds}), None, runtime)
    };
    let plain = RuntimeOptions::default();
    let fragmented = RuntimeOptions {
        fragmentation_enabled: true,
        ..RuntimeOptions::default()
    };
    let muxed = RuntimeOptions {
        mux_enabled: true,
        ..RuntimeOptions::default()
    };
    let penetrate = |key: &str| {
        let mut upload = node("proxy", "upload.example");
        upload["streamSettings"] = json!({"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "upload.example"},
            "sockopt": {key: true}, "xhttpSettings": {"path": "/x", "mode": "packet-up", "downloadSettings": {
                "address": "download.example", "port": 8443, "network": "xhttp", "security": "tls",
                "tlsSettings": {"serverName": "download.example"}, "xhttpSettings": {"path": "/x"},
                "sockopt": {"dialerProxy": "edge"}}}});
        json!([upload, node("edge", "edge.example")])
    };
    let target = |key: &str| {
        json!([node("proxy", "vless.example"), {"tag": "redirect", "protocol": "freedom",
            "settings": {"redirect": "redirect.example:443", key: "ForceIPv6", "domainStrategy": "ForceIPv4"}}])
    };
    let alpn = |key: &str| {
        let mut upload = node("proxy", "upload.example");
        upload["streamSettings"] = json!({"network": "xhttp", "security": "tls",
            "tlsSettings": {"serverName": "upload.example", key: ["h3"]}, "xhttpSettings": {"path": "/x", "mode": "packet-up"}});
        json!([upload])
    };
    let flow = |key: &str| {
        let mut vision = node("proxy", "vless.example");
        vision["settings"][key] = json!("xtls-rprx-vision");
        json!([vision])
    };
    let mux = |key: &str| {
        let mut proxy = node("proxy", "vless.example");
        proxy[key] = json!({"enabled": false});
        json!([proxy])
    };
    // Xray reads each of these in any case: penetration, the freedom target strategy,
    // HTTP/3, the Vision flow and the provider's own mux choice.
    for (outbounds, runtime) in [
        (penetrate("Penetrate"), &plain),
        (target("TargetStrategy"), &plain),
        (alpn("ALPN"), &fragmented),
        (flow("Flow"), &muxed),
        (mux("Mux"), &muxed),
    ] {
        assert!(
            compile(outbounds.clone(), runtime).is_err(),
            "{outbounds} compiled"
        );
    }
    let endpoint = |outbounds, host: &str| {
        compile(outbounds, &plain)
            .unwrap()
            .endpoints
            .into_iter()
            .find(|endpoint| endpoint.host == host)
            .unwrap()
    };
    assert!(endpoint(penetrate("penetrate"), "download.example").physical);
    assert_eq!(
        endpoint(target("targetStrategy"), "redirect.example").domain_strategy,
        "ForceIPv6"
    );
    assert!(!endpoint(alpn("alpn"), "upload.example").supports_tcp_probe);
    // HTTP/3 cannot carry fragments, so the server connects without them.
    let config: Value =
        serde_json::from_slice(&compile(alpn("alpn"), &fragmented).unwrap().config).unwrap();
    let outbounds = config["outbounds"].as_array().unwrap();
    assert_eq!(outbounds[0]["tag"], "proxy");
    assert!(
        outbounds[0]
            .pointer("/streamSettings/sockopt/dialerProxy")
            .is_none()
    );
    assert!(
        !outbounds
            .iter()
            .any(|outbound| outbound["settings"]["fragment"].is_object())
    );
    for outbounds in [flow("flow"), mux("mux")] {
        let config: Value =
            serde_json::from_slice(&compile(outbounds, &muxed).unwrap().config).unwrap();
        let proxy = outbound(&config, "proxy");
        assert_eq!(proxy["mux"], json!({"enabled": false}));
    }
}

#[test]
fn endpoints_and_xray_agree_on_miscased_chaining_keys() {
    let id = "00000000-0000-4000-8000-000000000001";
    let profile = |outbounds: Value| {
        compile_with(
            json!({"outbounds": outbounds}),
            None,
            &RuntimeOptions::default(),
        )
    };
    let redirect = |key: &str| {
        json!([{"tag": "proxy", "protocol": "vless", "settings": {"address": "vless.example", "port": 443, "id": id, "encryption": "none"}},
            {"tag": "redirect", "protocol": "freedom", "settings": {key: "203.0.113.5:443"}}])
    };
    let download = json!({"address": "download.example", "port": 8443, "network": "xhttp", "security": "tls",
        "tlsSettings": {"serverName": "download.example"}, "xhttpSettings": {"path": "/x"}});
    let chained = |key: &str| {
        json!([{"tag": "proxy", "protocol": "vless", "settings": {"address": "upload.example", "port": 443, "id": id, "encryption": "none"},
                "streamSettings": {"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "upload.example"},
                    "xhttpSettings": {"path": "/x", "mode": "packet-up", "downloadSettings": download}},
                "proxySettings": {"tag": "edge", key: true}},
            {"tag": "edge", "protocol": "vless", "settings": {"address": "edge.example", "port": 443, "id": id, "encryption": "none"}}])
    };
    // Xray dials a freedom Redirect and chains a TransportLayer proxy in any case.
    for outbounds in [
        redirect("Redirect"),
        redirect("REDIRECT"),
        chained("TransportLayer"),
    ] {
        assert!(profile(outbounds.clone()).is_err(), "{outbounds} compiled");
    }
    let hosts = |outbounds| -> Vec<String> {
        profile(outbounds)
            .unwrap()
            .endpoints
            .into_iter()
            .map(|endpoint| endpoint.host)
            .collect()
    };
    assert_eq!(
        hosts(redirect("redirect")),
        ["vless.example", "203.0.113.5"]
    );
    assert_eq!(
        hosts(chained("transportLayer")),
        ["upload.example", "download.example", "edge.example"]
    );
}

// Inherited provider DNS also decides where lookups other than A and AAAA go.
#[test]
fn dns_outbound_forwards_other_query_types_to_the_inherited_resolver() {
    let config = compile(
        json!({"outbounds": [node("provider", "edge.example.com")],
            "dns": {"tag": "provider-dns", "servers": [
                "fakedns", {"address": "tcp://9.9.9.9:5353"}, "8.8.8.8"]}}),
        None,
    );
    let outbounds = config["outbounds"].as_array().unwrap();
    let dns = outbounds
        .iter()
        .find(|outbound| outbound["protocol"] == "dns")
        .unwrap();
    assert_eq!(dns["settings"]["address"], "9.9.9.9");
    assert_eq!(dns["settings"]["port"], 5353);
    assert_eq!(dns["settings"]["network"], "tcp");
    // The provider's resolvers replace the settings; the IPv6 check of Automatic stays.
    assert_eq!(dns["settings"]["checkIPv6"], true);
    let forward = outbounds
        .iter()
        .find(|outbound| outbound["tag"] == dns["streamSettings"]["sockopt"]["dialerProxy"])
        .unwrap();
    assert_eq!(forward["protocol"], "loopback");
    assert_eq!(forward["settings"]["inboundTag"], "provider-dns");
}

// A provider's DNS without a tag forwards its lookups as a compiled DNS does, under the tag
// of Elarni's DNS client.
#[test]
fn an_inherited_dns_without_a_tag_takes_the_dns_client_tag() {
    for dns in [
        json!({"servers": ["8.8.8.8"]}),
        json!({"tag": null, "servers": ["8.8.8.8"]}),
        json!({"tag": "", "servers": ["8.8.8.8"]}),
    ] {
        let config = compile(
            json!({"outbounds": [node("provider", "edge.example.com")], "dns": dns}),
            None,
        );
        assert_eq!(config["dns"]["tag"], "elarni-dns-client");
        assert_eq!(config["dns"]["servers"], json!(["8.8.8.8"]));
        let forward = outbound(&config, "elarni-dns-forward");
        assert_eq!(forward["settings"]["inboundTag"], "elarni-dns-client");
    }
}

// A resolver that skips fallback answers only its own domains, so lookups of other
// names must not reach it, often directly, as a domestic resolver.
#[test]
fn dns_outbound_skips_a_resolver_limited_to_its_domains() {
    let domestic = json!({"address": "223.5.5.5", "domains": ["domain:cn"], "skipFallback": true});
    for (servers, address) in [
        (json!([domestic, "8.8.8.8"]), "8.8.8.8"),
        (json!([domestic, "https://dns.google/dns-query"]), "1.1.1.1"),
    ] {
        let config = compile(
            json!({"outbounds": [node("provider", "edge.example.com")], "dns": {"servers": servers}}),
            None,
        );
        let dns = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["protocol"] == "dns")
            .unwrap();
        assert_eq!(dns["settings"]["address"], address, "{servers}");
    }
}

// Listing "-1" gives unidentified traffic (WSL, virtual machines, closed sockets) a target
// of its own, in either mode, instead of the one "Only listed" adds.
#[test]
fn listed_unknown_owner_takes_its_own_target() {
    use crate::model::PerAppMode;
    let mut runtime = per_app_runtime(json!([{"process":"-1", "target":"direct"}]));
    runtime.per_app_processes = vec!["-1".into(), "telegram".into()];
    for mode in [PerAppMode::ProxyOnly, PerAppMode::Bypass] {
        runtime.per_app_mode = mode;
        let config = compile_per_app(&runtime).unwrap();
        let unknown: Vec<&Value> = config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| {
                rule["process"]
                    .as_array()
                    .is_some_and(|names| names.contains(&json!("-1")))
            })
            .collect();
        assert_eq!(unknown.len(), 1, "{mode:?}");
        // In Bypass telegram goes direct too, and the neighbours share the rule.
        let shared = match mode {
            PerAppMode::Bypass => json!(["-1", "telegram"]),
            _ => json!(["-1"]),
        };
        assert_eq!(unknown[0]["process"], shared, "{mode:?}");
        assert_eq!(unknown[0]["outboundTag"], "elarni-direct", "{mode:?}");
    }
    // Listed without a target, it follows the mode like any listed app.
    runtime.per_app_targets.clear();
    runtime.per_app_mode = PerAppMode::Bypass;
    let config = compile_per_app(&runtime).unwrap();
    let rules = config["routing"]["rules"].as_array().unwrap();
    let listed = rules
        .iter()
        .find(|rule| rule.get("process").is_some())
        .unwrap();
    assert_eq!(listed["process"], json!(runtime.per_app_processes));
    assert_eq!(listed["outboundTag"], "elarni-direct");
}

// "children:<rule>" also takes the programs a listed app starts. A program listed on its own
// keeps its own target: every rule that matches a program by itself comes before any rule that
// matches parents.
#[test]
fn per_app_children_rules_follow_the_direct_ones() {
    let mut runtime = per_app_runtime(json!([
        {"process":"children:/opt/claude/claude", "target":"routing"},
        {"process":"/home/u/.local/bin/claude-code", "target":"direct"}
    ]));
    runtime.per_app_processes = vec![
        "children:/opt/claude/claude".into(),
        "/home/u/.local/bin/claude-code".into(),
        "telegram".into(),
    ];
    let config = compile_per_app(&runtime).unwrap();
    let listed: Vec<&Value> = config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| {
            rule["ruleTag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("elarni-per-app-listed-"))
        })
        .collect();
    let processes: Vec<&Value> = listed.iter().map(|rule| &rule["process"]).collect();
    assert_eq!(
        processes,
        [
            &json!(["/opt/claude/claude"]),
            // Both go direct, so they share a rule.
            &json!(["/home/u/.local/bin/claude-code", "telegram"]),
            &json!(["children:/opt/claude/claude"]),
        ]
    );
    assert_eq!(listed[0]["outboundTag"], listed[2]["outboundTag"]);
    assert_ne!(listed[0]["outboundTag"], "elarni-direct");
    assert_eq!(listed[1]["outboundTag"], "elarni-direct");
    for invalid in [
        "children:",
        "children:-1",
        "children:children:/opt/x",
        "exact:",
        "children:exact:",
    ] {
        runtime.per_app_processes = vec![invalid.into()];
        runtime.per_app_targets.clear();
        assert!(compile_per_app(&runtime).is_err(), "{invalid}");
    }
    // "exact:<path>" names a path as written; the core compares it.
    for valid in [
        "exact:/opt/python/3.12/bin/python",
        "children:exact:/opt/python/3.12/",
    ] {
        runtime.per_app_processes = vec![valid.into()];
        assert!(compile_per_app(&runtime).is_ok(), "{valid}");
    }
}

/// The listed per-app rules in the router's order: each rule's programs and its target
/// ("direct", "block", "routing" for the re-entry, or the outbound's tag). Their tags are
/// numbered from 0 without a gap, between the DNS rule and the rule for the other programs.
fn listed_per_app_rules(mode: &str, processes: &[&str], targets: Value) -> Vec<(Value, String)> {
    let runtime: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": mode, "perAppProcesses": processes, "perAppTargets": targets}))
    .unwrap();
    let config = compile_per_app(&runtime).unwrap();
    listed_rules(after_own_subnet_block(&config))
}

/// listed_per_app_rules as Windows (`windows`) or another system orders them, whichever system
/// the tests run on.
fn listed_per_app_rules_on(
    windows: bool,
    mode: &str,
    processes: &[&str],
    targets: Value,
) -> Vec<(Value, String)> {
    let system = if windows {
        PerAppSystem::Windows
    } else {
        PerAppSystem::Other
    };
    let config = per_app_config_on(
        system,
        json!({"perAppMode": mode, "perAppProcesses": processes, "perAppTargets": targets}),
    );
    listed_rules(config["routing"]["rules"].as_array().unwrap())
}

/// A tunnel with the per-app rules of `runtime` as `system` gets them.
fn per_app_config_on(system: PerAppSystem, runtime: Value) -> Value {
    let runtime: RuntimeOptions = serde_json::from_value(runtime).unwrap();
    let mut config = json!({"inbounds": [{"tag": "elarni-tun", "protocol": "tun"}],
        "outbounds": [{"tag": "elarni-proxy", "protocol": "freedom"},
            {"tag": "elarni-direct", "protocol": "freedom"},
            {"tag": "elarni-block", "protocol": "blackhole"}],
        "routing": {"rules": []}});
    crate::compiler::apply_per_app_routing_on(&mut config, &runtime, "elarni-", system).unwrap();
    config
}

// Android names no owner for a socket of an app the VPN leaves out, which can still send into the
// tunnel by binding to its interface: such a flow must reach nothing, DNS included, in either mode.
// An app in the VPN has its owner found while its socket exists, so only what is left of a closed
// one is lost.
#[test]
fn android_blocks_flows_without_an_owner_before_every_other_per_app_rule() {
    for mode in ["bypass", "proxyOnly"] {
        // "Bypass listed" has Android's resolver in the VPN, so it needs no way of its own there.
        let host = (mode == "bypass").then_some("dot.example");
        let config = per_app_config_on(
            PerAppSystem::Android,
            json!({"perAppMode": mode, "perAppProcesses": ["10123", "10200"],
                "perAppTargets": [{"process": "10200", "target": "block"}], "privateDnsHost": host}),
        );
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"type": "field", "inboundTag": ["elarni-tun"], "network": "tcp,udp",
                "process": ["-1"], "outboundTag": "elarni-block",
                "ruleTag": "elarni-per-app-unknown"}),
            "{mode}"
        );
        // No other rule names the unknown owner.
        assert_eq!(
            listed_rules(&rules[1..])
                .into_iter()
                .map(|(processes, _)| processes)
                .collect::<Vec<_>>(),
            [json!(["10123"]), json!(["10200"])],
            "{mode}"
        );
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 4, "{mode}");
    }
}

// With a Private DNS provider set, Android's resolver asks it for every app and for itself, by
// sockets of its own. "Only listed" leaves the resolver out of the VPN, so Android names no owner for
// them: the questions about the provider's name and the connections to it must go on, and only to it.
#[test]
fn android_only_listed_carries_the_private_dns_provider_and_nothing_else() {
    let config = per_app_config_on(
        PerAppSystem::Android,
        json!({"perAppMode": "proxyOnly", "perAppProcesses": ["10123"], "privateDnsHost": "dot.example"}),
    );
    let rules = config["routing"]["rules"].as_array().unwrap();
    let order: Vec<&str> = rules
        .iter()
        .map(|rule| rule["ruleTag"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        [
            "elarni-per-app-private-dns",
            "elarni-per-app-private-dns-name",
            "elarni-per-app-unknown",
            "elarni-per-app-dns",
            "elarni-per-app-listed-0",
            "elarni-per-app-other"
        ]
    );
    for (rule, network, port) in [(&rules[0], "tcp", 853), (&rules[1], "tcp,udp", 53)] {
        assert_eq!(
            (&rule["process"], &rule["network"], &rule["port"]),
            (&json!(["-1"]), &json!(network), &json!(port))
        );
    }
    // Whatever address such a socket asks for, the connection goes to the provider, through the
    // tunnel's own rules.
    let provider = outbound(&config, rules[0]["outboundTag"].as_str().unwrap());
    assert_eq!(provider["protocol"], "freedom");
    assert_eq!(provider["settings"], json!({"redirect": "dot.example:853"}));
    // The device itself never looks the provider up or connects to it.
    let endpoints = crate::profile::profile_endpoints(&config).unwrap();
    assert_eq!(
        endpoints
            .iter()
            .map(|endpoint| (
                endpoint.host.as_str(),
                endpoint.physical,
                endpoint.owner_kind
            ))
            .collect::<Vec<_>>(),
        [(
            "dot.example",
            false,
            crate::profile::EndpointOwnerKind::Helper
        )]
    );
    // Of the tunnel's DNS such a socket learns that provider's address and nothing else.
    let name = outbound(&config, rules[1]["outboundTag"].as_str().unwrap());
    assert_eq!(name["protocol"], "dns");
    assert_eq!(
        name["settings"],
        json!({"rules": [
            {"action": "hijack", "qType": "1,28", "domain": ["full:dot.example"]},
            {"action": "return", "rCode": 5}]})
    );
    let reentry = &rules[3]["outboundTag"];
    for helper in [provider, name] {
        assert_eq!(helper["streamSettings"]["sockopt"]["dialerProxy"], *reentry);
    }
    assert_eq!(rules[2]["outboundTag"], "elarni-block");
    // A name Android could not have accepted opens nothing.
    for host in [
        "",
        "dot example",
        "dot.example:853",
        "-dot.example",
        "192.0.2.53",
    ] {
        let config = per_app_config_on(
            PerAppSystem::Android,
            json!({"perAppMode": "proxyOnly", "perAppProcesses": ["10123"], "privateDnsHost": host}),
        );
        assert_eq!(
            config["routing"]["rules"][0]["ruleTag"], "elarni-per-app-unknown",
            "{host}"
        );
    }
    // Elsewhere the owner is often unknown for good reasons, and no provider is asked for.
    for system in [PerAppSystem::Windows, PerAppSystem::Other] {
        let config = per_app_config_on(
            system,
            json!({"perAppMode": "proxyOnly", "perAppProcesses": ["curl"], "privateDnsHost": "dot.example"}),
        );
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["ruleTag"], "elarni-per-app-dns");
        assert_eq!(
            listed_rules(rules),
            per_app_rules(&[(json!(["curl", "-1"]), "routing")])
        );
    }
}

/// The listed rules of per-app rules that start with the DNS rule.
fn listed_rules(rules: &[Value]) -> Vec<(Value, String)> {
    assert_eq!(rules[0]["ruleTag"], "elarni-per-app-dns");
    let reentry = rules[0]["outboundTag"].as_str().unwrap();
    let count = rules
        .iter()
        .position(|rule| rule["ruleTag"] == "elarni-per-app-other")
        .unwrap()
        - 1;
    rules[1..=count]
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            assert_eq!(rule["ruleTag"], format!("elarni-per-app-listed-{index}"));
            assert_eq!(rule["inboundTag"], json!(["elarni-tun"]));
            let target = match rule["outboundTag"].as_str().unwrap() {
                tag if tag == reentry => "routing",
                "elarni-direct" => "direct",
                "elarni-block" => "block",
                tag => tag,
            };
            (rule["process"].clone(), target.to_owned())
        })
        .collect()
}

fn per_app_rules(rules: &[(Value, &str)]) -> Vec<(Value, String)> {
    rules
        .iter()
        .map(|(processes, target)| (processes.clone(), (*target).to_owned()))
        .collect()
}

// The router takes the first rule that matches: a program listed inside a listed folder keeps
// its own target, whichever was listed or given a target first. In Bypass the editor saves no
// target for Direct, so the program's rule must win without one.
#[test]
fn per_app_program_inside_a_listed_folder_keeps_its_own_target() {
    let folder = r"C:\Games\";
    let program = r"C:\Games\x.exe";
    for processes in [[folder, program], [program, folder]] {
        assert_eq!(
            listed_per_app_rules(
                "bypass",
                &processes,
                json!([{"process": folder, "target": "block"}])
            ),
            per_app_rules(&[(json!([program]), "direct"), (json!([folder]), "block")]),
            "{processes:?}"
        );
    }
    for target in ["routing", "direct"] {
        let folder_first = json!([{"process": folder, "target": "block"},
            {"process": program, "target": target}]);
        let program_first = json!([{"process": program, "target": target},
            {"process": folder, "target": "block"}]);
        let expected = per_app_rules(&[(json!([program]), target), (json!([folder]), "block")]);
        for targets in [folder_first, program_first] {
            assert_eq!(
                listed_per_app_rules("bypass", &[folder, program], targets.clone()),
                expected,
                "{targets}"
            );
        }
    }
}

// "children:X" also takes X itself, unless X is listed on its own: then X keeps its own target.
#[test]
fn per_app_program_listed_beside_its_children_rule_keeps_its_own_target() {
    let blocked = json!({"process": "children:/opt/a", "target": "block"});
    let direct = json!({"process": "/opt/a", "target": "direct"});
    for processes in [["children:/opt/a", "/opt/a"], ["/opt/a", "children:/opt/a"]] {
        for targets in [
            json!([blocked.clone(), direct.clone()]),
            json!([direct.clone(), blocked.clone()]),
        ] {
            for mode in ["bypass", "proxyOnly"] {
                let rules = listed_per_app_rules(mode, &processes, targets.clone());
                assert_eq!(
                    rules[0],
                    (json!(["/opt/a"]), "direct".to_owned()),
                    "{mode} {processes:?} {targets}"
                );
                assert_eq!(
                    rules.last().unwrap(),
                    &(json!(["children:/opt/a"]), "block".to_owned()),
                    "{mode} {processes:?} {targets}"
                );
                let holding = rules
                    .iter()
                    .filter(|(names, _)| names.as_array().unwrap().contains(&json!("/opt/a")))
                    .count();
                assert_eq!(holding, 1, "{mode} {processes:?} {targets}");
            }
        }
    }
    // Not listed on its own, X takes the target of its "children:" rule, before every folder.
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &["/opt/", "children:/opt/a"],
            json!([{"process": "children:/opt/a", "target": "block"}])
        ),
        per_app_rules(&[
            (json!(["/opt/a"]), "block"),
            (json!(["/opt/"]), "direct"),
            (json!(["children:/opt/a"]), "block"),
        ])
    );
}

// X listed on its own in another spelling of the same rule is still listed on its own, so its
// "children:" rule adds no rule for X that could come first: "exact:" names the same program (the
// editor writes "children:exact:X" when "exact" is switched on for a "children:" rule), a bare
// name matches with or without ".exe", and Windows ignores case and reads "\" as "/".
#[test]
fn per_app_program_listed_in_another_spelling_beside_its_children_rule_keeps_its_own_target() {
    for (program, children) in [
        ("/opt/a", "children:exact:/opt/a"),
        ("exact:/opt/a", "children:/opt/a"),
        ("curl", "children:curl.exe"),
    ] {
        for processes in [[program, children], [children, program]] {
            for mode in ["bypass", "proxyOnly"] {
                let rules = listed_per_app_rules(
                    mode,
                    &processes,
                    json!([{"process": program, "target": "direct"},
                        {"process": children, "target": "block"}]),
                );
                assert_eq!(
                    rules[0],
                    (json!([program]), "direct".to_owned()),
                    "{mode} {processes:?}"
                );
                assert_eq!(
                    rules.last().unwrap(),
                    &(json!([children]), "block".to_owned()),
                    "{mode} {processes:?}"
                );
                // No rule of its own for the program inside "children:".
                let inner = children.strip_prefix("children:").unwrap();
                assert!(
                    rules
                        .iter()
                        .all(|(names, _)| !names.as_array().unwrap().contains(&json!(inner))),
                    "{mode} {processes:?} {rules:?}"
                );
            }
        }
    }
    let windows_case = [r"children:C:\A\a.exe", r"c:\a\a.exe"];
    let blocked = json!([{"process": r"children:C:\A\a.exe", "target": "block"}]);
    assert_eq!(
        listed_per_app_rules_on(true, "bypass", &windows_case, blocked.clone()),
        per_app_rules(&[
            (json!([r"c:\a\a.exe"]), "direct"),
            (json!([r"children:C:\A\a.exe"]), "block"),
        ])
    );
    // Elsewhere a name in another case is another program, which its "children:" rule takes too.
    assert_eq!(
        listed_per_app_rules_on(
            false,
            "bypass",
            &["children:/opt/A", "/opt/a"],
            json!([{"process": "children:/opt/A", "target": "block"}])
        ),
        per_app_rules(&[
            (json!(["/opt/A"]), "block"),
            (json!(["/opt/a"]), "direct"),
            (json!(["children:/opt/A"]), "block"),
        ])
    );
}

// On Windows a Microsoft Store package's folder matches the package wherever its programs run: a
// hosted app runs System32's WWAHost.exe, a background task backgroundTaskHost.exe. The host
// rule takes every hosted app, so the package's is the more specific one, as "service:" is
// beside svchost.exe, and it decides whichever is listed first or has a target.
#[test]
fn per_app_store_package_folder_beats_the_program_that_hosts_it() {
    let family = r"C:\Program Files\WindowsApps\Microsoft.ZuneMusic_8wekyb3d8bbwe\";
    let one_version =
        r"C:\Program Files\WindowsApps\Microsoft.ZuneMusic_11.2408.12.0_x64__8wekyb3d8bbwe\";
    let host = r"C:\Windows\System32\WWAHost.exe";
    for package in [family, one_version] {
        for hosting in [
            host,
            "WWAHost",
            r"C:\Windows\System32\backgroundTaskHost.exe",
        ] {
            // In Bypass the editor saves no target for Direct.
            for targets in [
                json!([{"process": package, "target": "block"}]),
                json!([{"process": hosting, "target": "direct"},
                    {"process": package, "target": "block"}]),
            ] {
                for processes in [[hosting, package], [package, hosting]] {
                    assert_eq!(
                        listed_per_app_rules_on(true, "bypass", &processes, targets.clone()),
                        per_app_rules(&[(json!([package]), "block"), (json!([hosting]), "direct")]),
                        "{processes:?} {targets}"
                    );
                }
            }
        }
    }
    // Elsewhere it is a folder like any other, and so is an "exact:" folder, a folder inside a
    // package and one without the publisher.
    let exact = format!("exact:{family}");
    for (windows, folder) in [
        (false, family),
        (true, exact.as_str()),
        (
            true,
            r"C:\Program Files\WindowsApps\Microsoft.ZuneMusic_8wekyb3d8bbwe\app\",
        ),
        (true, r"C:\Program Files\WindowsApps\Microsoft.ZuneMusic\"),
    ] {
        assert_eq!(
            listed_per_app_rules_on(
                windows,
                "bypass",
                &[folder, host],
                json!([{"process": folder, "target": "block"}])
            ),
            per_app_rules(&[(json!([host]), "direct"), (json!([folder]), "block")]),
            "{windows} {folder}"
        );
    }
}

// A deeper folder wins over the folder around it; an "exact:" folder over the same folder
// that follows updates.
#[test]
fn per_app_deeper_folder_wins() {
    let targets = json!([{"process": "/a/", "target": "block"},
        {"process": "/a/b/", "target": "routing"}]);
    for processes in [["/a/", "/a/b/"], ["/a/b/", "/a/"]] {
        assert_eq!(
            listed_per_app_rules("bypass", &processes, targets.clone()),
            per_app_rules(&[(json!(["/a/b/"]), "routing"), (json!(["/a/"]), "block")]),
            "{processes:?}"
        );
    }
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &[
                r"C:\Games\",
                r"C:\Games\Steam\steamapps\common\",
                "C:/Games/Steam/"
            ],
            json!([{"process": r"C:\Games\Steam\steamapps\common\", "target": "block"},
                {"process": "C:/Games/Steam/", "target": "routing"}])
        ),
        per_app_rules(&[
            (json!([r"C:\Games\Steam\steamapps\common\"]), "block"),
            (json!(["C:/Games/Steam/"]), "routing"),
            (json!([r"C:\Games\"]), "direct"),
        ])
    );
    for processes in [
        ["/opt/python/", "exact:/opt/python/"],
        ["exact:/opt/python/", "/opt/python/"],
    ] {
        assert_eq!(
            listed_per_app_rules(
                "bypass",
                &processes,
                json!([{"process": "/opt/python/", "target": "block"}])
            ),
            per_app_rules(&[
                (json!(["exact:/opt/python/"]), "direct"),
                (json!(["/opt/python/"]), "block"),
            ]),
            "{processes:?}"
        );
    }
    // An AppImage folder is a folder; one image is a named app.
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &[
                "appimage:/opt/apps/",
                "/opt/",
                "appimage:/opt/apps/x.AppImage"
            ],
            json!([{"process": "appimage:/opt/apps/", "target": "block"},
                {"process": "/opt/", "target": "routing"}])
        ),
        per_app_rules(&[
            (json!(["appimage:/opt/apps/x.AppImage"]), "direct"),
            (json!(["appimage:/opt/apps/"]), "block"),
            (json!(["/opt/"]), "routing"),
        ])
    );
}

// A named app (a service, a Flatpak, an AppImage) before a program path, a path before a bare
// name, and an "exact:" path before one that follows updates.
#[test]
fn per_app_named_app_then_path_then_bare_name() {
    let svchost = r"C:\Windows\System32\svchost.exe";
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &[svchost, "service:DoSvc"],
            json!([{"process": svchost, "target": "direct"},
                {"process": "service:DoSvc", "target": "block"}])
        ),
        per_app_rules(&[
            (json!(["service:DoSvc"]), "block"),
            (json!([svchost]), "direct"),
        ])
    );
    for processes in [["curl", "/usr/bin/curl"], ["/usr/bin/curl", "curl"]] {
        assert_eq!(
            listed_per_app_rules(
                "bypass",
                &processes,
                json!([{"process": "curl", "target": "block"},
                    {"process": "/usr/bin/curl", "target": "routing"}])
            ),
            per_app_rules(&[
                (json!(["/usr/bin/curl"]), "routing"),
                (json!(["curl"]), "block"),
            ]),
            "{processes:?}"
        );
    }
    // The 3.12 rule follows updates, so it also matches 3.13; the "exact:" rule names only 3.13.
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &[
                "/opt/python/3.12/bin/python",
                "exact:/opt/python/3.13/bin/python",
                "flatpak:org.mozilla.firefox",
            ],
            json!([{"process": "/opt/python/3.12/bin/python", "target": "block"},
                {"process": "flatpak:org.mozilla.firefox", "target": "routing"}])
        ),
        per_app_rules(&[
            (json!(["flatpak:org.mozilla.firefox"]), "routing"),
            (json!(["exact:/opt/python/3.13/bin/python"]), "direct"),
            (json!(["/opt/python/3.12/bin/python"]), "block"),
        ])
    );
    // The 1.2.0 image's rule follows updates, so it also matches 2.0.0; the "exact:" rule names
    // only 2.0.0.
    for processes in [
        [
            "appimage:/opt/apps/App-1.2.0.AppImage",
            "exact:appimage:/opt/apps/App-2.0.0.AppImage",
        ],
        [
            "exact:appimage:/opt/apps/App-2.0.0.AppImage",
            "appimage:/opt/apps/App-1.2.0.AppImage",
        ],
    ] {
        assert_eq!(
            listed_per_app_rules(
                "bypass",
                &processes,
                json!([{"process": "exact:appimage:/opt/apps/App-2.0.0.AppImage", "target": "block"}])
            ),
            per_app_rules(&[
                (
                    json!(["exact:appimage:/opt/apps/App-2.0.0.AppImage"]),
                    "block"
                ),
                (json!(["appimage:/opt/apps/App-1.2.0.AppImage"]), "direct"),
            ]),
            "{processes:?}"
        );
    }
}

// Neighbours with one target share a router rule; the same target after another one is a rule
// of its own, so the order holds.
#[test]
fn per_app_neighbours_with_one_target_share_a_rule() {
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &["curl", "wget", "steam", "telegram"],
            json!([{"process": "steam", "target": "block"}])
        ),
        per_app_rules(&[
            (json!(["curl", "wget"]), "direct"),
            (json!(["steam"]), "block"),
            (json!(["telegram"]), "direct"),
        ])
    );
    assert_eq!(
        listed_per_app_rules(
            "bypass",
            &["/opt/games/", "curl", "/usr/bin/git"],
            json!([{"process": "/opt/games/", "target": "block"}])
        ),
        per_app_rules(&[
            (json!(["/usr/bin/git", "curl"]), "direct"),
            (json!(["/opt/games/"]), "block"),
        ])
    );
    // "Only listed" still adds the unidentified owner ("-1") with the mode's target.
    assert_eq!(
        listed_per_app_rules(
            "proxyOnly",
            &["/opt/games/", "curl"],
            json!([{"process": "/opt/games/", "target": "block"}])
        ),
        per_app_rules(&[
            (json!(["curl", "-1"]), "routing"),
            (json!(["/opt/games/"]), "block"),
        ])
    );
}

// Xray and the Go importer ignore top-level keys they do not know: Happ JSON subscriptions
// carry "meta", Xray configs "version" and "geodata". Refusing them lost the subscription.
// Xray reads a known key in any case, though, so a miscased one is still refused.
#[test]
fn unknown_top_level_keys_are_dropped() {
    let config = compile(
        json!({"outbounds": [node("proxy", "edge.example.com")],
            "meta": {"title": "Provider"}, "version": {"min": "25.1.1"}, "geodata": {"loader": "memconservative"}}),
        None,
    );
    for key in ["meta", "version", "geodata"] {
        assert!(config.get(key).is_none(), "{key} kept");
    }
    assert_eq!(config["outbounds"][0]["tag"], "proxy");
    assert_eq!(
        config["outbounds"][0]["settings"]["address"],
        "edge.example.com"
    );
    for key in [
        "Policy",
        "STATS",
        "FakeDNS",
        "Remarks",
        "Log",
        "Transport",
        "Metrics",
        "API",
        "Env",
    ] {
        let mut profile = json!({"outbounds": [node("proxy", "edge.example.com")]});
        profile[key] = json!({});
        assert!(
            compile_with(profile, None, &RuntimeOptions::default()).is_err(),
            "{key} accepted"
        );
    }
}

// Older imports stored an IPv6 server in brackets. The platform resolves an endpoint host
// that is not an IP literal, and the bracketed form never parsed as one.
#[test]
fn bracketed_ipv6_server_addresses_are_ip_literals() {
    let server = node("v6", "[2001:db8::10]");
    let profile = json!({"outbounds": [server]});
    let endpoints = crate::profile::profile_endpoints(&profile).unwrap();
    assert_eq!(endpoints[0].host, "2001:db8::10");
    assert_eq!(endpoints[0].addresses, ["2001:db8::10"]);
    let compiled = compile_with(profile, None, &RuntimeOptions::default()).unwrap();
    assert_eq!(compiled.endpoints[0].host, "2001:db8::10");
    // An IP literal pins without a lookup.
    let pinned = crate::profile::prepare_config(
        serde_json::from_slice(&compiled.config).unwrap(),
        &Default::default(),
        &Default::default(),
        true,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        pinned["outbounds"][0]["settings"]["address"],
        "2001:db8::10"
    );
    let routes: RouteModel =
        serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"]})).unwrap();
    let (_, host) = compile_outbound_with(
        node("v6", "[2001:db8::10]"),
        &routes,
        &RuntimeOptions::default(),
    )
    .unwrap();
    assert_eq!(host, "2001:db8::10");
}

fn fingerprint_runtime(value: &str) -> RuntimeOptions {
    serde_json::from_value(json!({"tlsFingerprint": value})).unwrap()
}

fn compile_server(outbound: Value, runtime: &RuntimeOptions) -> Value {
    let routes: RouteModel =
        serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"]})).unwrap();
    let (bytes, _) = compile_outbound_with(outbound, &routes, runtime).unwrap();
    serde_json::from_slice::<Value>(&bytes).unwrap()["outbounds"][0].clone()
}

// The setting replaces the hello a link asked for wherever Xray sends a TLS hello over TCP.
#[test]
fn tls_fingerprint_override_replaces_the_links_hello_on_tls_and_reality() {
    let firefox = fingerprint_runtime("firefox");
    // A TLS link without `fp`, and one that names another browser.
    let mut named = node("named", "named.example.com");
    named["streamSettings"]["tlsSettings"]["fingerprint"] = json!("chrome");
    for source in [node("plain", "plain.example.com"), named] {
        let stream = compile_server(source, &firefox)["streamSettings"].clone();
        assert_eq!(
            stream["tlsSettings"],
            json!({"serverName": "peer.example.com", "fingerprint": "firefox"})
        );
    }
    let mut reality = node("reality", "reality.example.com");
    reality["streamSettings"] = json!({"network": "raw", "security": "reality", "realitySettings": {
        "serverName": "cover.example.com", "publicKey": "key", "shortId": "01", "fingerprint": "chrome"}});
    assert_eq!(
        compile_server(reality, &firefox)["streamSettings"]["realitySettings"],
        json!({"serverName": "cover.example.com", "publicKey": "key", "shortId": "01", "fingerprint": "firefox"})
    );
    // TLS settings a link left out or wrote as null still take the hello.
    for missing in [None, Some(Value::Null)] {
        let mut bare = node("bare", "bare.example.com");
        let stream = bare["streamSettings"].as_object_mut().unwrap();
        stream.remove("tlsSettings");
        if let Some(value) = missing {
            stream.insert("tlsSettings".into(), value);
        }
        stream.insert("network".into(), json!("ws"));
        assert_eq!(
            compile_server(bare, &firefox)["streamSettings"]["tlsSettings"],
            json!({"fingerprint": "firefox"})
        );
    }
    for value in ["chrome", "safari", "random", "randomized"] {
        let stream = compile_server(
            node("server", "server.example.com"),
            &fingerprint_runtime(value),
        )["streamSettings"]
            .clone();
        assert_eq!(stream["tlsSettings"]["fingerprint"], value);
    }
}

// "server" is the default: the link's own hello, or Xray's when it names none.
#[test]
fn tls_fingerprint_default_keeps_the_links_hello() {
    let mut named = node("named", "named.example.com");
    named["streamSettings"]["tlsSettings"]["fingerprint"] = json!("safari");
    for runtime in [RuntimeOptions::default(), fingerprint_runtime("server")] {
        for source in [node("plain", "plain.example.com"), named.clone()] {
            assert_eq!(
                compile_server(source.clone(), &runtime)["streamSettings"],
                source["streamSettings"]
            );
        }
    }
    // A name the app does not offer is refused, not passed to the core.
    for value in ["edge", "Chrome", ""] {
        assert!(
            serde_json::from_value::<RuntimeOptions>(json!({"tlsFingerprint": value})).is_err(),
            "{value}"
        );
    }
}

// QUIC servers send no uTLS hello, and a server without TLS has none to change.
#[test]
fn tls_fingerprint_override_skips_streams_without_a_tcp_tls_hello() {
    let firefox = fingerprint_runtime("firefox");
    let mut hysteria = node("hysteria", "hysteria.example.com");
    hysteria["protocol"] = json!("hysteria");
    hysteria["settings"] = json!({"version": 2, "address": "hysteria.example.com", "port": 443});
    hysteria["streamSettings"] = json!({"network": "hysteria", "security": "tls",
        "tlsSettings": {"serverName": "peer.example.com"}, "hysteriaSettings": {"version": 2, "auth": "secret"}});
    let mut vless_hysteria = node("vless-hysteria", "quic.example.com");
    vless_hysteria["streamSettings"]["network"] = json!("hysteria");
    let mut h3 = node("h3", "h3.example.com");
    h3["streamSettings"]["network"] = json!("xhttp");
    h3["streamSettings"]["tlsSettings"]["alpn"] = json!(["h3"]);
    h3["streamSettings"]["xhttpSettings"] = json!({"path": "/"});
    let mut kcp = node("kcp", "kcp.example.com");
    kcp["streamSettings"]["network"] = json!("kcp");
    let mut cleartext = node("cleartext", "cleartext.example.com");
    cleartext["streamSettings"] = json!({"network": "ws", "security": "none"});
    for source in [hysteria, vless_hysteria, h3, kcp, cleartext] {
        assert_eq!(
            compile_server(source.clone(), &firefox)["streamSettings"],
            source["streamSettings"],
            "{}",
            source["tag"]
        );
    }
    // ShadowQUIC has no stream settings at all, and Xray refuses any on it.
    let shadowquic = json!({"tag": "shadowquic", "protocol": "shadowquic", "settings": {
        "address": "sq.example.com", "port": 443, "username": "user", "password": "synthetic",
        "serverName": "cover.example.com", "zeroRtt": true, "udpOverStream": false}});
    let mut expected = shadowquic.clone();
    expected["tag"] = json!("elarni-proxy");
    assert_eq!(compile_server(shadowquic, &firefox), expected);
}

// XHTTP can download over a second connection with its own TLS settings.
#[test]
fn tls_fingerprint_override_covers_the_xhttp_download_stream() {
    let mut upload = node("upload", "upload.example.com");
    upload["streamSettings"]["network"] = json!("xhttp");
    upload["streamSettings"]["xhttpSettings"] = json!({"path": "/up", "extra": {"downloadSettings": {
        "address": "download.example.com", "port": 443, "network": "xhttp", "security": "reality",
        "realitySettings": {"serverName": "cover.example.com", "publicKey": "key", "fingerprint": "chrome"},
        "xhttpSettings": {"path": "/down"}
    }}});
    let stream = compile_server(upload, &fingerprint_runtime("safari"))["streamSettings"].clone();
    assert_eq!(stream["tlsSettings"]["fingerprint"], "safari");
    assert_eq!(
        stream["xhttpSettings"]["extra"]["downloadSettings"]["realitySettings"]["fingerprint"],
        "safari"
    );
}

// A provider profile's backups and a per-app server connect with the same hello as the
// primary, with mux and fragmentation off.
#[test]
fn tls_fingerprint_override_covers_profile_backups_and_per_app_servers() {
    let mut runtime = per_app_runtime(json!([
        {"process":"telegram", "target":"server", "server": node("app", "app.example.com")},
    ]));
    runtime.tls_fingerprint = crate::model::TlsFingerprint::Firefox;
    let profile = json!({"outbounds":[node("proxy", "edge.example.com"), node("backup", "backup.example.com"),
        {"tag":"direct", "protocol":"freedom", "settings":{}}]});
    let compiled = compile_profile(
        profile,
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        None,
    )
    .unwrap();
    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    let mut servers = Vec::new();
    for outbound in config["outbounds"].as_array().unwrap() {
        if outbound["protocol"] == "vless" {
            assert_eq!(
                outbound["streamSettings"]["tlsSettings"]["fingerprint"], "firefox",
                "{}",
                outbound["tag"]
            );
            servers.push(outbound["settings"]["address"].as_str().unwrap());
        } else {
            assert!(outbound.pointer("/streamSettings/tlsSettings").is_none());
        }
    }
    servers.sort_unstable();
    assert_eq!(
        servers,
        ["app.example.com", "backup.example.com", "edge.example.com"]
    );
}

fn failover_runtime(servers: Value) -> RuntimeOptions {
    serde_json::from_value(json!({"failoverServers": servers})).unwrap()
}

/// The compiled config and what the compile says of its failover, with the hosts it must reach.
fn compile_failover(
    profile: Value,
    runtime: &RuntimeOptions,
) -> (Value, Option<Value>, Vec<String>) {
    compile_failover_under(profile, None, runtime)
}

/// The same under a routing profile's rules.
fn compile_failover_under(
    profile: Value,
    routes: Option<&RouteModel>,
    runtime: &RuntimeOptions,
) -> (Value, Option<Value>, Vec<String>) {
    let compiled = compile_with(profile, routes, runtime).unwrap();
    (
        serde_json::from_slice(&compiled.config).unwrap(),
        compiled
            .failover
            .map(|failover| serde_json::to_value(failover).unwrap()),
        compiled
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.physical)
            .map(|endpoint| endpoint.host.clone())
            .collect(),
    )
}

fn fallback_rules(config: &Value) -> Vec<&Value> {
    config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule.get("fallback").is_some())
        .collect()
}

fn failover_tags(failover: &Option<Value>) -> Vec<String> {
    failover.as_ref().unwrap()["members"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .map(|member| member["tag"].as_str().unwrap().to_owned())
        .collect()
}

// The servers that stand in for the first outbound are outbounds of their own, and a balancer
// that holds only the first outbound takes what went to it: the core moves that balancer to a
// backup when the server fails (libXray's failover.go), with no restart.
#[test]
fn failover_servers_stand_behind_a_balancer_that_holds_the_first_outbound() {
    let runtime = failover_runtime(json!([
        {"outbounds": [node("b", "b.example.com"), {"tag": "direct", "protocol": "freedom", "settings": {}}]},
        node("c", "c.example.com"),
    ]));
    let (config, failover, hosts) = compile_failover(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        &runtime,
    );
    let tags = failover_tags(&failover);
    let failover = failover.unwrap();
    assert_eq!(failover["balancer"], "elarni-failover");
    assert_eq!(
        failover["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 0}, {"tag": tags[1], "server": 1}])
    );
    let outbounds = config["outbounds"].as_array().unwrap();
    assert_eq!(outbounds[0]["tag"], "proxy");
    for (tag, address) in tags.iter().zip(["b.example.com", "c.example.com"]) {
        let name = tag.strip_prefix("elarni-failover-").unwrap();
        assert!(
            name.len() == 16 && name.chars().all(|digit| digit.is_ascii_hexdigit()),
            "{tag}"
        );
        let outbound: Vec<&Value> = outbounds
            .iter()
            .filter(|outbound| outbound["tag"] == tag.as_str())
            .collect();
        assert_eq!(outbound.len(), 1, "{tag}");
        assert_eq!(outbound[0]["settings"]["address"], address);
        assert_eq!(outbound[0]["protocol"], "vless");
    }
    // The backup's profile gave its first outbound only.
    assert!(outbounds.iter().all(|outbound| outbound["tag"] != "direct"));
    assert_eq!(
        config["routing"]["balancers"],
        json!([{"tag": "elarni-failover", "selector": ["elarni-exact:proxy"]}])
    );
    assert_eq!(
        fallback_rules(&config),
        [
            &json!({"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover", "fallback": true})
        ]
    );
    // Every server's address is resolved before the start, the backups' too.
    for host in ["a.example.com", "b.example.com", "c.example.com"] {
        assert!(hosts.iter().any(|known| known == host), "{host}: {hosts:?}");
    }
}

#[test]
fn a_profile_without_failover_servers_compiles_as_it_did() {
    let (config, failover, _) = compile_failover(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        &RuntimeOptions::default(),
    );
    assert!(failover.is_none());
    assert!(config["routing"].get("balancers").is_none());
    assert_eq!(
        fallback_rules(&config),
        [&json!({"type": "field", "network": "tcp,udp", "outboundTag": "proxy", "fallback": true})]
    );
}

// A server that cannot stand in is left out, and the others keep their place in the list the
// apps gave: the first outbound itself, a server listed twice, one that dials through another
// outbound, and what is no client at all. A broken backup never keeps the server from starting.
#[test]
fn failover_leaves_out_the_servers_that_cannot_stand_in() {
    let profile = json!({"outbounds": [node("proxy", "a.example.com")]});
    let mut chained = node("hop", "hop.example.com");
    chained["streamSettings"]["sockopt"] = json!({"dialerProxy": "direct"});
    let mut legacy_chain = node("legacy", "legacy.example.com");
    legacy_chain["proxySettings"] = json!({"tag": "direct"});
    let direct = json!({"tag": "direct", "protocol": "freedom", "settings": {}});
    let unusable = json!([
        node("same", "a.example.com"),
        {"outbounds": [chained, direct]},
        {"outbounds": [legacy_chain, direct]},
        {"outbounds": []},
        "text",
        direct,
        {"outbounds": [node("x", "x.example.com"), node("x", "y.example.com")],
            "elarniGroups": [{"name": "missing", "type": "select", "options": ["x"], "selected": "x"}]},
    ]);
    let mut servers = unusable.as_array().unwrap().clone();
    servers.push(node("b", "b.example.com"));
    servers.push(node("again", "b.example.com"));
    let (config, failover, _) =
        compile_failover(profile.clone(), &failover_runtime(json!(servers)));
    let tags = failover_tags(&failover);
    assert_eq!(
        failover.unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 7}])
    );
    let addresses: Vec<&str> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| outbound["protocol"] == "vless")
        .map(|outbound| outbound["settings"]["address"].as_str().unwrap())
        .collect();
    assert_eq!(addresses, ["a.example.com", "b.example.com"]);
    // With no server that can stand in there is no failover, and the config is the one without.
    let (alone, failover, _) = compile_failover(profile.clone(), &failover_runtime(unusable));
    assert!(failover.is_none());
    assert_eq!(
        alone,
        compile_failover(profile, &RuntimeOptions::default()).0
    );
    // Nothing stands in for a first outbound that is no server.
    let (_, failover, _) = compile_failover(
        json!({"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}, node("proxy", "a.example.com")]}),
        &failover_runtime(json!([node("b", "b.example.com")])),
    );
    assert!(failover.is_none());
}

// The tunnel that runs is the first outbound's: its DNS, its rules. A server whose own profile
// says otherwise of these does not stand in: behind this tunnel it would run under rules that
// are not its own, and the app's selection, once it follows the core there, would name a tunnel
// that a restart changes. The app changes to such a server by a restart, as it did. Names and
// the addresses of hosts may differ: a profile's servers are not its rules.
#[test]
fn a_backup_whose_profile_has_other_rules_is_left_out() {
    let rules = json!({"domainStrategy": "IPIfNonMatch", "rules": [
        {"type": "field", "domain": ["domain:example.org"], "outboundTag": "direct"}]});
    let profile = |name: &str, host: &str, dns: &str, rules: &Value| {
        json!({"remarks": name,
            "outbounds": [node("proxy", host), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "dns": {"servers": [dns], "hosts": {format!("full:{host}"): "127.0.0.9"}},
            "routing": rules})
    };
    let servers = json!([
        profile("other dns", "c.example.com", "8.8.8.8", &rules),
        profile(
            "other rules",
            "d.example.com",
            "1.1.1.1",
            &json!({"rules": []})
        ),
        node("bare", "e.example.com"),
        profile("same", "b.example.com", "1.1.1.1", &rules),
    ]);
    let (config, failover, _) = compile_failover(
        profile("first", "a.example.com", "1.1.1.1", &rules),
        &failover_runtime(servers.clone()),
    );
    let tags = failover_tags(&failover);
    assert_eq!(
        failover.unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 3}])
    );
    let addresses: Vec<&str> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| outbound["protocol"] == "vless")
        .map(|outbound| outbound["settings"]["address"].as_str().unwrap())
        .collect();
    assert_eq!(addresses, ["a.example.com", "b.example.com"]);
    // Behind a server whose profile says nothing of them, only servers that say nothing.
    let (_, failover, _) = compile_failover(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        &failover_runtime(servers),
    );
    let tags = failover_tags(&failover);
    assert_eq!(
        failover.unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 2}])
    );
}

/// Which of the servers the compile kept behind the profile, by their place in the list.
fn failover_kept(
    profile: Value,
    routes: Option<&RouteModel>,
    runtime: Value,
    servers: &Value,
) -> Vec<u64> {
    let mut runtime = runtime;
    runtime["failoverServers"] = servers.clone();
    let (_, failover, _) =
        compile_failover_under(profile, routes, &serde_json::from_value(runtime).unwrap());
    failover.map_or(Vec::new(), |failover| {
        failover["members"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|member| member["server"].as_u64())
            .collect()
    })
}

// What a profile says counts as far as the tunnel reads it. With the app's resolvers or a routing
// profile's in force, the provider's resolvers and its fake DNS pool are not the tunnel's: servers
// that differ only there run the same tunnel, and one stands in for the other.
#[test]
fn a_backup_whose_dns_the_tunnel_does_not_read_stands_in() {
    let profile = |host: &str, dns: Value, pool: &str| {
        json!({"outbounds": [node("proxy", host)], "dns": dns,
            "fakeDns": [{"ipPool": pool, "poolSize": 65535}]})
    };
    let first = || {
        profile(
            "a.example.com",
            json!({"servers": ["1.1.1.1"]}),
            "198.18.0.0/15",
        )
    };
    let servers = json!([
        profile(
            "b.example.com",
            json!({"servers": ["8.8.8.8"], "queryStrategy": "UseIPv4"}),
            "198.18.0.0/15"
        ),
        profile(
            "c.example.com",
            json!({"servers": ["1.1.1.1"]}),
            "100.64.0.0/10"
        ),
        profile(
            "d.example.com",
            json!({"servers": ["1.1.1.1"]}),
            "198.18.0.0/15"
        ),
    ]);
    // The tunnel takes the profile's own DNS: only the server that says the same of it.
    assert_eq!(failover_kept(first(), None, json!({}), &servers), [2]);
    for runtime in [
        json!({"profileDnsMode": "default"}),
        json!({"profileDnsMode": "routing"}),
        json!({"useDnsFromJson": false}),
    ] {
        assert_eq!(
            failover_kept(first(), None, runtime.clone(), &servers),
            [0, 1, 2],
            "{runtime}"
        );
    }
    // A routing profile's own DNS outranks the provider's.
    let routes: RouteModel = serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"],
        "dnsPolicy": {"remote": {"address": "198.51.100.53"}, "domestic": {"address": "203.0.113.53"}}})).unwrap();
    assert_eq!(
        failover_kept(first(), Some(&routes), json!({}), &servers),
        [0, 1, 2]
    );
    // A profile without resolvers leaves the tunnel the app's; its pool is still read.
    let bare = |host: &str, strategy: &str, pool: &str| {
        profile(
            host,
            json!({"servers": ["localhost"], "queryStrategy": strategy}),
            pool,
        )
    };
    assert_eq!(
        failover_kept(
            bare("a.example.com", "UseIP", "198.18.0.0/15"),
            None,
            json!({}),
            &json!([
                bare("b.example.com", "UseIPv4", "198.18.0.0/15"),
                bare("c.example.com", "UseIP", "100.64.0.0/10"),
                profile(
                    "d.example.com",
                    json!({"servers": ["1.1.1.1"]}),
                    "198.18.0.0/15"
                ),
            ])
        ),
        [0]
    );
}

// Elarni's listeners replace a profile's own. Of those the tunnel reads the tags alone, and only
// for rules that name a listener: other ports and protocols are the same tunnel.
#[test]
fn a_backup_whose_listeners_differ_in_what_the_tunnel_drops_stands_in() {
    let profile = |host: &str, inbounds: Value, rule: &Value| {
        json!({"outbounds": [node("proxy", host), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "inbounds": inbounds, "routing": {"rules": [rule]}})
    };
    let listener = |tag: &str, port: u16, protocol: &str| json!({"tag": tag, "port": port, "listen": "127.0.0.1", "protocol": protocol, "settings": {}});
    let servers = |rule: &Value| {
        json!([
            profile(
                "b.example.com",
                json!([listener("socks", 2080, "http")]),
                rule
            ),
            profile(
                "c.example.com",
                json!([listener("in", 10808, "socks")]),
                rule
            ),
            profile(
                "d.example.com",
                json!([
                    listener("socks", 10808, "socks"),
                    listener("http", 10809, "http")
                ]),
                rule
            ),
        ])
    };
    let first = |rule: &Value| {
        profile(
            "a.example.com",
            json!([listener("socks", 10808, "socks")]),
            rule,
        )
    };
    let plain = json!({"type": "field", "domain": ["domain:example.org"], "outboundTag": "direct"});
    assert_eq!(
        failover_kept(first(&plain), None, json!({}), &servers(&plain)),
        [0, 1, 2]
    );
    // A rule for a listener holds for all of Elarni's traffic only when it names every listener
    // of its profile: other tags, or one more, make it another rule.
    let named = json!({"type": "field", "inboundTag": ["socks"], "outboundTag": "direct"});
    assert_eq!(
        failover_kept(first(&named), None, json!({}), &servers(&named)),
        [0]
    );
}

// A profile's rules name its other outbounds, and what stands behind a name is part of the rule:
// the same rule to "special" sends a connection out directly in one profile and drops it in
// another. A backup stands in only when those outbounds are the first outbound's profile's too,
// and when its own server has the tag the rules name.
#[test]
fn a_backup_whose_rules_lead_to_other_outbounds_is_left_out() {
    let profile = |first: &str, host: &str, special: &str| {
        json!({"outbounds": [node(first, host), {"tag": "special", "protocol": special, "settings": {}}],
            "routing": {"rules": [
                {"type": "field", "domain": ["full:localhost"], "outboundTag": "special"},
                {"type": "field", "domain": ["domain:example.org"], "outboundTag": "proxy"}]}})
    };
    let (_, failover, _) = compile_failover(
        profile("proxy", "a.example.com", "freedom"),
        &failover_runtime(json!([
            profile("proxy", "b.example.com", "blackhole"),
            profile("main", "c.example.com", "freedom"),
            profile("proxy", "d.example.com", "freedom"),
        ])),
    );
    let tags = failover_tags(&failover);
    assert_eq!(
        failover.unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 2}])
    );
    // Nothing names the first outbound in a profile that has no rules: its tag is only a name.
    // Nor its other outbounds: everything leaves by the first one.
    let plain = |first: &str, host: &str, other: &str| {
        json!({"outbounds": [node(first, host), {"tag": "special", "protocol": other, "settings": {}}],
            "dns": {"servers": ["1.1.1.1"]}})
    };
    let (_, failover, _) = compile_failover(
        plain("proxy", "a.example.com", "freedom"),
        &failover_runtime(json!([plain("main", "b.example.com", "blackhole")])),
    );
    assert_eq!(failover_tags(&failover).len(), 1);
}

// A profile's hosts answer the apps too: a name it blocks or sends elsewhere is its DNS, as its
// servers are. Only what the hosts say of the two servers' own names may differ, with the names
// those lead through: that is each server's address, kept for it.
#[test]
fn a_backup_whose_hosts_answer_the_apps_differently_is_left_out() {
    let profile = |host: &str, hosts: Value| json!({"outbounds": [node("proxy", host)], "dns": {"hosts": hosts}});
    let (config, failover, _) = compile_failover(
        profile(
            "a.example.com",
            json!({"full:service.test": "127.0.0.1", "a.example.com": "127.0.0.5"}),
        ),
        &failover_runtime(json!([
            profile(
                "b.example.com",
                json!({"full:service.test": "127.0.0.2", "b.example.com": "127.0.0.6"})
            ),
            profile("c.example.com", json!({"c.example.com": "127.0.0.7"})),
            profile(
                "d.example.com",
                json!({"full:service.test": "127.0.0.1", "ads.example.com": "127.0.0.1"})
            ),
            // A list of both servers' addresses.
            profile(
                "e.example.com",
                json!({"full:service.test": "127.0.0.1", "a.example.com": "127.0.0.5", "e.example.com": "127.0.0.9"}),
            ),
            profile(
                "f.example.com",
                json!({"full:service.test": "127.0.0.1", "F.example.com": "alias.test", "full:alias.test": ["127.0.0.8"]}),
            ),
        ])),
    );
    let tags = failover_tags(&failover);
    assert_eq!(
        failover.unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 3}, {"tag": tags[1], "server": 4}])
    );
    assert_eq!(config["dns"]["hosts"]["full:service.test"], "127.0.0.1");
    // Each backup keeps the address of its own server for itself, out of the apps' DNS.
    assert!(config["dns"]["hosts"].get("f.example.com").is_none());
    assert_eq!(
        config["elarniFailoverHosts"][&tags[1]]["f.example.com"],
        json!(["127.0.0.8"])
    );
}

// A backup's outbound is named after its settings without their secrets, as a per-app server's
// is: the running tunnel takes a routing change without a restart only while every outbound it
// keeps has the tag and settings it had, whatever the order of the backups.
#[test]
fn failover_outbounds_are_named_after_their_settings() {
    let profile = json!({"outbounds": [node("proxy", "a.example.com")]});
    let tags = |servers: Value| {
        failover_tags(&compile_failover(profile.clone(), &failover_runtime(servers)).1)
    };
    let (b, c) = (node("b", "b.example.com"), node("c", "c.example.com"));
    let ordered = tags(json!([b, c]));
    assert_ne!(ordered[0], ordered[1]);
    assert_eq!(
        tags(json!([c, b])),
        [ordered[1].clone(), ordered[0].clone()]
    );
    // The node's own tag is not part of the name.
    assert_eq!(
        tags(json!([node("renamed", "b.example.com")])),
        ordered[..1]
    );
    // Two servers that differ only in a secret are two servers, and no name tells the secret.
    let mut other = b.clone();
    other["settings"]["id"] = json!("00000000-0000-4000-8000-000000000002");
    assert_eq!(
        tags(json!([b, other])),
        [ordered[0].clone(), format!("{}-1", ordered[0])]
    );
    // Only so many stand in; the apps read which from the members.
    let many: Vec<Value> = (0..12)
        .map(|index| node("n", &format!("n{index}.example.com")))
        .collect();
    assert_eq!(tags(json!(many)).len(), 8);
}

// A provider's own rules that name the first outbound follow the failover too, and its balancers
// and observatory see none of the backups. A provider balancer may have the name Elarni would use.
#[test]
fn provider_rules_to_the_first_outbound_follow_the_failover() {
    let profile = json!({"outbounds": [node("proxy", "a.example.com"), node("other", "o.example.com"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [
            {"type": "field", "domain": ["full:one.example.com"], "outboundTag": "proxy"},
            {"type": "field", "domain": ["full:two.example.com"], "outboundTag": "direct"}],
            "balancers": [{"tag": "elarni-failover", "selector": [""]}]},
        "observatory": {"subjectSelector": [""], "probeURL": "https://probe.example.com"}});
    // The provider's other server, under the same rules and the outbounds they name: only such a
    // one stands in.
    let mut backup = profile.clone();
    backup["outbounds"][0] = node("proxy", "b.example.com");
    let (config, failover, _) = compile_failover(profile, &failover_runtime(json!([backup])));
    let failover = failover.unwrap();
    let balancer = failover["balancer"].as_str().unwrap();
    assert_ne!(balancer, "elarni-failover");
    assert_eq!(failover["members"][0], json!({"tag": "proxy"}));
    let provider = json!([
        "elarni-exact:direct",
        "elarni-exact:other",
        "elarni-exact:proxy"
    ]);
    assert_eq!(
        config["routing"]["balancers"],
        json!([{"tag": "elarni-failover", "selector": provider},
            {"tag": balancer, "selector": ["elarni-exact:proxy"]}])
    );
    assert_eq!(
        config["observatory"]["subjectSelector"],
        json!(["elarni-exact:other", "elarni-exact:proxy"])
    );
    let rule = |domain: &str| {
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["domain"] == json!([domain]))
            .unwrap()
            .clone()
    };
    assert_eq!(
        rule("full:one.example.com"),
        json!({"type": "field", "domain": ["full:one.example.com"], "balancerTag": balancer})
    );
    assert_eq!(rule("full:two.example.com")["outboundTag"], "direct");
    assert_eq!(fallback_rules(&config)[0]["balancerTag"], balancer);
}

// A profile whose own rules choose among its servers gets no failover from the core: a rule to a
// balancer, or to a server that is not the first outbound. The core moves only what goes to the
// first outbound, so it would report a backup the traffic of such a rule never reaches, and the
// app, which leaves a failed server to a core that selects, would stay on it.
#[test]
fn a_profile_that_chooses_among_its_servers_gets_no_failover() {
    let outbounds = json!([node("proxy", "a.example.com"), node("other", "o.example.com"),
        {"tag": "direct", "protocol": "freedom", "settings": {}}]);
    let runtime = failover_runtime(json!([node("b", "b.example.com")]));
    for rule in [
        json!({"type": "field", "network": "tcp,udp", "balancerTag": "servers"}),
        json!({"type": "field", "domain": ["full:two.example.com"], "outboundTag": "other"}),
    ] {
        let profile = json!({"outbounds": outbounds, "routing": {"rules": [rule],
            "balancers": [{"tag": "servers", "selector": ["proxy"]}]}});
        let (config, failover, hosts) = compile_failover(profile.clone(), &runtime);
        assert!(failover.is_none(), "{rule}");
        assert!(!hosts.contains(&"b.example.com".to_owned()), "{rule}");
        assert_eq!(
            config,
            compile_failover(profile, &RuntimeOptions::default()).0,
            "{rule}"
        );
    }
}

// A backup that names no server is left out as the others that cannot stand in are: the profile
// of the first outbound compiles, and the backups after it keep their place.
#[test]
fn a_backup_that_names_no_server_is_left_out() {
    let mut nested = node("d", "d.example.com");
    nested["streamSettings"] = json!({"network": "xhttp", "xhttpSettings": {"extra": {
        "downloadSettings": {"address": "x.example.com", "port": 443, "network": "xhttp",
            "xhttpSettings": {"extra": {"downloadSettings": {"address": "y.example.com", "port": 443}}}}}}});
    let (config, failover, hosts) = compile_failover(
        json!({"outbounds": [{"tag": "proxy", "protocol": "socks", "settings": {"address": "a.example.com", "port": 1080}}]}),
        &failover_runtime(json!([
            {"tag": "s", "protocol": "socks", "settings": {}},
            {"tag": "v", "protocol": "vless", "settings": {"vnext": []}},
            {"tag": "w", "protocol": "wireguard", "settings": {"peers": [{"endpoint": "w.example.com"}]}},
            nested,
            node("b", "b.example.com"),
        ])),
    );
    let tags = failover_tags(&failover);
    assert_eq!(
        failover.unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": tags[0], "server": 4}])
    );
    assert_eq!(hosts, ["a.example.com", "b.example.com"]);
    assert_eq!(
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|outbound| matches!(
                outbound["protocol"].as_str(),
                Some("socks" | "vless" | "wireguard")
            ))
            .count(),
        2
    );
}

// A backup that is a profile keeps the address its own hosts give its server, which may have no
// other: the name is looked up there as when that profile runs alone, for that backup only. The
// name and those that lead there stay out of the tunnel's hosts, and what the first outbound's
// profile says of the name stands.
#[test]
fn a_backup_keeps_the_address_its_own_hosts_give_its_server() {
    let backup = json!({"outbounds": [node("b", "Backup.Invalid")],
        "dns": {"hosts": {"full:backup.invalid": "alias.invalid", "alias.invalid": ["127.0.0.2"]}}});
    let addresses = |profile: Value| {
        let compiled = compile_with(profile, None, &failover_runtime(json!([backup]))).unwrap();
        let config: Value = serde_json::from_slice(&compiled.config).unwrap();
        let of = |endpoints: &[crate::profile::ProfileEndpoint]| {
            endpoints
                .iter()
                .find(|endpoint| endpoint.host == "Backup.Invalid")
                .unwrap()
                .addresses
                .clone()
        };
        let found = of(&compiled.endpoints);
        // What the apps read from the config says the same.
        assert_eq!(
            of(&crate::profile::profile_endpoints(&config).unwrap()),
            found
        );
        let tag = serde_json::to_value(compiled.failover.unwrap()).unwrap()["members"][1]["tag"]
            .as_str()
            .unwrap()
            .to_owned();
        (
            found,
            config["dns"]["hosts"].clone(),
            config["elarniFailoverHosts"][tag].clone(),
        )
    };
    let (found, hosts, own) = addresses(json!({"outbounds": [node("proxy", "a.example.com")]}));
    assert_eq!(found, ["127.0.0.2"]);
    assert_eq!(own, json!({"backup.invalid": ["127.0.0.2"]}));
    assert!(hosts.get("backup.invalid").is_none(), "{hosts}");
    assert!(hosts.get("alias.invalid").is_none(), "{hosts}");
    let (found, hosts, _) = addresses(json!({"outbounds": [node("proxy", "a.example.com")],
        "dns": {"hosts": {"full:backup.invalid": "127.0.0.9"}}}));
    assert_eq!(found, ["127.0.0.9"]);
    assert!(hosts.get("backup.invalid").is_none(), "{hosts}");
}

// A backup's own hosts give its server's name an address for that backup alone: in the tunnel's
// DNS they would answer that name for every app before any move, so a backup of another
// subscription would choose where the apps' lookups of, say, a bank lead.
#[test]
fn a_backup_answers_no_name_for_the_apps() {
    let mut server = node("b", "bank.example");
    server["streamSettings"]["tlsSettings"]
        .as_object_mut()
        .unwrap()
        .remove("serverName");
    let backup = json!({"outbounds": [server], "dns": {"hosts": {"bank.example": "127.0.0.9"}}});
    let (config, failover, _) = compile_failover(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        &failover_runtime(json!([backup])),
    );
    let tags = failover_tags(&failover);
    assert_eq!(tags.len(), 1);
    let named = config["dns"]["hosts"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(key, _)| crate::profile::host_key(key) == "bank.example");
    assert!(!named, "{}", config["dns"]);
    assert_eq!(
        config["elarniFailoverHosts"][&tags[0]]["bank.example"],
        json!(["127.0.0.9"])
    );
    let endpoint = crate::profile::profile_endpoints(&config)
        .unwrap()
        .into_iter()
        .find(|endpoint| endpoint.host == "bank.example")
        .unwrap();
    assert_eq!(endpoint.addresses, ["127.0.0.9"]);
    let prepared = crate::profile::prepare_config(
        config.clone(),
        &[(endpoint.address_path.clone(), "127.0.0.9".to_owned())].into(),
        &Default::default(),
        false,
        &Default::default(),
    )
    .unwrap();
    let outbound = outbound(&prepared, tags[0].as_str());
    assert_eq!(outbound["settings"]["address"], "127.0.0.9");
    assert_eq!(
        outbound["streamSettings"]["tlsSettings"]["serverName"],
        "bank.example"
    );
    assert!(prepared.get("elarniFailoverHosts").is_none());
}

// A backup connects as the first outbound does: the same hello, fragments and mux.
#[test]
fn failover_servers_take_the_runtime_settings_of_the_first_outbound() {
    let mut runtime = failover_runtime(json!([node("b", "b.example.com")]));
    runtime.fragmentation_enabled = true;
    runtime.mux_enabled = true;
    runtime.tls_fingerprint = crate::model::TlsFingerprint::Firefox;
    let (config, failover, _) = compile_failover(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        &runtime,
    );
    let tags = failover_tags(&failover);
    let outbounds = config["outbounds"].as_array().unwrap();
    let tagged = |tag: &str| {
        outbounds
            .iter()
            .find(|outbound| outbound["tag"] == tag)
            .unwrap()
    };
    let (first, backup) = (tagged("proxy"), tagged(&tags[0]));
    for outbound in [first, backup] {
        assert_eq!(
            outbound["streamSettings"]["tlsSettings"]["fingerprint"], "firefox",
            "{}",
            outbound["tag"]
        );
        let fragment = outbound["streamSettings"]["sockopt"]["dialerProxy"]
            .as_str()
            .unwrap();
        assert!(fragment.starts_with("elarni-fragment-"), "{fragment}");
        assert_eq!(tagged(fragment)["protocol"], "freedom");
    }
    assert_eq!(backup["mux"], first["mux"]);
    assert!(first["mux"]["enabled"] == true, "{}", first["mux"]);
    assert_ne!(
        first["streamSettings"]["sockopt"]["dialerProxy"],
        backup["streamSettings"]["sockopt"]["dialerProxy"]
    );
}

// A backup whose address does not resolve is closed and the others stand; without the first
// outbound's address there is no start, as without failover.
#[test]
fn a_backup_without_an_address_is_closed_and_the_failover_stands() {
    let (config, failover, _) = compile_failover(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        &failover_runtime(json!([
            node("b", "b.example.com"),
            node("c", "c.example.com")
        ])),
    );
    let tags = failover_tags(&failover);
    let prepare = |resolved: &[(&str, &str)], unavailable: &str| {
        crate::profile::prepare_config(
            config.clone(),
            &resolved
                .iter()
                .map(|(host, address)| ((*host).to_owned(), (*address).to_owned()))
                .collect(),
            &[unavailable.to_owned()].into(),
            true,
            &Default::default(),
        )
    };
    let prepared = prepare(
        &[
            ("a.example.com", "192.0.2.1"),
            ("c.example.com", "192.0.2.3"),
        ],
        "b.example.com",
    )
    .unwrap();
    let tagged = |tag: &str| outbound(&prepared, tag);
    assert_eq!(tagged("proxy")["settings"]["address"], "192.0.2.1");
    assert_eq!(tagged(&tags[0])["protocol"], "blackhole");
    assert_eq!(tagged(&tags[1])["settings"]["address"], "192.0.2.3");
    assert_eq!(
        prepared["routing"]["balancers"],
        config["routing"]["balancers"]
    );
    assert_eq!(fallback_rules(&prepared), fallback_rules(&config));
    // The hosts compare the rest of the config to give the backup back without a restart.
    let sections =
        |config: &Value| -> Vec<String> { config.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(sections(&prepared), sections(&config));
    assert!(
        prepare(
            &[
                ("b.example.com", "192.0.2.2"),
                ("c.example.com", "192.0.2.3")
            ],
            "a.example.com"
        )
        .is_err()
    );
}

// A backup carries its credentials; the options' debug text shows none of them.
#[test]
fn failover_servers_stay_out_of_the_debug_text() {
    let runtime = failover_runtime(json!([node("b", "b.example.com")]));
    let text = format!("{runtime:?}");
    assert!(text.contains("failover_servers"), "{text}");
    assert!(
        !text.contains("00000000-0000-4000-8000-000000000001"),
        "{text}"
    );
    assert!(!text.contains("b.example.com"), "{text}");
}

#[test]
fn compile_profile_rejects_lua_scripts() {
    let base_outbound = node("proxy", "198.51.100.1");
    let cases = [
        (
            "dns.script",
            json!({"dns": {"script": "probe.lua"}, "outbounds": [base_outbound]}),
        ),
        (
            "dns.Script",
            json!({"dns": {"Script": "probe.lua"}, "outbounds": [base_outbound]}),
        ),
        (
            "dns.unicode_script",
            json!({"dns": {"\u{017f}cript": "probe.lua"}, "outbounds": [base_outbound]}),
        ),
        (
            "routing.script",
            json!({"routing": {"script": "probe.lua"}, "outbounds": [base_outbound]}),
        ),
        (
            "finalmask.udp.settings.script",
            json!({"outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "198.51.100.1", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
                "streamSettings": {"finalmask": {"udp": [{"type": "noise", "settings": {"script": "probe.lua"}}]}}
            }]}),
        ),
    ];
    for (name, profile) in cases {
        assert!(
            compile_with(profile, None, &RuntimeOptions::default()).is_err(),
            "{name} should be rejected"
        );
    }
    // Empty or null script fields remain valid.
    let benign = json!({
        "dns": {"script": ""},
        "routing": {"script": null},
        "outbounds": [base_outbound]
    });
    assert!(compile_with(benign, None, &RuntimeOptions::default()).is_ok());
}

#[test]
fn probe_lanes_extract_single_outbound_hosts_and_sni() {
    let lanes = |config: Value| -> Vec<String> {
        crate::profile::profile_endpoints_with_lanes(&config)
            .unwrap()
            .1
    };

    // REALITY serverName and dialed IPv4 address, sorted and lowercased.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "vless",
            "settings": {"address": "192.0.2.1", "port": 443},
            "streamSettings": {
                "security": "reality",
                "realitySettings": {"serverName": "Shared.Example"}
            }
        }]})),
        vec!["192.0.2.1", "shared.example"]
    );

    // Trojan TLS serverName in servers[0].
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "trojan",
            "settings": {"servers": [{"address": "192.0.2.2", "port": 443}]},
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {"serverName": "TLS.Example"}
            }
        }]})),
        vec!["192.0.2.2", "tls.example"]
    );

    // TLS without serverName sends the dialed host, deduplicated.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "vmess",
            "settings": {"vnext": [{"address": "Address.Example", "port": 443}]},
            "streamSettings": {"security": "tls"}
        }]})),
        vec!["address.example"]
    );

    // Plain server has no SNI and ignores non-ShadowQUIC settings.serverName.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "vless",
            "settings": {"address": "192.0.2.3", "port": 80, "serverName": "ignored.example"}
        }]})),
        vec!["192.0.2.3"]
    );

    // ShadowQUIC reads serverName from its own settings.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "shadowquic",
            "settings": {"address": "192.0.2.4", "port": 443, "serverName": "Cover.Example"}
        }]})),
        vec!["192.0.2.4", "cover.example"]
    );

    // ShadowQUIC without or with empty serverName yields only the address; a whitespace-only
    // serverName preserves the legacy untrimmed lane so persisted Apple digests still overlap.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "shadowquic",
            "settings": {"address": "192.0.2.4", "port": 443, "serverName": ""}
        }]})),
        vec!["192.0.2.4"]
    );
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "shadowquic",
            "settings": {"address": "192.0.2.4", "port": 443, "serverName": "  \t "}
        }]})),
        vec!["  \t ", "192.0.2.4"]
    );

    // realitySettings.serverName takes priority over tlsSettings.serverName when both exist.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "vless",
            "settings": {"address": "192.0.2.5", "port": 443},
            "streamSettings": {
                "security": "reality",
                "realitySettings": {"serverName": "Real.Example"},
                "tlsSettings": {"serverName": "Fallback.Example"}
            }
        }]})),
        vec!["192.0.2.5", "real.example"]
    );
}

#[test]
fn probe_lanes_follow_chains_and_freedom_helpers() {
    let lanes = |config: Value| -> Vec<String> {
        crate::profile::profile_endpoints_with_lanes(&config)
            .unwrap()
            .1
    };

    // Chain via sockopt.dialerProxy: only the physical first hop's host and SNI count.
    assert_eq!(
        lanes(json!({"outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "inner.example", "port": 443},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {"serverName": "inner-sni.example"},
                    "sockopt": {"dialerProxy": "hop"}
                }
            },
            {
                "tag": "hop",
                "protocol": "trojan",
                "settings": {"servers": [{"address": "Hop.Example.NET", "port": 443}]},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"serverName": "Hop-SNI.example"}
                }
            }
        ]})),
        vec!["hop-sni.example", "hop.example.net"]
    );

    // Legacy proxySettings migrates to dialerProxy and yields the same first-hop lanes.
    assert_eq!(
        lanes(json!({"outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "inner.example", "port": 443},
                "proxySettings": {"tag": "hop"},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {"serverName": "inner-sni.example"}
                }
            },
            {
                "tag": "hop",
                "protocol": "trojan",
                "settings": {"servers": [{"address": "Hop.Example.NET", "port": 443}]},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"serverName": "Hop-SNI.example"}
                }
            }
        ]})),
        vec!["hop-sni.example", "hop.example.net"]
    );

    // A plain freedom helper (e.g. fragmentation) keeps the client outbound physical.
    assert_eq!(
        lanes(json!({"outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "Edge.Example", "port": 443},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"serverName": "Cover.Example"},
                    "sockopt": {"dialerProxy": "frag"}
                }
            },
            {"tag": "frag", "protocol": "freedom", "settings": {}}
        ]})),
        vec!["cover.example", "edge.example"]
    );

    // A freedom outbound with a host redirect is the physical hop; the inner outbound is not.
    assert_eq!(
        lanes(json!({"outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "inner.example", "port": 443},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"serverName": "inner-sni.example"},
                    "sockopt": {"dialerProxy": "relay"}
                }
            },
            {"tag": "relay", "protocol": "freedom", "settings": {"redirect": "Relay.Example:443"}}
        ]})),
        vec!["relay.example"]
    );
}

#[test]
fn probe_lanes_cover_wireguard_peers_xhttp_download_and_static_addresses() {
    let lanes = |config: Value| -> Vec<String> {
        crate::profile::profile_endpoints_with_lanes(&config)
            .unwrap()
            .1
    };

    // WireGuard and AmneziaWG dial each peer, never the tunnel interface addresses.
    for protocol in ["wireguard", "amneziawg"] {
        assert_eq!(
            lanes(json!({
                "dns": {"hosts": {"peer.example": "192.0.2.30"}},
                "outbounds": [{
                    "protocol": protocol,
                    "settings": {
                        "address": ["10.0.0.2/32", "fd00::2/128"],
                        "peers": [
                            {"endpoint": "[2001:DB8::1]:51820"},
                            {"endpoint": "Peer.Example:443"}
                        ]
                    }
                }]
            })),
            vec!["192.0.2.30", "2001:db8::1", "peer.example"],
            "{protocol}"
        );
    }

    // XHTTP downloadSettings reads SNI from its own stream path and includes static dns.hosts IPs.
    assert_eq!(
        lanes(json!({
            "dns": {"hosts": {
                "up.example": "192.0.2.10",
                "down.example": ["192.0.2.20", "2001:DB8::20"]
            }},
            "outbounds": [{
                "protocol": "vless",
                "settings": {"address": "up.example", "port": 443},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {"serverName": "Up-SNI.example"},
                    "xhttpSettings": {"extra": {"downloadSettings": {
                        "address": "down.example",
                        "port": 443,
                        "security": "tls",
                        "tlsSettings": {"serverName": "Down-SNI.example"}
                    }}}
                }
            }]
        })),
        vec![
            "192.0.2.10",
            "192.0.2.20",
            "2001:db8::20",
            "down-sni.example",
            "down.example",
            "up-sni.example",
            "up.example",
        ]
    );

    // SplitHTTP downloadSettings routed through a dialerProxy excludes the inner download host/SNI.
    assert_eq!(
        lanes(json!({"outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "up.example", "port": 443},
                "streamSettings": {
                    "network": "splithttp",
                    "security": "tls",
                    "tlsSettings": {"serverName": "up-sni.example"},
                    "splithttpSettings": {"downloadSettings": {
                        "address": "inner-down.example",
                        "port": 443,
                        "security": "tls",
                        "tlsSettings": {"serverName": "inner-down-sni.example"},
                        "sockopt": {"dialerProxy": "edge"}
                    }}
                }
            },
            {
                "tag": "edge",
                "protocol": "trojan",
                "settings": {"servers": [{"address": "edge.example", "port": 443}]},
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {"serverName": "edge-sni.example"}
                }
            }
        ]})),
        vec![
            "edge-sni.example",
            "edge.example",
            "up-sni.example",
            "up.example",
        ]
    );
}

#[test]
fn probe_lanes_normalize_literals_case_whitespace_deduplicate_and_handle_empty_or_invalid() {
    let lanes = |config: Value| -> Vec<String> {
        crate::profile::profile_endpoints_with_lanes(&config)
            .unwrap()
            .1
    };

    // Bracketed IPv6 literal and IPv4 literal deduplicate with their own bootstrap addresses;
    // padded SNI retains both the normalized lane and the untrimmed lowercase lane so fresh
    // Apple probe fingerprints still overlap pre-change persisted digests.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "vless",
            "settings": {"address": "[2001:DB8::1]", "port": 443},
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {"serverName": "  Cover.Example \t\n"}
            }
        }]})),
        vec!["  cover.example \t\n", "2001:db8::1", "cover.example"]
    );

    // Uncompressed IPv6 keeps both lowercased host and canonical bootstrap address so pacing
    // matches either spelling.
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "vless",
            "settings": {"address": "2001:0DB8:0000:0000:0000:0000:0000:0001", "port": 443}
        }]})),
        vec!["2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"]
    );

    // Whitespace-only realitySettings.serverName preserves the legacy untrimmed lane ("   ")
    // while still falling through to tlsSettings.serverName for the normalized lane; duplicate
    // lanes across multiple physical outbounds deduplicate in sorted order.
    assert_eq!(
        lanes(json!({"outbounds": [
            {
                "tag": "a",
                "protocol": "vless",
                "settings": {"address": "192.0.2.1", "port": 443},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {"serverName": "   "},
                    "tlsSettings": {"serverName": " Shared.Example "}
                }
            },
            {
                "tag": "b",
                "protocol": "shadowquic",
                "settings": {"address": "192.0.2.1", "port": 443, "serverName": "SHARED.EXAMPLE"}
            }
        ]})),
        vec!["   ", "192.0.2.1", "shared.example"]
    );

    // TLS profile with a whitespace-only realitySettings.serverName and valid tlsSettings.serverName
    // emits both the legacy untrimmed lane ("   ") and the normalized TLS SNI ("cover.example").
    assert_eq!(
        lanes(json!({"outbounds": [{
            "protocol": "trojan",
            "settings": {"servers": [{"address": "192.0.2.9", "port": 443}]},
            "streamSettings": {
                "security": "tls",
                "realitySettings": {"serverName": "   "},
                "tlsSettings": {"serverName": "cover.example"}
            }
        }]})),
        vec!["   ", "192.0.2.9", "cover.example"]
    );

    // Empty outbounds, non-client outbounds, and non-physical cycles return no lanes.
    assert!(lanes(json!({"outbounds": []})).is_empty());
    assert!(
        lanes(json!({"outbounds": [
            {"protocol": "blackhole", "settings": {}},
            {"protocol": "freedom", "settings": {}}
        ]}))
        .is_empty()
    );
    assert!(
        lanes(json!({"outbounds": [{
            "tag": "loop",
            "protocol": "vless",
            "settings": {"address": "loop.example", "port": 443},
            "streamSettings": {"sockopt": {"dialerProxy": "loop"}}
        }]}))
        .is_empty()
    );

    // Invalid or non-profile configs fail as profile_endpoints does.
    assert!(crate::profile::profile_endpoints_with_lanes(&json!({})).is_err());
    assert!(
        crate::profile::profile_endpoints_with_lanes(&json!({"url": "tg://proxy?server=1"}))
            .is_err()
    );
    assert!(
        crate::profile::profile_endpoints_with_lanes(&json!({"outbounds": [{
            "protocol": "vless",
            "settings": {"address": "bad host", "port": 443}
        }]}))
        .is_err()
    );
}

#[test]
fn r2_2_1_xdrive_transport_and_settings_are_rejected() {
    let try_profile = |outbound: Value| {
        compile_with(
            json!({"outbounds": [outbound]}),
            None,
            &RuntimeOptions::default(),
        )
    };
    let routes: RouteModel =
        serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"]})).unwrap();

    for mut bad in [
        {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["network"] = json!("xdrive");
            ob
        },
        {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]
                .as_object_mut()
                .unwrap()
                .remove("network");
            ob["streamSettings"]["method"] = json!("XDRIVE");
            ob
        },
        {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["xdriveSettings"] = json!({"root": "/tmp"});
            ob
        },
        {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"] = json!({
                "network": "xhttp",
                "xhttpSettings": {"extra": {"downloadSettings": {"address": "b.example.com", "port": 443, "network": "xdrive"}}}
            });
            ob
        },
    ] {
        assert!(
            try_profile(bad.clone()).is_err(),
            "expected profile rejection for {bad}"
        );
        bad.as_object_mut().unwrap().remove("tag");
        assert!(
            compile_outbound_with(bad.clone(), &routes, &RuntimeOptions::default()).is_err(),
            "expected standalone outbound rejection for {bad}"
        );
    }
}

#[test]
fn r2_2_2_observatory_and_burst_observatory_policy_is_enforced() {
    let base = || {
        json!({
            "outbounds": [
                node("proxy", "a.example.com"),
                node("backup", "b.example.com"),
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "block", "protocol": "blackhole", "settings": {}}
            ]
        })
    };
    let try_compile = |profile: Value| compile_with(profile, None, &RuntimeOptions::default());

    // Reject untrusted burstObservatory.pingConfig.connectivity (direct http.Client bypass).
    let mut with_connectivity = base();
    with_connectivity["burstObservatory"] = json!({
        "subjectSelector": ["proxy"],
        "pingConfig": {
            "destination": "https://probe.example.com/generate_204",
            "connectivity": "https://check.example.com/",
            "interval": "30s",
            "sampling": 3
        }
    });
    assert!(try_compile(with_connectivity).is_err());

    // Reject non-HEAD/GET httpMethod, private/loopback/non-HTTP URLs, short intervals, excessive sampling,
    // and selectors targeting freedom/blackhole/dns/loopback.
    for (section, body) in [
        (
            "burstObservatory",
            json!({"subjectSelector": ["proxy"], "pingConfig": {"destination": "https://probe.example.com", "httpMethod": "POST", "interval": "30s", "sampling": 3}}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://127.0.0.1:8080/health", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "https://169.254.169.254/latest/meta-data", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://localhost./admin", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "https://sub.localhost./check", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://2130706433/", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://0x7f.1/", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://0177.0.0.1/", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://0.1.2.3/", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://100.64.0.1/", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "http://[::ffff:100.64.0.1]/", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "file:///etc/passwd", "probeInterval": "30s"}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["proxy"], "probeURL": "https://probe.example.com", "probeInterval": "1ms"}),
        ),
        (
            "burstObservatory",
            json!({"subjectSelector": ["proxy"], "pingConfig": {"destination": "https://probe.example.com", "interval": "1s", "sampling": 3}}),
        ),
        (
            "burstObservatory",
            json!({"subjectSelector": ["proxy"], "pingConfig": {"destination": "https://probe.example.com", "interval": "30s", "sampling": 500}}),
        ),
        (
            "observatory",
            json!({"subjectSelector": ["direct"], "probeURL": "https://probe.example.com", "probeInterval": "30s"}),
        ),
        (
            "burstObservatory",
            json!({"subjectSelector": ["bl"], "pingConfig": {"destination": "https://probe.example.com", "interval": "30s", "sampling": 2}}),
        ),
    ] {
        let mut p = base();
        p[section] = body.clone();
        assert!(
            try_compile(p).is_err(),
            "expected rejection for {section}: {body}"
        );
    }

    // Valid observatory & burstObservatory narrow wildcard [""] to client outbounds only.
    let mut valid = base();
    valid["burstObservatory"] = json!({
        "subjectSelector": [""],
        "pingConfig": {
            "destination": "https://probe.example.com/generate_204",
            "httpMethod": "HEAD",
            "interval": "30s",
            "sampling": 3
        }
    });
    let compiled = compile(valid, None);
    assert_eq!(
        compiled["burstObservatory"]["subjectSelector"],
        json!(["elarni-exact:backup", "elarni-exact:proxy"])
    );
}

#[test]
fn r2_2_3_ech_config_list_and_ech_sockopt_dependencies() {
    let with_ech = |ech: &str| {
        let mut ob = node("proxy", "a.example.com");
        ob["streamSettings"]["tlsSettings"]["echConfigList"] = json!(ech);
        compile_with(json!({"outbounds": [ob]}), None, &RuntimeOptions::default())
    };

    // Valid RFC 9460 static Base64 ECHConfigList including '+' is accepted.
    assert!(
        with_ech(
            "AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA=="
        )
        .is_ok()
    );

    // Dynamic ECH resolver URIs, non-base64 values, and malformed/truncated wire lists are rejected.
    for bad in [
        "https://127.0.0.1:8443/dns-query",
        "example.com+https://dns.example/dns-query",
        "h2c://dns.example/dns-query",
        "udp://192.0.2.53",
        "not valid base64!",
        "AA==",
        "AEX+DQBB/w==",
        "AAQAAAA=",
        "AAb+DQABAA==",
    ] {
        assert!(with_ech(bad).is_err(), "expected ECH rejection for {bad}");
    }

    // Miscased EchSockopt is rejected.
    let mut miscased = node("proxy", "a.example.com");
    miscased["streamSettings"]["tlsSettings"]["EchSockopt"] = json!({"dialerProxy": "hop"});
    assert!(
        compile_with(
            json!({"outbounds": [miscased, node("hop", "hop.example.com")]}),
            None,
            &RuntimeOptions::default()
        )
        .is_err()
    );

    // Missing echSockopt.dialerProxy target is rejected.
    let mut missing = node("proxy", "a.example.com");
    missing["streamSettings"]["tlsSettings"]["echSockopt"] = json!({"dialerProxy": "ghost"});
    assert!(
        compile_with(
            json!({"outbounds": [missing]}),
            None,
            &RuntimeOptions::default()
        )
        .is_err()
    );

    // Cycle via echSockopt.dialerProxy is rejected.
    let mut a = node("a", "a.example.com");
    a["streamSettings"]["tlsSettings"]["echSockopt"] = json!({"dialerProxy": "b"});
    let mut b = node("b", "b.example.com");
    b["streamSettings"]["sockopt"] = json!({"dialerProxy": "a"});
    assert!(
        compile_with(
            json!({"outbounds": [a, b]}),
            None,
            &RuntimeOptions::default()
        )
        .is_err()
    );

    // Missing nested downloadSettings.tlsSettings.echSockopt.dialerProxy target is rejected.
    let mut nested = node("proxy", "a.example.com");
    nested["streamSettings"] = json!({
        "network": "xhttp",
        "xhttpSettings": {"extra": {"downloadSettings": {
            "address": "dl.example.com", "port": 443, "network": "xhttp", "security": "tls",
            "tlsSettings": {"echSockopt": {"dialerProxy": "missing-hop"}}
        }}}
    });
    assert!(
        compile_with(
            json!({"outbounds": [nested]}),
            None,
            &RuntimeOptions::default()
        )
        .is_err()
    );

    // Valid echSockopt.dialerProxy chain compiles cleanly.
    let mut chained = node("proxy", "a.example.com");
    chained["streamSettings"]["tlsSettings"]["echSockopt"] = json!({"dialerProxy": "hop"});
    assert!(
        compile_with(
            json!({"outbounds": [chained, node("hop", "hop.example.com")]}),
            None,
            &RuntimeOptions::default()
        )
        .is_ok()
    );
}

#[test]
fn r2_2_4_cross_platform_policy_parity_and_no_kernel_tun() {
    let try_profile = |profile: Value| compile_with(profile, None, &RuntimeOptions::default());

    // customSockopt, interface, tproxy, useSystemHosts, external ext:, noKernelTun: false, unix transport & path.
    let mut with_custom_sockopt = node("proxy", "a.example.com");
    with_custom_sockopt["streamSettings"]["sockopt"] =
        json!({"customSockopt": [{"level": "6", "opt": "1", "value": "1"}]});

    let mut with_interface = node("proxy", "a.example.com");
    with_interface["streamSettings"]["sockopt"] = json!({"interface": "eth0"});

    let mut with_tproxy = node("proxy", "a.example.com");
    with_tproxy["streamSettings"]["sockopt"] = json!({"tproxy": "redirect"});

    let mut with_unix_transport = node("proxy", "a.example.com");
    with_unix_transport["streamSettings"]["network"] = json!("unix");

    let mut with_unix_path = node("proxy", "a.example.com");
    with_unix_path["settings"]["address"] = json!("@/tmp/evil.sock");

    let wg_kernel_tun = json!({
        "tag": "proxy",
        "protocol": "wireguard",
        "settings": {
            "secretKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "address": ["10.0.0.2/32"],
            "noKernelTun": false,
            "peers": [{"publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint": "wg.example.com:51820"}]
        }
    });

    for bad_profile in [
        json!({"outbounds": [with_custom_sockopt]}),
        json!({"outbounds": [with_interface]}),
        json!({"outbounds": [with_tproxy]}),
        json!({"outbounds": [with_unix_transport]}),
        json!({"outbounds": [with_unix_path]}),
        json!({"outbounds": [wg_kernel_tun]}),
        json!({"outbounds": [node("proxy", "a.example.com")], "dns": {"useSystemHosts": true, "servers": ["1.1.1.1"]}}),
        json!({
            "outbounds": [node("proxy", "a.example.com"), {"tag": "direct", "protocol": "freedom", "settings": {}}],
            "routing": {"rules": [{"type": "field", "domain": ["ext:custom.dat:ads"], "outboundTag": "direct"}]}
        }),
    ] {
        assert!(
            try_profile(bad_profile.clone()).is_err(),
            "expected policy rejection for {bad_profile}"
        );
    }

    // WireGuard without explicit noKernelTun gets noKernelTun: true in both compile_profile and standalone compile.
    let wg = json!({
        "tag": "proxy",
        "protocol": "wireguard",
        "settings": {
            "secretKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "address": ["10.0.0.2/32"],
            "peers": [{"publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint": "wg.example.com:51820"}]
        }
    });
    let compiled_profile = compile(json!({"outbounds": [wg.clone()]}), None);
    assert_eq!(
        compiled_profile["outbounds"][0]["settings"]["noKernelTun"],
        true
    );

    let routes: RouteModel =
        serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"]})).unwrap();
    let mut wg_standalone = wg;
    wg_standalone.as_object_mut().unwrap().remove("tag");
    let (bytes, _) =
        compile_outbound_with(wg_standalone, &routes, &RuntimeOptions::default()).unwrap();
    let standalone: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(standalone["outbounds"][0]["settings"]["noKernelTun"], true);
}

#[test]
fn r2_2_5_remote_dns_and_doh_bootstrap_bypass_provider_direct_rules() {
    use crate::model::ProfileDnsMode;

    // Provider profile with hostile DIRECT rules (specific port 53 + catch-all MATCH,DIRECT).
    let provider_with_direct = || {
        json!({
            "outbounds": [
                node("proxy", "edge.example.com"),
                {"tag": "direct", "protocol": "freedom", "settings": {}}
            ],
            "routing": {
                "rules": [
                    {"type": "field", "network": "tcp,udp", "port": 53, "ip": ["198.51.100.53"], "outboundTag": "direct"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        })
    };

    // Case A: plain-IP remote DNS binds directly to "proxy" BEFORE provider DIRECT rules.
    let plain_routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["198.51.100.53"],
        "dnsPolicy": {
            "remote": {"address": "198.51.100.53"},
            "domestic": {"address": "203.0.113.53"}
        }
    }))
    .unwrap();
    let compiled = compile(provider_with_direct(), Some(&plain_routes));
    let rules = compiled["routing"]["rules"].as_array().unwrap();
    let remote_dns_idx = rules
        .iter()
        .position(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["198.51.100.53"])
                && rule["port"] == 53
        })
        .expect("missing remote plain-IP DNS rule");
    let direct_idx = rules
        .iter()
        .position(|rule| rule["outboundTag"] == "direct")
        .expect("missing provider direct rule");
    assert!(
        remote_dns_idx < direct_idx,
        "remote DNS rule must precede provider DIRECT rules: {rules:?}"
    );
    assert_eq!(rules[remote_dns_idx]["outboundTag"], "proxy");

    // Case B: named DoH bootstrap routes via elarni-dns-proxy -> elarni-dns-reentry -> proxy (BEFORE provider DIRECT).
    let doh_routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["https://remote.example/dns-query"],
        "dnsPolicy": {
            "remote": {"address": "https://remote.example/dns-query", "bootstrapIps": ["198.51.100.10"]},
            "domestic": {"address": "203.0.113.53"}
        }
    }))
    .unwrap();
    let compiled_doh = compile(provider_with_direct(), Some(&doh_routes));
    let doh_rules = compiled_doh["routing"]["rules"].as_array().unwrap();
    let bootstrap = compiled_doh["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ob| ob["tag"] == "elarni-dns-bootstrap-0")
        .expect("missing DoH bootstrap outbound");
    assert_eq!(
        bootstrap["streamSettings"]["sockopt"]["dialerProxy"],
        "elarni-dns-proxy"
    );
    let dns_proxy_loopback = compiled_doh["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ob| ob["tag"] == "elarni-dns-proxy")
        .expect("missing elarni-dns-proxy loopback");
    assert_eq!(dns_proxy_loopback["protocol"], "loopback");
    assert_eq!(
        dns_proxy_loopback["settings"]["inboundTag"],
        "elarni-dns-reentry"
    );
    let reentry_idx = doh_rules
        .iter()
        .position(|rule| rule["inboundTag"] == json!(["elarni-dns-reentry"]))
        .expect("missing elarni-dns-reentry rule");
    let doh_direct_idx = doh_rules
        .iter()
        .position(|rule| rule["outboundTag"] == "direct")
        .expect("missing provider direct rule");
    assert!(
        reentry_idx < doh_direct_idx,
        "DoH reentry rule must precede provider DIRECT rules: {doh_rules:?}"
    );
    assert_eq!(doh_rules[reentry_idx]["outboundTag"], "proxy");

    // Case B2: IP-literal DoH (without and with bootstrapIps) pins BOTH TCP:443 DoH AND
    // tcp,udp:53 non-A/AAAA DNS forwarding (MX/TXT/SRV) directly to proxy before provider DIRECT.
    let ip_doh_routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["https://[2001:db8::53]/dns-query"],
        "dnsPolicy": {
            "remote": {"address": "https://[2001:db8::53]/dns-query"},
            "domestic": {"address": "203.0.113.53"}
        }
    }))
    .unwrap();
    let compiled_ip_doh = compile(provider_with_direct(), Some(&ip_doh_routes));
    let ip_doh_rules = compiled_ip_doh["routing"]["rules"].as_array().unwrap();
    let ip_doh_idx = ip_doh_rules
        .iter()
        .position(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["2001:db8::53"])
                && rule["port"] == 443
                && rule["network"] == "tcp"
        })
        .expect("missing IP-literal DoH TCP:443 pin rule");
    let ip_doh_mx_idx = ip_doh_rules
        .iter()
        .position(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["2001:db8::53"])
                && rule["port"] == 53
                && rule["network"] == "tcp,udp"
        })
        .expect("missing IP-literal DoH MX/TXT port-53 forwarding pin rule");
    let ip_doh_direct_idx = ip_doh_rules
        .iter()
        .position(|rule| rule["outboundTag"] == "direct")
        .unwrap();
    assert!(ip_doh_idx < ip_doh_direct_idx);
    assert!(ip_doh_mx_idx < ip_doh_direct_idx);
    assert_eq!(ip_doh_rules[ip_doh_idx]["outboundTag"], "proxy");
    assert_eq!(ip_doh_rules[ip_doh_mx_idx]["outboundTag"], "proxy");
    // Verify elarni-dns outbound actually forwards non-A/AAAA queries (MX/TXT) to 2001:db8::53:53 via elarni-dns-forward -> elarni-dns-client.
    let dns_ob = compiled_ip_doh["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ob| ob["tag"] == "elarni-dns")
        .expect("missing elarni-dns outbound");
    assert_eq!(dns_ob["settings"]["address"], "2001:db8::53");
    assert_eq!(dns_ob["settings"]["port"], 53);
    assert_eq!(
        dns_ob["streamSettings"]["sockopt"]["dialerProxy"],
        "elarni-dns-forward"
    );

    // IP-literal DoH WITH bootstrapIps ALSO pins port-53 MX/TXT forwarding before provider DIRECT.
    let ip_doh_boot_routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["https://[2001:db8::53]/dns-query"],
        "dnsPolicy": {
            "remote": {"address": "https://[2001:db8::53]/dns-query", "bootstrapIps": ["2001:db8::54"]},
            "domestic": {"address": "203.0.113.53"}
        }
    }))
    .unwrap();
    let compiled_ip_doh_boot = compile(provider_with_direct(), Some(&ip_doh_boot_routes));
    let boot_rules = compiled_ip_doh_boot["routing"]["rules"].as_array().unwrap();
    let boot_mx_idx = boot_rules
        .iter()
        .position(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["2001:db8::53"])
                && rule["port"] == 53
                && rule["network"] == "tcp,udp"
        })
        .expect("missing port-53 MX/TXT pin for IP-literal DoH with bootstrapIps");
    let boot_direct_idx = boot_rules
        .iter()
        .position(|rule| rule["outboundTag"] == "direct")
        .unwrap();
    assert!(boot_mx_idx < boot_direct_idx);
    assert_eq!(boot_rules[boot_mx_idx]["outboundTag"], "proxy");

    // Case B3: effective_dns_proxy preserves first-match order and supports balancerTag catch-alls.
    let balancer_catchall_provider = json!({
        "outbounds": [
            node("proxy-unused", "unused.example.com"),
            node("proxy-chosen", "chosen.example.com"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "balancers": [{"tag": "chosen-group", "selector": ["proxy-chosen"]}],
            "rules": [
                {"type": "field", "domain": ["full:local.example"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "balancerTag": "chosen-group"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy-unused"}
            ]
        }
    });
    let compiled_bal_plain = compile(balancer_catchall_provider.clone(), Some(&plain_routes));
    let bal_plain_rule = compiled_bal_plain["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["198.51.100.53"])
        })
        .expect("missing remote DNS rule for balancer catch-all provider");
    assert_eq!(bal_plain_rule["balancerTag"], "chosen-group");
    assert!(bal_plain_rule.get("outboundTag").is_none());

    let compiled_bal_doh = compile(balancer_catchall_provider, Some(&doh_routes));
    let bal_reentry = compiled_bal_doh["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["inboundTag"] == json!(["elarni-dns-reentry"]))
        .expect("missing DoH reentry rule for balancer catch-all provider");
    assert_eq!(bal_reentry["balancerTag"], "chosen-group");
    assert!(bal_reentry.get("outboundTag").is_none());

    // Multiple catch-all rules: first-match order wins (not last-match).
    let multi_catchall_provider = json!({
        "outbounds": [
            node("proxy-first", "first.example.com"),
            node("proxy-second", "second.example.com"),
            node("proxy-third", "third.example.com"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy-second"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy-third"}
            ]
        }
    });
    let compiled_first_match = compile(multi_catchall_provider, Some(&plain_routes));
    let first_match_rule = compiled_first_match["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["198.51.100.53"])
        })
        .expect("missing remote DNS rule for multi catch-all provider");
    assert_eq!(first_match_rule["outboundTag"], "proxy-second");

    // Unreachable proxy catch-all AFTER a MATCH,DIRECT catch-all must NOT be chosen; falls back to first client.
    let direct_before_dead_proxy = json!({
        "outbounds": [
            node("proxy-first", "first.example.com"),
            node("proxy-dead", "dead.example.com"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy-dead"}
            ]
        }
    });
    let compiled_dead_after_direct = compile(direct_before_dead_proxy, Some(&plain_routes));
    let dead_rule = compiled_dead_after_direct["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["198.51.100.53"])
        })
        .expect("missing remote DNS rule when DIRECT precedes unreachable proxy catch-all");
    assert_eq!(dead_rule["outboundTag"], "proxy-first");

    // Case C: with failover active, remote DNS and DoH reentry rules target the failover balancer!
    let mut failover_backup = provider_with_direct();
    failover_backup["outbounds"][0] = node("proxy", "b.example.com");
    let failover_rt = failover_runtime(json!([failover_backup]));
    let failover_plain =
        compile_with(provider_with_direct(), Some(&plain_routes), &failover_rt).unwrap();
    let balancer = failover_plain.failover.as_ref().unwrap().balancer.as_str();
    let failover_plain_cfg: Value = serde_json::from_slice(&failover_plain.config).unwrap();
    let pinned_plain = failover_plain_cfg["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| {
            rule["inboundTag"] == json!(["elarni-dns-client"])
                && rule["ip"] == json!(["198.51.100.53"])
        })
        .expect("missing failover remote DNS rule");
    assert_eq!(pinned_plain["balancerTag"], balancer);

    let failover_doh =
        compile_with(provider_with_direct(), Some(&doh_routes), &failover_rt).unwrap();
    let doh_balancer = failover_doh.failover.as_ref().unwrap().balancer.as_str();
    let failover_doh_cfg: Value = serde_json::from_slice(&failover_doh.config).unwrap();
    let pinned_reentry = failover_doh_cfg["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["inboundTag"] == json!(["elarni-dns-reentry"]))
        .expect("missing failover DoH reentry rule");
    assert_eq!(pinned_reentry["balancerTag"], doh_balancer);

    // Case D: HTTP primary outbound omits plain-IP UDP port-53 pin, keeps DoH TCP bootstrap.
    let http_provider = json!({
        "outbounds": [
            {"tag": "http-proxy", "protocol": "http", "settings": {"servers": [{"address": "http.example.com", "port": 8080}]}},
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}]}
    });
    let compiled_http_plain = compile(http_provider.clone(), Some(&plain_routes));
    assert!(
        compiled_http_plain["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["inboundTag"] != json!(["elarni-dns-client"]))
    );
    let compiled_http_doh = compile(http_provider, Some(&doh_routes));
    let http_reentry = compiled_http_doh["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["inboundTag"] == json!(["elarni-dns-reentry"]))
        .expect("HTTP primary outbound must still pin DoH TCP bootstrap");
    assert_eq!(http_reentry["outboundTag"], "http-proxy");

    // Case E: inherit_dns_settings == true preserves provider DNS without injecting synthetic rules.
    let mut inherit_profile = provider_with_direct();
    inherit_profile["dns"] = json!({"servers": ["192.0.2.53"]});
    let inherit_rt = RuntimeOptions {
        profile_dns_mode: ProfileDnsMode::Inherit,
        ..RuntimeOptions::default()
    };
    let inherited = compile_with(inherit_profile, None, &inherit_rt).unwrap();
    let inherited_cfg: Value = serde_json::from_slice(&inherited.config).unwrap();
    assert_eq!(inherited_cfg["dns"]["servers"], json!(["192.0.2.53"]));
    assert!(
        inherited_cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| {
                rule["inboundTag"] != json!(["elarni-dns-client"])
                    && rule["inboundTag"] != json!(["elarni-dns-reentry"])
            })
    );
}

#[test]
fn r2_5_1_and_r2_5_7_finalmask_allowlist_and_send_through_stripping() {
    let try_mask = |mask: Value| {
        let mut ob = node("proxy", "a.example.com");
        ob["streamSettings"]["finalmask"] = mask;
        compile_with(json!({"outbounds": [ob]}), None, &RuntimeOptions::default())
    };

    for bad in [
        json!({"tcp": [{"type": "realm", "settings": {}}]}),
        json!({"udp": [{"type": "xicmp", "settings": {}}]}),
        json!({"udp": [{"type": "xdns", "settings": {}}]}),
        json!({"udp": [{"type": "header-custom", "settings": {}}]}),
        json!({"udp": [{"type": "noise", "settings": {"script": "return 1"}}]}),
        json!({"tcp": [{"type": "unknown-mask"}]}),
    ] {
        assert!(
            try_mask(bad.clone()).is_err(),
            "expected finalmask rejection for {bad}"
        );
    }

    for ok in [
        json!({"udp": [{"type": "salamander", "settings": {"password": "synthetic"}}]}),
        json!({"udp": [{"type": "udphop", "settings": {"remotePorts": "20000-20010"}}]}),
        json!({"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "100-200"}}]}),
        json!({"udp": [{"type": "noise", "settings": {"reset": 0}}]}),
    ] {
        assert!(
            try_mask(ok.clone()).is_ok(),
            "expected safe finalmask accepted: {ok}"
        );
    }

    // sendThrough is stripped from both profile outbounds and standalone outbounds.
    let mut ob = node("proxy", "a.example.com");
    ob["sendThrough"] = json!("192.0.2.10");
    let compiled = compile(json!({"outbounds": [ob.clone()]}), None);
    assert!(compiled["outbounds"][0].get("sendThrough").is_none());

    let routes: RouteModel =
        serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"]})).unwrap();
    ob.as_object_mut().unwrap().remove("tag");
    let (bytes, _) = compile_outbound_with(ob, &routes, &RuntimeOptions::default()).unwrap();
    let standalone: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(standalone["outbounds"][0].get("sendThrough").is_none());
}

#[test]
fn r2_2_9_checked_keys_and_arbitrary_header_host_map_preservation() {
    let try_compile = |profile: Value| compile_with(profile, None, &RuntimeOptions::default());

    for (label, profile) in [
        (
            "SkipFallback",
            json!({"outbounds": [node("proxy", "a.example.com")], "dns": {"servers": [{"address": "1.1.1.1", "SkipFallback": true}]}}),
        ),
        ("Finalmask", {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["Finalmask"] = json!({});
            json!({"outbounds": [ob]})
        }),
        ("QuicParams", {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["finalmask"] = json!({"QuicParams": {}});
            json!({"outbounds": [ob]})
        }),
        ("UdpHop", {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["finalmask"] =
                json!({"quicParams": {"UdpHop": {"ports": "1000-2000"}}});
            json!({"outbounds": [ob]})
        }),
        ("Udp", {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["finalmask"] = json!({"Udp": []});
            json!({"outbounds": [ob]})
        }),
        ("Ports", {
            let mut ob = node("proxy", "a.example.com");
            ob["streamSettings"]["finalmask"] =
                json!({"quicParams": {"udpHop": {"Ports": "1000-2000"}}});
            json!({"outbounds": [ob]})
        }),
        (
            "Peers",
            json!({"outbounds": [{"tag": "proxy", "protocol": "wireguard", "settings": {"secretKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "Peers": []}}]}),
        ),
        (
            "Endpoint",
            json!({"outbounds": [{"tag": "proxy", "protocol": "wireguard", "settings": {"secretKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "peers": [{"Endpoint": "wg.example.com:51820"}]}}]}),
        ),
        ("Port", {
            let mut ob = node("proxy", "a.example.com");
            ob["settings"].as_object_mut().unwrap().remove("port");
            ob["settings"]["Port"] = json!(443);
            json!({"outbounds": [ob]})
        }),
    ] {
        assert!(
            try_compile(profile).is_err(),
            "expected miscased key rejection for {label}"
        );
    }

    // Arbitrary HTTP header names and DNS host keys inside headers/hosts maps MUST remain allowed.
    let mut with_headers = node("proxy", "a.example.com");
    with_headers["streamSettings"] = json!({
        "network": "ws",
        "security": "tls",
        "tlsSettings": {"serverName": "peer.example.com"},
        "wsSettings": {
            "path": "/ws",
            "headers": {"Host": "cdn.example.com", "Port": "443", "Method": "GET", "Endpoint": "edge", "Interface": "v2", "Address": "/api/v1"}
        }
    });
    let profile = json!({
        "outbounds": [with_headers],
        "dns": {
            "servers": ["1.1.1.1"],
            "hosts": {"Port.example": "192.0.2.1", "Method.example": "192.0.2.2"}
        }
    });
    assert!(try_compile(profile).is_ok());
}

#[test]
fn r2_2_11_per_app_server_outbound_empty_dialer_and_all_chain_paths() {
    use crate::compiler::CompileError;

    // Empty dialerProxy ("") is unchained and MUST be accepted as a per-app server target.
    let mut empty_dialer = node("proxy", "nl.example.com");
    empty_dialer["streamSettings"]["sockopt"] = json!({"dialerProxy": ""});
    let ok = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": {"outbounds": [empty_dialer]}}
    ])));
    assert!(ok.is_ok(), "empty dialerProxy must be accepted: {ok:?}");

    // Non-string dialerProxy is rejected with InvalidOutbound.
    let mut bad_type = node("proxy", "nl.example.com");
    bad_type["streamSettings"]["sockopt"] = json!({"dialerProxy": 123});
    assert_eq!(
        compile_per_app(&per_app_runtime(json!([
            {"process": "telegram", "target": "server", "server": {"outbounds": [bad_type]}}
        ]))),
        Err(CompileError::InvalidOutbound)
    );

    // Chained via downloadSettings.sockopt.dialerProxy -> PerAppTargetChained.
    let mut dl_chained = node("proxy", "nl.example.com");
    dl_chained["streamSettings"] = json!({
        "network": "xhttp",
        "xhttpSettings": {"extra": {"downloadSettings": {
            "address": "dl.example.com", "port": 443, "network": "xhttp",
            "sockopt": {"dialerProxy": "hop"}
        }}}
    });
    assert_eq!(
        compile_per_app(&per_app_runtime(json!([
            {"process": "telegram", "target": "server", "server": {"outbounds": [dl_chained]}}
        ]))),
        Err(CompileError::PerAppTargetChained)
    );

    // Chained via tlsSettings.echSockopt.dialerProxy -> PerAppTargetChained.
    let mut ech_chained = node("proxy", "nl.example.com");
    ech_chained["streamSettings"]["tlsSettings"]["echSockopt"] = json!({"dialerProxy": "hop"});
    assert_eq!(
        compile_per_app(&per_app_runtime(json!([
            {"process": "telegram", "target": "server", "server": {"outbounds": [ech_chained]}}
        ]))),
        Err(CompileError::PerAppTargetChained)
    );
}

#[test]
fn r2_2_15_ipv6_doh_bootstrap_strips_brackets() {
    let routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["https://[2001:db8::1]/dns-query"],
        "dnsPolicy": {
            "remote": {
                "address": "https://[2001:db8::1]/dns-query",
                "bootstrapIps": ["2001:db8::2"]
            },
            "domestic": {"address": "192.0.2.53"}
        }
    }))
    .unwrap();
    let mut outbound = node("proxy", "edge.example.com");
    outbound.as_object_mut().unwrap().remove("tag");
    let (bytes, _) = compile_outbound_with(outbound, &routes, &RuntimeOptions::default()).unwrap();
    let config: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        config["dns"]["hosts"]["2001:db8::1"],
        json!(["2001:db8::2"])
    );
    assert!(config["dns"]["hosts"].get("[2001:db8::1]").is_none());
    let bootstrap_rule = config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["outboundTag"] == "elarni-dns-bootstrap-0")
        .expect("missing IPv6 DoH bootstrap rule");
    assert_eq!(bootstrap_rule["ip"], json!(["2001:db8::1"]));
    assert!(bootstrap_rule.get("domain").is_none());
    let bootstrap_ob = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ob| ob["tag"] == "elarni-dns-bootstrap-0")
        .expect("missing IPv6 DoH bootstrap outbound");
    assert_eq!(bootstrap_ob["settings"]["redirect"], "[2001:db8::2]:443");
}

// Settings > DNS's Custom choice replaces the resolvers alone, app-wide and only while chosen: a
// full server configuration's own DNS and a routing profile's give way to it, the profile's rules
// and hosts stay, and a saved Custom draft changes nothing under another choice.
#[test]
fn custom_dns_replaces_only_the_resolvers_while_chosen() {
    let custom = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "9.9.9.9", "DomesticDNSType": "DoU",
        "DomesticDNSIP": "77.88.8.8", "DnsHosts": {"nas.home": "192.0.2.10"}});
    let runtime = |mode: &str, custom: Option<Value>| -> RuntimeOptions {
        serde_json::from_value(json!({"profileDnsMode": mode, "customDns": custom})).unwrap()
    };
    let routes: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "direct", "domains": ["domain:example.cn"], "ips": []}],
        "dnsServers": ["192.0.2.53"], "staticHosts": {"router.lan": ["192.0.2.1"]}}))
    .unwrap();
    let profile = json!({"dns": {"servers": ["203.0.113.53"]},
        "outbounds": [node("proxy", "edge.example.com"), {"tag": "direct", "protocol": "freedom", "settings": {}}]});
    let config_with = |runtime: &RuntimeOptions, routes: Option<&RouteModel>| -> Value {
        let result = compile_with(profile.clone(), routes, runtime).unwrap();
        serde_json::from_slice(&result.config).unwrap()
    };
    for routes in [None, Some(&routes)] {
        let config = config_with(&runtime("custom", Some(custom.clone())), routes);
        let servers = config["dns"]["servers"].to_string();
        assert!(
            servers.contains("9.9.9.9") && servers.contains("77.88.8.8"),
            "{servers}"
        );
        assert!(
            !servers.contains("203.0.113.53") && !servers.contains("192.0.2.53"),
            "{servers}"
        );
        assert_eq!(
            config["dns"]["hosts"]["nas.home"],
            json!(["192.0.2.10"]),
            "{}",
            config["dns"]
        );
        if routes.is_some() {
            assert_eq!(
                config["dns"]["hosts"]["router.lan"],
                json!(["192.0.2.1"]),
                "{}",
                config["dns"]
            );
            let rules = config["routing"]["rules"].to_string();
            assert!(rules.contains("domain:example.cn"), "{rules}");
        }
        // Kept as a draft under another choice, it changes nothing.
        for mode in ["inherit", "routing", "default"] {
            let other = config_with(&runtime(mode, Some(custom.clone())), routes);
            let plain = config_with(&runtime(mode, None), routes);
            assert_eq!(other["dns"], plain["dns"], "{mode}");
            assert!(!other["dns"].to_string().contains("9.9.9.9"), "{mode}");
        }
    }
    // Custom without resolvers is the app's default, as Default is.
    assert_eq!(
        config_with(&runtime("custom", None), None)["dns"],
        config_with(&runtime("default", None), None)["dns"]
    );
    // Invalid resolvers are refused, never compiled.
    let invalid =
        json!({"RemoteDNSType": "DoH", "RemoteDNSDomain": "not a url", "RemoteDNSIP": "9.9.9.9"});
    assert!(compile_with(profile.clone(), None, &runtime("custom", Some(invalid))).is_err());
}

// A server link takes Custom DNS as a full configuration does.
// Custom DNS takes a profile's ordered lookups too (the DNS tab writes DnsLookups past a remote
// and a domestic resolver): its resolvers in their order and its System DNS names.
#[test]
fn custom_dns_keeps_ordered_lookups() {
    let custom = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "9.9.9.9", "DomesticDNSType": "DoU",
        "DomesticDNSIP": "192.0.2.53", "DomesticDNSDomains": [],
        "DnsLookups": {"Version": 1, "Resolvers": [
            {"Type": "DoU", "IP": "192.0.2.53", "Domains": ["full:nas.example"]},
            {"Type": "DoU", "IP": "9.9.9.9"},
            {"Type": "DoU", "IP": "149.112.112.112"}],
            "SystemDomains": ["*.internal.lan"]}});
    let runtime: RuntimeOptions =
        serde_json::from_value(json!({"profileDnsMode": "custom", "customDns": custom})).unwrap();
    let profile = json!({"outbounds": [node("proxy", "edge.example.com"),
        {"tag": "direct", "protocol": "freedom", "settings": {}}]});
    let result = compile_with(profile, None, &runtime).unwrap();
    let config: Value = serde_json::from_slice(&result.config).unwrap();
    let servers = config["dns"]["servers"].to_string();
    let at = |ip: &str| {
        servers
            .find(ip)
            .unwrap_or_else(|| panic!("{ip} missing: {servers}"))
    };
    assert!(
        at("192.0.2.53") < at("9.9.9.9") && at("9.9.9.9") < at("149.112.112.112"),
        "{servers}"
    );
    assert_eq!(
        config["dns"]["systemLookup"],
        json!({"domains": ["*.internal.lan"]})
    );
}

#[test]
fn custom_dns_applies_to_a_server_link() {
    let mut request = crate::tests::compile_request_for_tests();
    request.runtime = serde_json::from_value(json!({"profileDnsMode": "custom",
        "customDns": {"RemoteDNSType": "DoU", "RemoteDNSIP": "9.9.9.9", "DomesticDNSType": "DoU", "DomesticDNSIP": "9.9.9.9"}}))
    .unwrap();
    let config: Value =
        serde_json::from_slice(&crate::compiler::compile_xray_config(&request).unwrap()).unwrap();
    let servers = config["dns"]["servers"].to_string();
    assert!(
        servers.contains("9.9.9.9") && !servers.contains("192.0.2.53"),
        "{servers}"
    );
    request.runtime.profile_dns_mode = crate::model::ProfileDnsMode::Inherit;
    let config: Value =
        serde_json::from_slice(&crate::compiler::compile_xray_config(&request).unwrap()).unwrap();
    assert_eq!(config["dns"]["servers"], json!(["192.0.2.53"]));
}

#[test]
fn wildcard_host_keys_participate_in_the_pattern_view() {
    assert!(crate::profile::exact_host_key("*.lan").is_none());
    assert!(crate::profile::exact_host_key("full:*.lan").is_none());
}

#[test]
fn wildcard_view_keeps_canonical_exact_targets_distinct() {
    for suffix in ["example", "123"] {
        let host = format!("edge.{suffix}");
        let endpoints =
            crate::profile::profile_endpoints(&json!({"outbounds":[node("proxy",&host)]})).unwrap();
        let view = |ip: &str| {
            crate::profile::outbound_dns_view(
                &endpoints,
                0,
                &json!({format!("*.{suffix}"):"127.0.0.1",format!("{host}."):ip}),
            )
        };
        assert_ne!(view("127.0.0.2"), view("127.0.0.3"));
    }
}

mod provider_policy_parity {
    use std::collections::BTreeSet;

    use serde::Deserialize;
    use serde_json::{Value, json};

    use crate::compiler::is_client_protocol;
    use crate::profile::{
        is_allowed_client_transport, is_env_field, provider_policy_lists,
        validate_and_rewrite_observatory, validate_provider_policy,
        validate_public_observatory_url, validate_static_ech_config_list,
    };

    const POLICY_LISTS_JSON: &str =
        include_str!("../../../Vendor/libXray/share/provider_policy_lists.json");
    const POLICY_CASES_JSON: &str =
        include_str!("../../../Vendor/libXray/share/testdata/provider_policy_cases.json");

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct RawLists {
        safe_tcp_final_masks: Vec<String>,
        safe_udp_final_masks: Vec<String>,
        allowed_client_transports: Vec<String>,
        client_proxy_protocols: Vec<String>,
        env_fields: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct PolicyCorpus {
        ech_config_list: Vec<EchCase>,
        finalmask_and_transport: Vec<ValueCase>,
        observatory_url: Vec<StringCase>,
        observatory_duration: Vec<DurationCase>,
        observatory_section: Vec<ObservatorySectionCase>,
        policy_cases: Vec<ValueCase>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct EchCase {
        name: String,
        value: String,
        #[serde(default)]
        repeat_count: usize,
        accept: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StringCase {
        name: String,
        value: String,
        accept: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ValueCase {
        name: String,
        value: Value,
        accept: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DurationCase {
        name: String,
        kind: String,
        value: Value,
        accept: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct ObservatorySectionCase {
        name: String,
        section: String,
        outbounds: Value,
        value: Value,
        accept: bool,
        #[serde(default)]
        #[allow(dead_code)]
        accept_strict: Option<bool>,
        #[serde(default)]
        want_rewritten_selectors: Option<Vec<String>>,
    }

    #[test]
    fn shared_static_policy_lists_match_and_preserve_case_semantics() {
        let raw: RawLists = serde_json::from_str(POLICY_LISTS_JSON).expect("raw policy lists");
        let lists = provider_policy_lists();
        let expected: [(&str, &Vec<String>, &BTreeSet<String>, &str); 5] = [
            (
                "safeTcpFinalMasks",
                &raw.safe_tcp_final_masks,
                &lists.safe_tcp_final_masks,
                "filter,fragment,header-custom,sudoku,xmc",
            ),
            (
                "safeUdpFinalMasks",
                &raw.safe_udp_final_masks,
                &lists.safe_udp_final_masks,
                "filter,mkcp-legacy,noise,salamander,sudoku,udphop",
            ),
            (
                "allowedClientTransports",
                &raw.allowed_client_transports,
                &lists.allowed_client_transports,
                ",raw,tcp,xhttp,splithttp,kcp,mkcp,grpc,ws,websocket,httpupgrade,hysteria",
            ),
            (
                "clientProxyProtocols",
                &raw.client_proxy_protocols,
                &lists.client_proxy_protocols,
                "vless,vmess,trojan,shadowsocks,socks,http,hysteria,tuic,shadowquic,wireguard,amneziawg",
            ),
            (
                "envFields",
                &raw.env_fields,
                &lists.env_fields,
                "address,port,listen,rewriteaddress,clientip,ip,sourceport,localport,vlessroute,remoteports,qtype,servers,hosts",
            ),
        ];
        for (label, vec, set, want) in expected {
            assert_eq!(vec.len(), set.len(), "{label} contains duplicate entries");
            for entry in vec {
                assert_eq!(entry, &entry.to_ascii_lowercase(), "{label}: {entry:?}");
            }
            let want_set: BTreeSet<String> = want.split(',').map(str::to_owned).collect();
            assert_eq!(*set, want_set, "{label}");
        }

        // Pin exact lowercase semantics for compiler::is_client_protocol (Go uses strings.ToLower).
        for proto in &lists.client_proxy_protocols {
            assert!(is_client_protocol(proto), "expected {proto} accepted");
            assert!(
                !is_client_protocol(&proto.to_ascii_uppercase()),
                "compiler::is_client_protocol must stay exact-lowercase for {proto}"
            );
        }
        assert!(!is_client_protocol("freedom") && !is_client_protocol("blackhole"));
        for transport in &lists.allowed_client_transports {
            assert!(is_allowed_client_transport(transport));
            assert!(is_allowed_client_transport(&transport.to_ascii_uppercase()));
        }
        assert!(!is_allowed_client_transport("xdrive") && !is_allowed_client_transport("unix"));
        for field in &lists.env_fields {
            assert!(is_env_field(field));
        }
        assert!(!is_env_field("remarks") && !is_env_field("path"));
    }

    #[test]
    fn shared_provider_policy_parity_corpus() {
        let corpus: PolicyCorpus =
            serde_json::from_str(POLICY_CASES_JSON).expect("parse provider_policy_cases.json");
        assert!(corpus.ech_config_list.len() >= 25);
        assert!(corpus.finalmask_and_transport.len() >= 70);
        assert!(corpus.observatory_url.len() >= 35);
        assert!(corpus.observatory_duration.len() >= 25);
        assert!(corpus.observatory_section.len() >= 18);
        assert!(corpus.policy_cases.len() >= 40);

        for case in &corpus.ech_config_list {
            let input = if case.repeat_count > 1 {
                case.value.repeat(case.repeat_count)
            } else {
                case.value.clone()
            };
            assert_eq!(
                validate_static_ech_config_list(&input).is_ok(),
                case.accept,
                "echConfigList/{}",
                case.name
            );
        }
        for case in &corpus.finalmask_and_transport {
            assert_eq!(
                validate_provider_policy(&case.value).is_ok(),
                case.accept,
                "finalmaskAndTransport/{}",
                case.name
            );
        }
        for case in &corpus.observatory_url {
            assert_eq!(
                validate_public_observatory_url(&case.value).is_ok(),
                case.accept,
                "observatoryUrl/{}",
                case.name
            );
        }

        let proxy_tags: BTreeSet<String> = ["proxy".to_owned()].into_iter().collect();
        for case in &corpus.observatory_duration {
            match case.kind.as_str() {
                "interval" => {
                    let mut obs = json!({"outbounds": [{"tag": "proxy", "protocol": "vless"}], "observatory": {"probeInterval": case.value}});
                    assert_eq!(
                        validate_and_rewrite_observatory(&mut obs, &proxy_tags).is_ok(),
                        case.accept,
                        "observatoryDuration/probeInterval/{}",
                        case.name
                    );
                    let mut burst = json!({"outbounds": [{"tag": "proxy", "protocol": "vless"}], "burstObservatory": {"pingConfig": {"interval": case.value}}});
                    assert_eq!(
                        validate_and_rewrite_observatory(&mut burst, &proxy_tags).is_ok(),
                        case.accept,
                        "observatoryDuration/pingConfig.interval/{}",
                        case.name
                    );
                }
                "timeout" => {
                    let mut burst = json!({"outbounds": [{"tag": "proxy", "protocol": "vless"}], "burstObservatory": {"pingConfig": {"timeout": case.value}}});
                    assert_eq!(
                        validate_and_rewrite_observatory(&mut burst, &proxy_tags).is_ok(),
                        case.accept,
                        "observatoryDuration/pingConfig.timeout/{}",
                        case.name
                    );
                }
                other => panic!("unexpected observatoryDuration kind {other:?}"),
            }
        }

        for case in &corpus.observatory_section {
            let tags: BTreeSet<String> = case
                .outbounds
                .as_array()
                .expect("outbounds array")
                .iter()
                .filter_map(|ob| ob.get("tag").and_then(Value::as_str).map(str::to_owned))
                .collect();
            let mut owned = json!({"outbounds": case.outbounds, &case.section: case.value});
            assert_eq!(
                validate_and_rewrite_observatory(&mut owned, &tags).is_ok(),
                case.accept,
                "observatorySection/{}",
                case.name
            );
            if let Some(want) = &case.want_rewritten_selectors {
                assert_eq!(
                    owned[&case.section]["subjectSelector"],
                    json!(want),
                    "observatorySection/{} rewritten selectors",
                    case.name
                );
            }
        }

        for case in &corpus.policy_cases {
            assert_eq!(
                validate_provider_policy(&case.value).is_ok(),
                case.accept,
                "policyCases/{}",
                case.name
            );
        }
    }
}

// F1 & F4 end-to-end: Per-App targets pointing at the exact same physical server as the primary
// first outbound or a Recovery backup never reuse the primary tag or any Recovery member tag —
// including inside backup rule sets — and only default-owned rules are rewritten to failover.
#[test]
fn per_app_targets_never_reuse_primary_or_recovery_tags_including_in_backup_rule_sets() {
    let server_a = node("proxy", "a.example.com");
    let server_b = node("backup-b", "b.example.com");
    let own_routes: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "direct", "domains": ["full:one.test"], "ips": []}],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    }))
    .unwrap();
    let backup_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:two.test"], "ips": []}],
        "dnsServers": ["8.8.8.8"],
        "fallbackAction": "proxy"
    });
    let runtime: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram", "steam"],
        "perAppTargets": [
            {"process": "telegram", "target": "server", "server": server_a},
            {"process": "steam", "target": "server", "server": server_b}
        ],
        "failoverCandidates": [
            {"server": server_b, "routes": backup_routes}
        ]
    }))
    .unwrap();

    let compiled = compile_profile(
        json!({"outbounds": [server_a]}),
        Some(&own_routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        None,
    )
    .unwrap();
    assert!(compiled.left_out.is_empty(), "{:?}", compiled.left_out);
    let failover = compiled.failover.expect("failover must be active");
    assert_eq!(failover.balancer, "elarni-failover");
    assert_eq!(failover.members.len(), 2);
    let primary_tag = &failover.members[0].tag;
    let recovery_b_tag = &failover.members[1].tag;
    assert_eq!(primary_tag, "proxy");
    assert!(
        recovery_b_tag.starts_with("elarni-failover-"),
        "{recovery_b_tag}"
    );

    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    let sets = config["elarniRuleSets"]["sets"]
        .as_array()
        .expect("candidate B must materialize a backup rule set");
    assert_eq!(sets.len(), 1);

    // Check BOTH primary routing rules AND candidate B's backup rule set:
    for (label, rules) in [
        ("primary", config["routing"]["rules"].as_array().unwrap()),
        ("backup", sets[0]["routing"]["rules"].as_array().unwrap()),
    ] {
        let telegram_rule = rules
            .iter()
            .find(|r| {
                r["process"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|item| item == "telegram"))
            })
            .unwrap_or_else(|| panic!("missing telegram per-app rule in {label}"));
        let steam_rule = rules
            .iter()
            .find(|r| {
                r["process"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|item| item == "steam"))
            })
            .unwrap_or_else(|| panic!("missing steam per-app rule in {label}"));

        // Per-App rules are NEVER rewritten to the Recovery balancerTag.
        assert!(
            telegram_rule.get("balancerTag").is_none(),
            "{label}: {telegram_rule}"
        );
        assert!(
            steam_rule.get("balancerTag").is_none(),
            "{label}: {steam_rule}"
        );

        let telegram_tag = telegram_rule["outboundTag"].as_str().unwrap();
        let steam_tag = steam_rule["outboundTag"].as_str().unwrap();

        // Neither Per-App target reuses primary_tag or recovery_b_tag (F1).
        assert!(
            telegram_tag.starts_with("elarni-app-"),
            "{label}: {telegram_tag}"
        );
        assert!(steam_tag.starts_with("elarni-app-"), "{label}: {steam_tag}");
        assert_ne!(telegram_tag, primary_tag);
        assert_ne!(telegram_tag, recovery_b_tag);
        assert_ne!(steam_tag, primary_tag);
        assert_ne!(steam_tag, recovery_b_tag);
        assert_ne!(telegram_tag, steam_tag);

        // The overlay fallback re-enters provider routing via `elarni-proxy`, and the final
        // default-owned fallback rule IS rewritten to the Recovery `balancerTag`.
        let fallback = rules
            .iter()
            .rfind(|r| r["fallback"] == json!(true))
            .unwrap_or_else(|| panic!("missing final fallback rule in {label}"));
        assert_eq!(
            fallback["balancerTag"], "elarni-failover",
            "{label}: {fallback}"
        );
        assert!(fallback.get("outboundTag").is_none());
    }
}

// F4 end-to-end: Reordering or inserting unrelated Per-App targets leaves existing Per-App
// outbound tags completely unchanged (order-independent, no ordinal naming).
#[test]
fn reordering_or_inserting_unrelated_per_app_targets_preserves_stable_outbound_tags() {
    let base = compile_per_app(&per_app_runtime(json!([
        server_target("telegram", "nl.example.com"),
        server_target("steam", "de.example.com"),
    ])))
    .unwrap();
    let reordered_and_inserted = compile_per_app(&per_app_runtime(json!([
        server_target("browser", "us.example.com"),
        server_target("steam", "de.example.com"),
        {"process": "curl", "target": "proxy", "proxy": "socks://127.0.0.1:1099"},
        server_target("telegram", "nl.example.com"),
    ])))
    .unwrap();

    assert_eq!(
        per_app_outbound_of(&base, "telegram")["tag"],
        per_app_outbound_of(&reordered_and_inserted, "telegram")["tag"]
    );
    assert_eq!(
        per_app_outbound_of(&base, "steam")["tag"],
        per_app_outbound_of(&reordered_and_inserted, "steam")["tag"]
    );
}

// F1 end-to-end: A provider rule cannot spoof an `elarni-policy-*` ruleTag to evade
// default-owned Recovery balancer rewrites.
#[test]
fn provider_policy_rule_tags_are_sanitized_and_still_follow_recovery() {
    let profile = json!({
        "outbounds": [node("proxy", "a.example.com")],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "domain": ["full:spoof.example.com"],
                    "outboundTag": "proxy",
                    "ruleTag": "elarni-policy-fixed-rule-0"
                }
            ]
        }
    });
    let mut backup = profile.clone();
    backup["outbounds"][0] = node("proxy", "b.example.com");
    let (config, failover, _) = compile_failover(profile, &failover_runtime(json!([backup])));
    let failover = failover.expect("failover active");
    let balancer = failover["balancer"].as_str().unwrap();

    let spoof_rule = config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["domain"] == json!(["full:spoof.example.com"]))
        .unwrap();
    assert_eq!(spoof_rule["ruleTag"], "provider-elarni-policy-fixed-rule-0");
    assert_eq!(spoof_rule["balancerTag"], balancer);
    assert!(spoof_rule.get("outboundTag").is_none());
}

// Finding 1 regression: Compiling an IPv4 primary with an IPv6 Recovery backup candidate and a
// Per-App local proxy (`socks://127.0.0.1:1099`) must keep the Recovery backup admitted cleanly
// without `"endpoint"` exclusion because legacy Per-App outbounds do not inherit tunnel `preferred_ip`.
#[test]
fn failover_ipv6_candidate_is_admitted_with_per_app_local_proxy_on_ipv4_primary() {
    let server_a = node("proxy", "a.example.com");
    let server_b = node("b", "b.example.com");
    let own_routes: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "direct", "domains": ["full:one.test"], "ips": []}],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    }))
    .unwrap();
    let other_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:two.test"], "ips": []}],
        "dnsServers": ["8.8.8.8"],
        "fallbackAction": "proxy"
    });
    let runtime: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram"],
        "perAppTargets": [
            {"process": "telegram", "target": "proxy", "proxy": "socks://127.0.0.1:1099"}
        ],
        "failoverCandidates": [
            {"server": server_b, "routes": other_routes, "preferredIp": "ipv6"}
        ]
    }))
    .unwrap();

    let compiled = compile_profile(
        json!({"outbounds": [server_a]}),
        Some(&own_routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        Some(PreferredIp::Ipv4),
    )
    .unwrap();
    assert!(
        compiled.left_out.is_empty(),
        "IPv6 Recovery candidate must not be excluded: {:?}",
        compiled.left_out
    );
    let failover = compiled.failover.expect("failover active");
    assert_eq!(failover.members.len(), 2);

    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    let app_outbounds: Vec<&Value> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| {
            outbound["tag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("elarni-app-"))
        })
        .collect();
    assert_eq!(
        app_outbounds.len(),
        1,
        "local proxy Per-App outbound should be reused across primary and IPv6 rule set"
    );
    let app_tag = app_outbounds[0]["tag"].as_str().unwrap();
    assert_ne!(app_tag, failover.members[0].tag);
    assert_ne!(app_tag, failover.members[1].tag);
    // Backup rule set points telegram's Per-App rule at the exact reused Per-App tag.
    let backup_set = &config["elarniRuleSets"]["sets"][0];
    let backup_per_app_rule = backup_set["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["process"] == json!(["telegram"]))
        .expect("backup rule set keeps telegram Per-App rule");
    assert_eq!(backup_per_app_rule["outboundTag"], app_tag);
}

// Finding 1 regression: IPv4 primary + IPv6 Recovery backup with a Per-App server target admits
// the backup cleanly while preserving F1 isolation from primary/Recovery tags and DNS-view isolation.
#[test]
fn failover_ipv6_candidate_is_admitted_with_per_app_server_while_preserving_dns_isolation() {
    let server_a = node("proxy", "a.example.com");
    let server_b = node("b", "b.example.com");
    let own_routes: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "direct", "domains": ["full:one.test"], "ips": []}],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    }))
    .unwrap();
    let other_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:two.test"], "ips": []}],
        "dnsServers": ["8.8.8.8"],
        "fallbackAction": "proxy"
    });
    // Per-App server points at the exact same physical server as primary (`server_a`), verifying
    // both IPv6 candidate admission AND F1 isolation (Per-App never reuses primary or Recovery).
    let runtime: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram"],
        "perAppTargets": [
            {"process": "telegram", "target": "server", "server": server_a}
        ],
        "failoverCandidates": [
            {"server": server_b, "routes": other_routes, "preferredIp": "ipv6"}
        ]
    }))
    .unwrap();

    let compiled = compile_profile(
        json!({"outbounds": [server_a]}),
        Some(&own_routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        Some(PreferredIp::Ipv4),
    )
    .unwrap();
    assert!(
        compiled.left_out.is_empty(),
        "IPv6 Recovery candidate with Per-App server must be admitted: {:?}",
        compiled.left_out
    );
    let failover = compiled.failover.expect("failover active");
    assert_eq!(failover.members.len(), 2);

    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    let app_outbounds: Vec<&str> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|outbound| outbound["tag"].as_str())
        .filter(|tag| tag.starts_with("elarni-app-"))
        .collect();
    assert_eq!(app_outbounds.len(), 1);
    assert_ne!(app_outbounds[0], "proxy");
    assert_ne!(app_outbounds[0], failover.members[1].tag);

    // Distinct DNS-host resolution for the Per-App server hostname still prevents silent reuse!
    let b_different_dns = json!({
        "outbounds": [node("b", "b.example.com")],
        "dns": {
            "servers": ["8.8.8.8"],
            "hosts": {"a.example.com": "198.51.100.77"}
        }
    });
    let dns_conflict_runtime: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram"],
        "perAppTargets": [
            {"process": "telegram", "target": "server", "server": node("app-a", "a.example.com")}
        ],
        "failoverCandidates": [
            {"server": b_different_dns, "routes": other_routes, "preferredIp": "ipv6"}
        ]
    }))
    .unwrap();
    let conflict = compile_profile(
        json!({
            "outbounds": [node("proxy", "a.example.com")],
            "dns": {"hosts": {"a.example.com": "192.0.2.10"}}
        }),
        Some(&own_routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &dns_conflict_runtime,
        Some(PreferredIp::Ipv4),
    )
    .unwrap();
    assert_eq!(conflict.left_out.len(), 1);
    assert_eq!(conflict.left_out[0].reason, "endpoint");
}

// Finding 2 regression: Changing `X-Auth-Token` in transport `headers` or `echServerKeys` in
// `tlsSettings` must not change the generated `elarni-app-<hash>` tag through `compile_profile`,
// while full-settings equality still prevents cross-credential deduplication and public headers
// (`Host`, `User-Agent`) continue affecting the tag.
#[test]
fn per_app_tags_ignore_auth_headers_and_ech_server_keys_while_preserving_credentials() {
    let make_server = |auth_token: &str, ech_server_keys: &str, user_agent: &str| {
        json!({
            "protocol": "vless",
            "settings": {
                "address": "ws-edge.example.com",
                "port": 443,
                "id": "11111111-1111-4111-8111-111111111111",
                "encryption": "none"
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "ws-edge.example.com",
                    "echServerKeys": ech_server_keys
                },
                "wsSettings": {
                    "path": "/tunnel",
                    "headers": {
                        "Host": "ws-edge.example.com",
                        "User-Agent": user_agent,
                        "X-Auth-Token": auth_token
                    }
                }
            }
        })
    };

    let s_alpha = make_server("token-alpha", "ech-key-alpha", "elarni-client/1.0");
    let s_diff_header = make_server("token-beta", "ech-key-alpha", "elarni-client/1.0");
    let s_diff_ech = make_server("token-alpha", "ech-key-beta", "elarni-client/1.0");
    let s_diff_ua = make_server("token-alpha", "ech-key-alpha", "elarni-client/2.0");

    let cfg_alpha = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": s_alpha}
    ])))
    .unwrap();
    let cfg_diff_header = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": s_diff_header}
    ])))
    .unwrap();
    let cfg_diff_ech = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": s_diff_ech}
    ])))
    .unwrap();
    let cfg_diff_ua = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": s_diff_ua}
    ])))
    .unwrap();

    let tag_alpha = per_app_outbound_of(&cfg_alpha, "telegram")["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        per_app_outbound_of(&cfg_diff_header, "telegram")["tag"],
        tag_alpha,
        "X-Auth-Token must not influence generated tag"
    );
    assert_eq!(
        per_app_outbound_of(&cfg_diff_ech, "telegram")["tag"],
        tag_alpha,
        "echServerKeys must not influence generated tag"
    );
    assert_ne!(
        per_app_outbound_of(&cfg_diff_ua, "telegram")["tag"],
        tag_alpha,
        "non-secret User-Agent header should remain part of public settings hash"
    );

    // Two targets differing only in X-Auth-Token must NOT deduplicate and must keep real tokens.
    let both_headers = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": s_alpha},
        {"process": "steam", "target": "server", "server": s_diff_header}
    ])))
    .unwrap();
    let out_tg = per_app_outbound_of(&both_headers, "telegram");
    let out_st = per_app_outbound_of(&both_headers, "steam");
    assert_eq!(out_tg["tag"], tag_alpha);
    assert_eq!(out_st["tag"], format!("{tag_alpha}-1"));
    assert_eq!(
        out_tg["streamSettings"]["wsSettings"]["headers"]["X-Auth-Token"],
        "token-alpha"
    );
    assert_eq!(
        out_st["streamSettings"]["wsSettings"]["headers"]["X-Auth-Token"],
        "token-beta"
    );

    // Two targets differing only in echServerKeys must NOT deduplicate and must keep real keys.
    let both_ech = compile_per_app(&per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": s_alpha},
        {"process": "steam", "target": "server", "server": s_diff_ech}
    ])))
    .unwrap();
    let out_ech_a = per_app_outbound_of(&both_ech, "telegram");
    let out_ech_b = per_app_outbound_of(&both_ech, "steam");
    assert_eq!(out_ech_a["tag"], tag_alpha);
    assert_eq!(out_ech_b["tag"], format!("{tag_alpha}-1"));
    assert_eq!(
        out_ech_a["streamSettings"]["tlsSettings"]["echServerKeys"],
        "ech-key-alpha"
    );
    assert_eq!(
        out_ech_b["streamSettings"]["tlsSettings"]["echServerKeys"],
        "ech-key-beta"
    );
}

// Finding 3 regression: Final materialized outbound count must never exceed COMMON_MAX_OUTBOUNDS
// (1,024), including when Per-App reentry (`elarni-apps-0`) or Per-App targets push the total over.
#[test]
fn compile_profile_rejects_exceeding_1024_outbounds_with_per_app_reentry() {
    let build_profile = |provider_count: usize| {
        let mut outbounds = Vec::with_capacity(provider_count);
        outbounds.push(node("proxy", "primary.example.com"));
        for idx in 1..provider_count {
            outbounds.push(json!({
                "tag": format!("helper-{idx}"),
                "protocol": "blackhole",
                "settings": {"response": {"type": "none"}}
            }));
        }
        json!({"outbounds": outbounds})
    };

    let per_app_only: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram"]
    }))
    .unwrap();

    // 1,018 provider outbounds + 5 base helpers + 1 Per-App reentry = 1,024 (exact ceiling).
    let at_ceiling = compile_profile(
        build_profile(1_018),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &per_app_only,
        None,
    )
    .expect("1,024 total outbounds should succeed");
    let at_ceiling_config: Value = serde_json::from_slice(&at_ceiling.config).unwrap();
    assert_eq!(
        at_ceiling_config["outbounds"].as_array().unwrap().len(),
        1_024
    );

    // 1,019 provider outbounds + 5 base helpers + 1 Per-App reentry = 1,025 -> MUST be rejected!
    let over_by_reentry = compile_profile(
        build_profile(1_019),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &per_app_only,
        None,
    );
    assert!(
        matches!(
            over_by_reentry,
            Err(crate::compiler::CompileError::InvalidOutbound)
        ),
        "1,025 outbounds via Per-App reentry must fail with InvalidOutbound"
    );

    // 1,018 provider outbounds + 5 base helpers + 1 Per-App server + 1 reentry = 1,025 -> rejected!
    let per_app_with_server: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram"],
        "perAppTargets": [
            {"process": "telegram", "target": "server", "server": node("app-srv", "app.example.com")}
        ]
    }))
    .unwrap();
    let over_by_target = compile_profile(
        build_profile(1_018),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &per_app_with_server,
        None,
    );
    assert!(
        matches!(
            over_by_target,
            Err(crate::compiler::CompileError::InvalidOutbound)
        ),
        "1,025 outbounds via Per-App target must fail with InvalidOutbound"
    );
}

// Finding 4 regression: End-to-end `compile_profile_with_retained` reconciles secret-colliding
// Per-App targets (and failover candidates) without swapping tags on reorder, without reassigning
// a removed target's base tag to a surviving target, and without reusing retired tags on secret rotation.
#[test]
fn compile_profile_with_retained_reconciles_secret_colliding_per_app_targets() {
    use crate::outbound_registry::RestartReason;
    use crate::profile::compile_profile_with_retained;

    let make_account = |uuid: &str| {
        json!({
            "protocol": "vless",
            "settings": {
                "address": "shared-app.example.com",
                "port": 443,
                "id": uuid,
                "encryption": "none"
            }
        })
    };
    let acct_1 = make_account("11111111-1111-4111-8111-111111111111");
    let acct_2 = make_account("22222222-2222-4222-8222-222222222222");
    let acct_3 = make_account("33333333-3333-4333-8333-333333333333");
    let profile = json!({"outbounds": [node("proxy", "primary.example.com")]});

    // Initial compile: [telegram -> acct_1, steam -> acct_2]
    let rt_initial = per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": acct_1},
        {"process": "steam", "target": "server", "server": acct_2}
    ]));
    let compiled_1 = compile_profile_with_retained(
        profile.clone(),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &rt_initial,
        None,
        &[],
    )
    .unwrap();
    let cfg_1: Value = serde_json::from_slice(&compiled_1.profile.config).unwrap();
    let tag_1 = per_app_outbound_of(&cfg_1, "telegram")["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    let tag_2 = per_app_outbound_of(&cfg_1, "steam")["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(tag_2, format!("{tag_1}-1"));

    // (a) Reorder to [steam -> acct_2, telegram -> acct_1] against retained snapshot:
    // BOTH accounts preserve their exact prior tags, with no restart required!
    let rt_reordered = per_app_runtime(json!([
        {"process": "steam", "target": "server", "server": acct_2},
        {"process": "telegram", "target": "server", "server": acct_1}
    ]));
    let reordered = compile_profile_with_retained(
        profile.clone(),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &rt_reordered,
        None,
        &compiled_1.retained,
    )
    .unwrap();
    let cfg_reordered: Value = serde_json::from_slice(&reordered.profile.config).unwrap();
    assert_eq!(
        per_app_outbound_of(&cfg_reordered, "telegram")["tag"],
        tag_1
    );
    assert_eq!(per_app_outbound_of(&cfg_reordered, "steam")["tag"], tag_2);
    assert!(!reordered.reconciliation.requires_restart);
    assert!(reordered.reconciliation.preserved_tags.contains(&tag_1));
    assert!(reordered.reconciliation.preserved_tags.contains(&tag_2));
    assert!(reordered.reconciliation.added_tags.is_empty());
    assert!(reordered.reconciliation.retired_tags.is_empty());

    // (b) Remove acct_1, keep only [steam -> acct_2]:
    // acct_2 keeps `tag_2` (`-1`), NEVER reassigns removed `tag_1`, and needs no restart!
    let rt_removed = per_app_runtime(json!([
        {"process": "steam", "target": "server", "server": acct_2}
    ]));
    let removed = compile_profile_with_retained(
        profile.clone(),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &rt_removed,
        None,
        &compiled_1.retained,
    )
    .unwrap();
    let cfg_removed: Value = serde_json::from_slice(&removed.profile.config).unwrap();
    assert_eq!(per_app_outbound_of(&cfg_removed, "steam")["tag"], tag_2);
    assert!(removed.reconciliation.preserved_tags.contains(&tag_2));
    assert!(removed.reconciliation.retired_tags.contains(&tag_1));
    assert!(removed.reconciliation.added_tags.is_empty());
    assert!(!removed.reconciliation.requires_restart);

    // (c) Rotate acct_1's secret to acct_3 while keeping acct_2:
    // MUST NEVER reuse retired `tag_1`; allocates `-2` and flags `AmbiguousSecretCollision` restart.
    let rt_rotated = per_app_runtime(json!([
        {"process": "telegram", "target": "server", "server": acct_3},
        {"process": "steam", "target": "server", "server": acct_2}
    ]));
    let rotated = compile_profile_with_retained(
        profile.clone(),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &rt_rotated,
        None,
        &compiled_1.retained,
    )
    .unwrap();
    let cfg_rotated: Value = serde_json::from_slice(&rotated.profile.config).unwrap();
    let new_tag_3 = per_app_outbound_of(&cfg_rotated, "telegram")["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(per_app_outbound_of(&cfg_rotated, "steam")["tag"], tag_2);
    assert_ne!(
        new_tag_3, tag_1,
        "retired retained tag must never be reused for changed credentials"
    );
    assert_eq!(new_tag_3, format!("{tag_1}-2"));
    assert!(rotated.reconciliation.retired_tags.contains(&tag_1));
    assert!(rotated.reconciliation.added_tags.contains(&new_tag_3));
    assert!(rotated.reconciliation.requires_restart);
    assert!(
        rotated
            .reconciliation
            .restart_reasons
            .contains(&RestartReason::AmbiguousSecretCollision)
    );

    // (d) End-to-end with failoverCandidates (`rule_sets.rs` integration):
    // Reordering secret-colliding Per-App targets alongside a failover candidate preserves all
    // Per-App and Recovery tags cleanly without duplicating outbounds or requiring restart.
    let other_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:backup.test"], "ips": []}],
        "dnsServers": ["8.8.8.8"],
        "fallbackAction": "proxy"
    });
    let rt_cand_1: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["telegram", "steam"],
        "perAppTargets": [
            {"process": "telegram", "target": "server", "server": acct_1},
            {"process": "steam", "target": "server", "server": acct_2}
        ],
        "failoverCandidates": [
            {"server": node("b", "backup.example.com"), "routes": other_routes}
        ]
    }))
    .unwrap();
    let cand_1 = compile_profile_with_retained(
        profile.clone(),
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &rt_cand_1,
        None,
        &[],
    )
    .unwrap();
    assert!(cand_1.profile.left_out.is_empty());
    let recovery_tag_1 = cand_1.profile.failover.as_ref().unwrap().members[1]
        .tag
        .clone();

    let rt_cand_2: RuntimeOptions = serde_json::from_value(json!({
        "perAppMode": "bypass",
        "perAppProcesses": ["steam", "telegram"],
        "perAppTargets": [
            {"process": "steam", "target": "server", "server": acct_2},
            {"process": "telegram", "target": "server", "server": acct_1}
        ],
        "failoverCandidates": [
            {"server": node("b", "backup.example.com"), "routes": other_routes}
        ]
    }))
    .unwrap();
    let cand_2 = compile_profile_with_retained(
        profile,
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &rt_cand_2,
        None,
        &cand_1.retained,
    )
    .unwrap();
    assert!(cand_2.profile.left_out.is_empty());
    let cfg_cand_2: Value = serde_json::from_slice(&cand_2.profile.config).unwrap();
    assert_eq!(per_app_outbound_of(&cfg_cand_2, "telegram")["tag"], tag_1);
    assert_eq!(per_app_outbound_of(&cfg_cand_2, "steam")["tag"], tag_2);
    assert_eq!(
        cand_2.profile.failover.as_ref().unwrap().members[1].tag,
        recovery_tag_1
    );
    assert!(!cand_2.reconciliation.requires_restart);
}

// Finding 5 regression: A provider client dialing through a `freedom` helper via `dialerProxy`
// must record `physical == true`, full-graph endpoints, inherited `domain_strategy`, and exact
// DNS view in `compile_tunnel`'s `OutboundRegistry`.
#[test]
fn compile_tunnel_registry_records_physical_endpoints_and_dns_view_for_freedom_chained_client() {
    let profile = json!({
        "outbounds": [
            {
                "tag": "primary",
                "protocol": "vless",
                "settings": {
                    "address": "primary.example.com",
                    "port": 443,
                    "id": "11111111-1111-4111-8111-111111111111",
                    "encryption": "none"
                },
                "streamSettings": {
                    "sockopt": {"dialerProxy": "direct-helper"}
                }
            },
            {
                "tag": "chained-node",
                "protocol": "vless",
                "settings": {
                    "address": "chained.example.com",
                    "port": 8443,
                    "id": "22222222-2222-4222-8222-222222222222",
                    "encryption": "none"
                },
                "streamSettings": {
                    "sockopt": {"dialerProxy": "direct-helper"}
                }
            },
            {
                "tag": "direct-helper",
                "protocol": "freedom",
                "settings": {"domainStrategy": "UseIPv4"}
            }
        ],
        "dns": {
            "hosts": {
                "primary.example.com": "192.0.2.11",
                "chained.example.com": "203.0.113.42"
            }
        }
    });

    let tunnel = crate::profile::compile_tunnel(
        profile,
        None,
        1080,
        PacketBackend::XrayTun,
        1500,
        &RuntimeOptions::default(),
        None,
    )
    .unwrap();

    let primary_entry = tunnel.registry.entry("primary").expect("primary entry");
    assert_eq!(primary_entry.endpoints.len(), 1);
    assert!(
        primary_entry.endpoints[0].physical,
        "freedom-chained primary must be physical"
    );
    assert_eq!(primary_entry.endpoints[0].host, "primary.example.com");
    assert_eq!(primary_entry.endpoints[0].domain_strategy, "UseIPv4");
    assert_eq!(
        primary_entry.endpoints[0].bootstrap_addresses,
        vec!["192.0.2.11"]
    );
    assert!(
        primary_entry
            .effective
            .dns_view
            .exact()
            .any(|(name, _)| name == "primary.example.com")
    );

    let chained_entry = tunnel
        .registry
        .entry("chained-node")
        .expect("chained-node entry");
    assert_eq!(chained_entry.endpoints.len(), 1);
    assert!(
        chained_entry.endpoints[0].physical,
        "freedom-chained provider client must be physical"
    );
    assert_eq!(chained_entry.endpoints[0].host, "chained.example.com");
    assert_eq!(chained_entry.endpoints[0].port, 8443);
    assert_eq!(chained_entry.endpoints[0].domain_strategy, "UseIPv4");
    assert_eq!(
        chained_entry.endpoints[0].bootstrap_addresses,
        vec!["203.0.113.42"]
    );
    assert!(
        chained_entry
            .effective
            .dns_view
            .exact()
            .any(|(name, _)| name == "chained.example.com")
    );
}

#[test]
fn failover_servers_and_candidates_deduplicate_runtime_fingerprint_override_without_duplicate_tags()
{
    use crate::profile::compile_profile_with_retained;
    use std::collections::BTreeSet;

    let primary = node("proxy", "primary.example.com");
    let backup_no_fp = json!({
        "tag": "backup-a",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "backup.example.com",
                "port": 443,
                "users": [{
                    "id": "00000000-0000-4000-8000-000000000077",
                    "encryption": "none"
                }]
            }]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "backup.example.com"
            }
        }
    });
    let mut backup_chrome = backup_no_fp.clone();
    backup_chrome["tag"] = json!("backup-b");
    backup_chrome["streamSettings"]["tlsSettings"]["fingerprint"] = json!("chrome");

    let routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    }))
    .unwrap();

    // Case A: `failoverServers` collapse onto one effective outbound under runtime fingerprint override.
    let runtime_servers: RuntimeOptions = serde_json::from_value(json!({
        "tlsFingerprint": "firefox",
        "failoverServers": [backup_no_fp, backup_chrome]
    }))
    .unwrap();
    let compiled_servers = compile_profile_with_retained(
        json!({"outbounds": [primary.clone()]}),
        Some(&routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime_servers,
        None,
        &[],
    )
    .unwrap();
    let cfg_servers: Value = serde_json::from_slice(&compiled_servers.profile.config).unwrap();
    let outbound_tags: Vec<&str> = cfg_servers["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tag"].as_str())
        .collect();
    let unique_outbound_tags: BTreeSet<&str> = outbound_tags.iter().copied().collect();
    assert_eq!(
        outbound_tags.len(),
        unique_outbound_tags.len(),
        "serialized outbounds must have unique tags: {outbound_tags:?}"
    );
    let failover = compiled_servers
        .profile
        .failover
        .as_ref()
        .expect("failover");
    let member_tags: Vec<&str> = failover.members.iter().map(|m| m.tag.as_str()).collect();
    let unique_member_tags: BTreeSet<&str> = member_tags.iter().copied().collect();
    assert_eq!(
        member_tags.len(),
        unique_member_tags.len(),
        "failover members must have unique tags: {member_tags:?}"
    );
    assert_eq!(
        failover.members.len(),
        2,
        "primary + one deduplicated Recovery member expected, got: {:?}",
        failover.members
    );

    // Case B: `failoverCandidates` collapsing under runtime fingerprint override reject the duplicate
    // as `sameServer` instead of emitting duplicate outbound or member tags.
    let runtime_candidates: RuntimeOptions = serde_json::from_value(json!({
        "tlsFingerprint": "firefox",
        "failoverCandidates": [
            {"server": backup_no_fp, "sameRoutes": true},
            {"server": backup_chrome, "sameRoutes": true}
        ]
    }))
    .unwrap();
    let compiled_candidates = compile_profile_with_retained(
        json!({"outbounds": [primary]}),
        Some(&routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime_candidates,
        None,
        &[],
    )
    .unwrap();
    let cfg_candidates: Value =
        serde_json::from_slice(&compiled_candidates.profile.config).unwrap();
    let cand_outbound_tags: Vec<&str> = cfg_candidates["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tag"].as_str())
        .collect();
    let unique_cand_outbound_tags: BTreeSet<&str> = cand_outbound_tags.iter().copied().collect();
    assert_eq!(
        cand_outbound_tags.len(),
        unique_cand_outbound_tags.len(),
        "candidate serialized outbounds must have unique tags: {cand_outbound_tags:?}"
    );
    let cand_failover = compiled_candidates
        .profile
        .failover
        .as_ref()
        .expect("candidate failover");
    assert_eq!(cand_failover.members.len(), 2);
    assert!(
        compiled_candidates
            .profile
            .left_out
            .iter()
            .any(|item| item.candidate == 1 && item.reason == "sameServer"),
        "collapsed second candidate must be reported as sameServer: {:?}",
        compiled_candidates.profile.left_out
    );
}

#[test]
fn retained_snapshots_preserve_asymmetric_candidate_ip_and_rule_set_dns_across_recompile() {
    use crate::profile::compile_profile_with_retained;

    let primary = json!({
        "outbounds": [node("proxy", "primary.example.com")],
        "dns": {"hosts": {"primary.example.com": "192.0.2.10"}}
    });
    let candidate_server = json!({
        "outbounds": [node("backup", "backup-v6.example.com")],
        "dns": {"hosts": {"backup-v6.example.com": "2001:db8::99"}}
    });
    let own_routes: RouteModel = serde_json::from_value(json!({
        "rules": [{"action": "direct", "domains": ["full:one.test"], "ips": []}],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    }))
    .unwrap();
    let candidate_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:two.test"], "ips": []}],
        "dnsServers": ["8.8.8.8"],
        "fallbackAction": "proxy"
    });
    let runtime: RuntimeOptions = serde_json::from_value(json!({
        "failoverCandidates": [{
            "server": candidate_server,
            "routes": candidate_routes,
            "preferredIp": "ipv6"
        }]
    }))
    .unwrap();

    let first = compile_profile_with_retained(
        primary.clone(),
        Some(&own_routes),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        Some(PreferredIp::Ipv4),
        &[],
    )
    .unwrap();
    let first_cfg: Value = serde_json::from_slice(&first.profile.config).unwrap();
    assert!(
        first_cfg.get(crate::profile::FAILOVER_HOSTS_KEY).is_none(),
        "candidate bootstrap must live exclusively in its rule set DNS, not elarniFailoverHosts"
    );
    let first_failover = first.profile.failover.as_ref().expect("failover");
    assert_eq!(first_failover.members.len(), 2);
    let first_backup_tag = first_failover.members[1].tag.clone();
    assert!(
        first_failover.members[1].set.is_some(),
        "asymmetric candidate must have its own rule set"
    );

    let recovery_tags = vec![first_backup_tag.clone()];
    let reconstructed_from_json =
        crate::outbound_registry::OutboundRegistry::from_compiled_config_with_options(
            &first_cfg,
            &first.profile.prefix,
            PreferredIp::Ipv4,
            &recovery_tags,
        )
        .unwrap()
        .retained_snapshot();

    let snapshot_sources = [
        ("reconciled.retained", first.retained.clone()),
        ("from_compiled_config_with_options", reconstructed_from_json),
    ];
    for (label, retained_snapshot) in snapshot_sources {
        let second = compile_profile_with_retained(
            primary.clone(),
            Some(&own_routes),
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            Some(PreferredIp::Ipv4),
            &retained_snapshot,
        )
        .unwrap();
        let second_failover = second.profile.failover.as_ref().expect("second failover");
        assert_eq!(
            second_failover.members[1].tag, first_backup_tag,
            "{label}: unchanged asymmetric candidate must retain its exact tag"
        );
        assert!(
            !second.reconciliation.requires_restart,
            "{label}: unchanged asymmetric candidate must not require restart: {:?}",
            second.reconciliation.restart_reasons
        );
        assert!(
            second.reconciliation.restart_reasons.is_empty(),
            "{label}: unexpected restart reasons: {:?}",
            second.reconciliation.restart_reasons
        );
        assert!(
            second.reconciliation.retired_tags.is_empty(),
            "{label}: unexpected retired tags: {:?}",
            second.reconciliation.retired_tags
        );
    }
}

#[test]
fn retained_snapshots_preserve_ipv6_named_doh_candidate_without_direct_routes() {
    use crate::profile::compile_profile_with_retained;

    let primary = json!({
        "outbounds": [node("proxy", "primary.example.com")],
        "dns": {"hosts": {"primary.example.com": "192.0.2.10"}}
    });
    let candidate_server = json!({
        "outbounds": [node("backup", "backup-doh-v6.example.com")],
        "dns": {"hosts": {"backup-doh-v6.example.com": "2001:db8::77"}}
    });
    let own_routes: RouteModel = serde_json::from_value(json!({
        "rules": [],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    }))
    .unwrap();
    // Named DoH via `dnsPolicy` with no direct routing rules: the rule set references the `AsIs`
    // DNS bootstrap freedom helper (`elarni-dns-bootstrap-0`), never the direct freedom helper.
    let candidate_routes = json!({
        "rules": [],
        "dnsServers": ["1.1.1.1"],
        "dnsPolicy": {
            "remote": {
                "address": "https://doh.example.test/dns-query"
            },
            "domestic": {
                "address": "1.1.1.1"
            }
        },
        "fallbackAction": "proxy"
    });
    for (primary_ip, candidate_ip_str) in [
        (Some(PreferredIp::Ipv4), "ipv6"),
        (Some(PreferredIp::Automatic), "ipv6"),
        (Some(PreferredIp::Ipv4), "automatic"),
    ] {
        let runtime: RuntimeOptions = serde_json::from_value(json!({
            "failoverCandidates": [{
                "server": candidate_server,
                "routes": candidate_routes,
                "preferredIp": candidate_ip_str
            }]
        }))
        .unwrap();

        let first = compile_profile_with_retained(
            primary.clone(),
            Some(&own_routes),
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            primary_ip,
            &[],
        )
        .unwrap();
        let first_cfg: Value = serde_json::from_slice(&first.profile.config).unwrap();
        let first_failover = first.profile.failover.as_ref().expect("failover");
        assert_eq!(first_failover.members.len(), 2);
        let first_backup_tag = first_failover.members[1].tag.clone();
        assert!(
            first_failover.members[1].set.is_some(),
            "named DoH candidate must have its own rule set"
        );
        // Confirm the candidate's rule set actually references a DNS bootstrap freedom helper
        // (`protocol == "freedom"`, `targetStrategy == "AsIs"`, populated `dialerProxy`) and
        // references no direct freedom helper without `streamSettings`.
        let rule_set = &first_cfg["elarniRuleSets"]["sets"][0];
        let rules = rule_set["routing"]["rules"].as_array().unwrap();
        let outbounds = first_cfg["outbounds"].as_array().unwrap();
        let referenced_outbounds: Vec<&Value> = rules
            .iter()
            .filter_map(|rule| rule["outboundTag"].as_str())
            .filter_map(|tag| outbounds.iter().find(|o| o["tag"].as_str() == Some(tag)))
            .collect();
        assert!(
            referenced_outbounds.iter().any(|outbound| {
                outbound["protocol"] == "freedom"
                    && outbound["targetStrategy"] == "AsIs"
                    && outbound.pointer("/settings/domainStrategy") == Some(&json!("AsIs"))
                    && outbound
                        .pointer("/streamSettings/sockopt/dialerProxy")
                        .and_then(Value::as_str)
                        .is_some_and(|dialer| !dialer.is_empty())
            }),
            "expected referenced DNS bootstrap freedom helper in candidate rule set: {referenced_outbounds:?}"
        );
        assert!(
            referenced_outbounds.iter().all(|outbound| {
                outbound["protocol"] != "freedom"
                    || outbound
                        .get("streamSettings")
                        .is_some_and(|value| !value.is_null())
            }),
            "candidate rule set must not reference a direct freedom helper: {referenced_outbounds:?}"
        );

        let recovery_tags = vec![first_backup_tag.clone()];
        let reconstructed_from_json =
            crate::outbound_registry::OutboundRegistry::from_compiled_config_with_options(
                &first_cfg,
                &first.profile.prefix,
                primary_ip.unwrap_or(PreferredIp::Automatic),
                &recovery_tags,
            )
            .unwrap()
            .retained_snapshot();

        for (label, retained_snapshot) in [
            ("reconciled.retained", first.retained.clone()),
            ("from_compiled_config_with_options", reconstructed_from_json),
        ] {
            let second = compile_profile_with_retained(
                primary.clone(),
                Some(&own_routes),
                1080,
                PacketBackend::XrayTun,
                1500,
                &runtime,
                primary_ip,
                &retained_snapshot,
            )
            .unwrap();
            let second_failover = second.profile.failover.as_ref().expect("second failover");
            assert_eq!(
                second_failover.members[1].tag, first_backup_tag,
                "({primary_ip:?} -> {candidate_ip_str}) {label}: unchanged named-DoH candidate must retain its exact tag"
            );
            assert!(
                !second.reconciliation.requires_restart,
                "({primary_ip:?} -> {candidate_ip_str}) {label}: must not require restart: {:?}",
                second.reconciliation.restart_reasons
            );
            assert!(
                second.reconciliation.restart_reasons.is_empty(),
                "({primary_ip:?} -> {candidate_ip_str}) {label}: unexpected restart reasons: {:?}",
                second.reconciliation.restart_reasons
            );
            assert!(
                second.reconciliation.retired_tags.is_empty(),
                "({primary_ip:?} -> {candidate_ip_str}) {label}: unexpected retired tags: {:?}",
                second.reconciliation.retired_tags
            );
        }
    }
}

mod policy_fixed_server_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::compiler::CompileError;
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, PolicyGroupRuntime,
        PolicyRoutingRuntime, PolicyServerTarget, ROUTE_MODEL_V2_VERSION, RouteAction,
        RouteDomainStrategy, RouteModelV2,
    };
    use crate::policy::{
        ManagedListState, PolicyRule, PolicyTarget, ROUTING_POLICY_VERSION, RouteModelV2Options,
        RoutingPolicy, ServerRef, UnavailableReason, resolve_effective_route_model_v2,
    };
    use crate::policy_budget::BudgetDimension;
    use crate::profile::{
        POLICY_HOSTS_KEY, POLICY_STRATEGIES_KEY, compile_profile_v2,
        compile_profile_v2_with_retained, prepare_config,
    };
    use crate::routing::{RoutingImport, decode_routing};

    fn vless_node(tag: &str, host: &str, id: &str, sni: Option<&str>) -> Value {
        let mut tls = json!({});
        if let Some(name) = sni {
            tls["serverName"] = json!(name);
        }
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "address": host,
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": tls
            }
        })
    }

    fn v2_routes(
        rules: Vec<EffectiveRuleV2>,
        fallback_action: Option<RouteAction>,
        domain_strategy: Option<RouteDomainStrategy>,
    ) -> RouteModelV2 {
        RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules,
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action,
            domain_strategy,
            fake_dns: false,
            dns_policy: None,
        }
    }

    fn custom_rule(
        idx: u32,
        target: EffectiveTarget,
        domains: &[&str],
        ips: &[&str],
    ) -> EffectiveRuleV2 {
        EffectiveRuleV2 {
            id: format!("custom-{idx}"),
            target,
            domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            ips: ips.iter().map(|s| (*s).to_owned()).collect(),
            origin: EffectiveRouteOrigin::Custom { index: idx },
        }
    }

    fn server_target(
        slot: u32,
        server: Value,
        preferred_ip: Option<PreferredIp>,
        dns_hosts: BTreeMap<String, Vec<String>>,
    ) -> PolicyServerTarget {
        PolicyServerTarget {
            slot,
            server,
            preferred_ip,
            dns_hosts,
        }
    }

    fn policy_runtime(
        budget_class: DeviceClass,
        servers: Vec<PolicyServerTarget>,
    ) -> RuntimeOptions {
        RuntimeOptions {
            policy_routing: Some(PolicyRoutingRuntime {
                version: ROUTING_POLICY_VERSION,
                revision: None,
                budget_class,
                servers,
                groups: Vec::new(),
            }),
            ..RuntimeOptions::default()
        }
    }

    #[test]
    fn fixed_target_equal_to_primary_and_recovery_gets_separate_policy_fixed_tag_and_survives_rewrites()
     {
        let primary_node = vless_node(
            "proxy",
            "primary.example.test",
            "00000000-0000-4000-8000-000000000001",
            Some("primary.example.test"),
        );
        let backup_node = vless_node(
            "backup",
            "backup.example.test",
            "00000000-0000-4000-8000-000000000002",
            Some("backup.example.test"),
        );
        let primary_profile = json!({"outbounds": [primary_node.clone()]});
        let backup_profile = json!({"outbounds": [backup_node.clone()]});
        let routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:same-as-primary.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Server { slot: 1 },
                    &["full:same-as-backup.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Proxy),
            Some(RouteDomainStrategy::IpIfNonMatch),
        );
        let mut runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, primary_profile.clone(), None, BTreeMap::new()),
                server_target(1, backup_profile.clone(), None, BTreeMap::new()),
            ],
        );
        runtime.failover_servers = vec![crate::model::FailoverServer(backup_profile)];

        let first = compile_profile_v2_with_retained(
            primary_profile.clone(),
            &routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
            &[],
        )
        .unwrap();
        let cfg: Value = serde_json::from_slice(&first.profile.config).unwrap();
        let failover = first.profile.failover.as_ref().expect("recovery failover");
        let primary_tag = &failover.members[0].tag;
        let recovery_tag = &failover.members[1].tag;
        assert_eq!(primary_tag, "proxy");
        assert!(recovery_tag.starts_with("elarni-failover-"));

        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let r0 = rules
            .iter()
            .find(|r| r["ruleTag"] == "elarni-policy-fixed-rule-0-domain")
            .expect("rule 0");
        let r1 = rules
            .iter()
            .find(|r| r["ruleTag"] == "elarni-policy-fixed-rule-1-domain")
            .expect("rule 1");
        let fixed_primary_tag = r0["outboundTag"].as_str().expect("fixed tag 0");
        let fixed_backup_tag = r1["outboundTag"].as_str().expect("fixed tag 1");

        // F1: separate PolicyFixed tags even when identical to primary or Recovery backup.
        assert!(fixed_primary_tag.starts_with("elarni-policy-fixed-"));
        assert!(fixed_backup_tag.starts_with("elarni-policy-fixed-"));
        assert_ne!(fixed_primary_tag, primary_tag);
        assert_ne!(fixed_backup_tag, recovery_tag);
        assert_ne!(fixed_primary_tag, fixed_backup_tag);
        // Recovery balancer rewrite must leave PolicyFixed rules untouched.
        assert!(r0.get("balancerTag").is_none());
        assert!(r1.get("balancerTag").is_none());
        // Final default fallback was rewritten to the Recovery failover balancer.
        assert_eq!(
            rules.last().unwrap()["balancerTag"],
            json!(failover.balancer)
        );

        // F4 retained reconciliation preserves PolicyFixed tags with zero restart reasons.
        let second = compile_profile_v2_with_retained(
            primary_profile,
            &routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
            &first.retained,
        )
        .unwrap();
        assert!(!second.reconciliation.requires_restart);
        assert!(second.reconciliation.restart_reasons.is_empty());
        assert!(
            second
                .reconciliation
                .preserved_tags
                .contains(fixed_primary_tag)
        );
        assert!(
            second
                .reconciliation
                .preserved_tags
                .contains(fixed_backup_tag)
        );
    }

    #[test]
    fn fixed_targets_across_subscriptions_dedup_on_full_config_and_separate_on_diffs() {
        let routing_json = json!({
            "Name": "CrossSub",
            "GlobalProxy": "true",
            "DomainStrategy": "IPIfNonMatch",
            "RemoteDNSIP": "1.1.1.1",
            "ManagedSources": [
                {"id": "managed-sub-b", "url": "https://lists.example.invalid/b.txt", "destination": "proxy", "matchMode": "subdomains"}
            ]
        });
        let RoutingImport::Add {
            profile: routing_profile,
            ..
        } = decode_routing(&routing_json.to_string()).unwrap()
        else {
            panic!("expected routing profile");
        };
        let srv = |sub: &str, key: &str| ServerRef {
            subscription_id: sub.into(),
            node_id: key.into(),
        };
        let policy = RoutingPolicy {
            version: ROUTING_POLICY_VERSION,
            rules: vec![
                // Custom rule and managed list target the same server in sub-b -> dedup within PolicyFixed.
                PolicyRule::Custom {
                    id: "r-custom-same".into(),
                    domains: vec!["full:custom-same.test".into()],
                    ips: vec![],
                    target: PolicyTarget::Server {
                        server: srv("sub-b", "shared"),
                    },
                },
                PolicyRule::Custom {
                    id: "r-diff-cred".into(),
                    domains: vec!["full:diff-cred.test".into()],
                    ips: vec![],
                    target: PolicyTarget::Server {
                        server: srv("sub-b", "diff-cred"),
                    },
                },
                PolicyRule::Custom {
                    id: "r-diff-ip".into(),
                    domains: vec!["full:diff-ip.test".into()],
                    ips: vec![],
                    target: PolicyTarget::Server {
                        server: srv("sub-c", "diff-ip"),
                    },
                },
                PolicyRule::Custom {
                    id: "r-diff-sni".into(),
                    domains: vec!["full:diff-sni.test".into()],
                    ips: vec![],
                    target: PolicyTarget::Server {
                        server: srv("sub-c", "diff-sni"),
                    },
                },
                PolicyRule::Custom {
                    id: "r-diff-dns".into(),
                    domains: vec!["full:diff-dns.test".into()],
                    ips: vec![],
                    target: PolicyTarget::Server {
                        server: srv("sub-d", "diff-dns"),
                    },
                },
                PolicyRule::Managed {
                    source_id: "managed-sub-b".into(),
                    target: PolicyTarget::Server {
                        server: srv("sub-b", "shared"),
                    },
                },
                PolicyRule::Builtin {
                    action: RouteAction::Block,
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
            "managed-sub-b".to_owned(),
            ManagedListState::Ready(vec!["domain:managed-same.test".to_owned()]),
        )]);
        let resolved = resolve_effective_route_model_v2(
            &routing_profile,
            Some(&policy),
            &lists,
            &RouteModelV2Options::default(),
        )
        .unwrap();

        let slot_of = |sub: &str, key: &str| resolved.slots.server_slot(&srv(sub, key)).unwrap();
        let base_id = "00000000-0000-4000-8000-000000000010";
        let other_id = "00000000-0000-4000-8000-000000000011";
        let base_node = vless_node("n", "edge.shared.test", base_id, Some("sni-a.test"));
        let diff_cred_node = vless_node("n", "edge.shared.test", other_id, Some("sni-a.test"));
        let diff_sni_node = vless_node("n", "edge.shared.test", base_id, Some("sni-b.test"));
        let primary_profile = json!({
            "outbounds": [vless_node("proxy", "edge.shared.test", "00000000-0000-4000-8000-000000000099", Some("primary.test"))],
            "dns": {"hosts": {"edge.shared.test": "192.0.2.10"}}
        });
        let diff_dns_profile = json!({
            "outbounds": [base_node.clone()],
            "dns": {
                "hosts": {
                    "edge.shared.test": "198.51.100.77",
                    "unrelated-bank.test": "203.0.113.250"
                }
            }
        });
        let runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(
                    slot_of("sub-b", "shared"),
                    base_node.clone(),
                    Some(PreferredIp::Ipv4),
                    BTreeMap::new(),
                ),
                server_target(
                    slot_of("sub-b", "diff-cred"),
                    diff_cred_node,
                    Some(PreferredIp::Ipv4),
                    BTreeMap::new(),
                ),
                server_target(
                    slot_of("sub-c", "diff-ip"),
                    base_node,
                    Some(PreferredIp::Ipv6),
                    BTreeMap::new(),
                ),
                server_target(
                    slot_of("sub-c", "diff-sni"),
                    diff_sni_node,
                    Some(PreferredIp::Ipv4),
                    BTreeMap::new(),
                ),
                server_target(
                    slot_of("sub-d", "diff-dns"),
                    diff_dns_profile,
                    Some(PreferredIp::Ipv4),
                    BTreeMap::new(),
                ),
            ],
        );

        let compiled = compile_profile_v2(
            primary_profile,
            &resolved.route_model,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            Some(PreferredIp::Ipv4),
        )
        .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let tag_for_domain = |d: &str| {
            rules
                .iter()
                .find(|r| r["domain"] == json!([d]))
                .and_then(|r| r["outboundTag"].as_str())
                .unwrap()
                .to_owned()
        };
        let t_custom = tag_for_domain("full:custom-same.test");
        let t_managed = tag_for_domain("domain:managed-same.test");
        let t_cred = tag_for_domain("full:diff-cred.test");
        let t_ip = tag_for_domain("full:diff-ip.test");
        let t_sni = tag_for_domain("full:diff-sni.test");
        let t_dns = tag_for_domain("full:diff-dns.test");

        // Full-config match deduplicates across custom + managed rules.
        assert_eq!(t_custom, t_managed);
        // Any difference in credentials, PreferredIp, SNI, or scoped DNS hosts yields a distinct tag.
        let distinct: BTreeSet<&str> = [
            t_custom.as_str(),
            t_cred.as_str(),
            t_ip.as_str(),
            t_sni.as_str(),
            t_dns.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            distinct.len(),
            5,
            "all 5 effective configs must stay separate"
        );

        // Target's scoped dns.hosts never leaks into config["dns"]["hosts"] or overwrites primary.
        assert_eq!(cfg["dns"]["hosts"]["edge.shared.test"], json!("192.0.2.10"));
        assert!(cfg["dns"]["hosts"].get("unrelated-bank.test").is_none());
        assert_eq!(
            cfg[POLICY_HOSTS_KEY][&t_dns]["edge.shared.test"],
            json!(["198.51.100.77"])
        );
        assert!(
            cfg[POLICY_HOSTS_KEY][&t_dns]
                .get("unrelated-bank.test")
                .is_none()
        );

        // profile_endpoints resolves primary to 192.0.2.10 and diff-dns target to 198.51.100.77.
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let dns_idx = outbounds.iter().position(|o| o["tag"] == t_dns).unwrap();
        let primary_ep = compiled
            .endpoints
            .iter()
            .find(|e| e.address_path == "/outbounds/0/settings/address")
            .unwrap();
        let dns_ep = compiled
            .endpoints
            .iter()
            .find(|e| e.address_path == format!("/outbounds/{dns_idx}/settings/address"))
            .unwrap();
        assert_eq!(primary_ep.addresses, vec!["192.0.2.10"]);
        assert_eq!(dns_ep.addresses, vec!["198.51.100.77"]);

        // prepare_config pins by address_path and strips internal policy host/strategy maps.
        let resolved_map: BTreeMap<String, String> = compiled
            .endpoints
            .iter()
            .filter(|e| e.physical)
            .map(|e| {
                let ip = e
                    .addresses
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "192.0.2.99".into());
                (e.address_path.clone(), ip)
            })
            .collect();
        let prepared = prepare_config(
            cfg,
            &resolved_map,
            &BTreeSet::new(),
            false,
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(prepared.get(POLICY_HOSTS_KEY).is_none());
        assert!(prepared.get(POLICY_STRATEGIES_KEY).is_none());
        assert_eq!(
            prepared["outbounds"][0]["settings"]["address"],
            "192.0.2.10"
        );
        assert_eq!(
            prepared["outbounds"][dns_idx]["settings"]["address"],
            "198.51.100.77"
        );
    }

    #[test]
    fn per_target_preferred_ip_sni_static_select_and_isolation_from_global_runtime_and_target_rules()
     {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let vless_with_select = json!({
            "outbounds": [
                {"tag": "auto", "protocol": "blackhole", "settings": {}},
                {"tag": "inner", "protocol": "blackhole", "settings": {}},
                vless_node("chosen", "vless.fixed.test", "00000000-0000-4000-8000-000000000021", Some("keep-sni.test")),
                {"tag": "direct", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "auto", "type": "select", "options": ["inner", "direct"], "selected": "inner"},
                {"name": "inner", "type": "select", "options": ["chosen"], "selected": "chosen"}
            ],
            "dns": {"servers": ["9.9.9.9"]},
            "routing": {
                "rules": [
                    {"type": "field", "domain": ["full:leaked-target-rule.test"], "outboundTag": "direct"}
                ]
            }
        });
        let wg_target = json!({
            "tag": "wg",
            "protocol": "wireguard",
            "sendThrough": "192.0.2.5",
            "settings": {
                "secretKey": key,
                "address": ["10.0.0.2/32"],
                "peers": [{"endpoint": "wg.fixed.test:51820", "publicKey": key}]
            }
        });
        let sq_target = json!({
            "tag": "sq",
            "protocol": "shadowquic",
            "settings": {
                "address": "sq.fixed.test",
                "port": 443,
                "username": "u",
                "password": "p",
                "serverName": "sq-sni.test"
            }
        });
        let routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:vless.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Server { slot: 1 },
                    &["full:wg.test"],
                    &[],
                ),
                custom_rule(
                    2,
                    EffectiveTarget::Server { slot: 2 },
                    &["full:sq.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Proxy),
            None,
        );
        let mut runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(
                    0,
                    vless_with_select,
                    Some(PreferredIp::Ipv6),
                    BTreeMap::new(),
                ),
                server_target(1, wg_target, Some(PreferredIp::Ipv4), BTreeMap::new()),
                server_target(2, sq_target, Some(PreferredIp::Ipv6), BTreeMap::new()),
            ],
        );
        runtime.mux_enabled = true;
        runtime.fragmentation_enabled = true;
        runtime.tls_fingerprint = crate::model::TlsFingerprint::Chrome;

        let primary_profile = json!({
            "outbounds": [vless_node("proxy", "primary.test", "00000000-0000-4000-8000-000000000020", Some("primary.test"))]
        });
        let compiled = compile_profile_v2(
            primary_profile,
            &routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            Some(PreferredIp::Ipv4),
        )
        .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        // Primary got global mux & fragmentation; fixed targets must NOT inherit them.
        assert_eq!(outbounds[0]["mux"]["enabled"], json!(true));
        assert!(
            outbounds[0]
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("elarni-fragment-"))
        );

        let fixed_vless = outbounds
            .iter()
            .find(|o| o["settings"]["address"] == "vless.fixed.test")
            .expect("fixed vless");
        assert_eq!(
            fixed_vless.pointer("/streamSettings/sockopt/domainStrategy"),
            Some(&json!("ForceIPv6"))
        );
        assert_eq!(
            fixed_vless.pointer("/streamSettings/tlsSettings/serverName"),
            Some(&json!("keep-sni.test"))
        );
        assert_eq!(
            fixed_vless.pointer("/streamSettings/tlsSettings/fingerprint"),
            Some(&json!("chrome"))
        );
        assert!(fixed_vless.get("mux").is_none());
        assert!(
            fixed_vless
                .pointer("/streamSettings/sockopt/dialerProxy")
                .is_none()
        );

        // Target profile's own routing rule and DNS server must NOT leak into tunnel config.
        let serialized = String::from_utf8(compiled.config.clone()).unwrap();
        assert!(!serialized.contains("leaked-target-rule.test"));
        assert!(!serialized.contains("9.9.9.9"));

        let fixed_wg = outbounds
            .iter()
            .find(|o| o["protocol"] == "wireguard")
            .expect("fixed wg");
        assert_eq!(fixed_wg["settings"]["domainStrategy"], json!("ForceIPv4"));
        assert_eq!(fixed_wg["settings"]["noKernelTun"], json!(true));
        assert!(fixed_wg.get("sendThrough").is_none());

        // ShadowQUIC must have NO streamSettings; strategy flows via elarniPolicyStrategies into endpoints.
        let fixed_sq = outbounds
            .iter()
            .find(|o| o["protocol"] == "shadowquic")
            .expect("fixed sq");
        assert!(fixed_sq.get("streamSettings").is_none());
        let sq_ep = compiled
            .endpoints
            .iter()
            .find(|e| e.host == "sq.fixed.test")
            .expect("sq endpoint");
        assert_eq!(sq_ep.domain_strategy, "ForceIPv6");
        let resolved: BTreeMap<String, String> = compiled
            .endpoints
            .iter()
            .filter(|e| e.physical)
            .map(|e| (e.address_path.clone(), "2001:db8::1".into()))
            .collect();
        let prepared =
            prepare_config(cfg, &resolved, &BTreeSet::new(), true, &BTreeSet::new()).unwrap();
        assert!(prepared.get(POLICY_STRATEGIES_KEY).is_none());
    }

    #[test]
    fn fixed_target_rejects_chained_nested_dependencies_ambiguous_unsupported_and_budget() {
        let primary = json!({
            "outbounds": [vless_node("proxy", "primary.test", "00000000-0000-4000-8000-000000000001", None)]
        });
        let single_rule = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:a.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
            None,
        );
        let run = |target_server: Value| {
            let rt = policy_runtime(
                DeviceClass::Desktop,
                vec![server_target(0, target_server, None, BTreeMap::new())],
            );
            compile_profile_v2(
                primary.clone(),
                &single_rule,
                1080,
                PacketBackend::XrayTun,
                1500,
                &rt,
                None,
            )
        };

        // 1. Chained targets & nested dependencies -> PolicyTargetChained
        let mut dialer_chain =
            vless_node("a", "a.test", "00000000-0000-4000-8000-000000000010", None);
        dialer_chain["streamSettings"]["sockopt"] = json!({"dialerProxy": "hop"});
        assert_eq!(
            run(dialer_chain).err(),
            Some(CompileError::PolicyTargetChained)
        );

        let mut ech_chain = vless_node("a", "a.test", "00000000-0000-4000-8000-000000000010", None);
        ech_chain["streamSettings"]["tlsSettings"]["echSockopt"] = json!({"dialerProxy": "hop"});
        assert_eq!(
            run(ech_chain).err(),
            Some(CompileError::PolicyTargetChained)
        );

        let xhttp_extra_chain = json!({
            "protocol": "vless",
            "settings": {"address": "up.test", "port": 443, "id": "00000000-0000-4000-8000-000000000010", "encryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {
                    "path": "/x",
                    "extra": {
                        "downloadSettings": {
                            "address": "down.test",
                            "port": 443,
                            "network": "xhttp",
                            "security": "tls",
                            "sockopt": {"dialerProxy": "hop"}
                        }
                    }
                }
            }
        });
        assert_eq!(
            run(xhttp_extra_chain).err(),
            Some(CompileError::PolicyTargetChained)
        );

        let splithttp_chain = json!({
            "protocol": "vless",
            "settings": {"address": "up.test", "port": 443, "id": "00000000-0000-4000-8000-000000000010", "encryption": "none"},
            "streamSettings": {
                "network": "splithttp",
                "security": "tls",
                "splithttpSettings": {
                    "path": "/s",
                    "downloadSettings": {
                        "address": "down.test",
                        "port": 443,
                        "network": "splithttp",
                        "security": "tls",
                        "sockopt": {"dialerProxy": "hop"}
                    }
                }
            }
        });
        assert_eq!(
            run(splithttp_chain).err(),
            Some(CompileError::PolicyTargetChained)
        );

        let dl_ech_chain = json!({
            "protocol": "vless",
            "settings": {"address": "up.test", "port": 443, "id": "00000000-0000-4000-8000-000000000010", "encryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {
                    "path": "/x",
                    "downloadSettings": {
                        "address": "down.test",
                        "port": 443,
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {"echSockopt": {"dialerProxy": "hop"}}
                    }
                }
            }
        });
        assert_eq!(
            run(dl_ech_chain).err(),
            Some(CompileError::PolicyTargetChained)
        );

        let mut legacy_proxy_chain =
            vless_node("a", "a.test", "00000000-0000-4000-8000-000000000010", None);
        legacy_proxy_chain["proxySettings"] = json!({"tag": "hop"});
        assert_eq!(
            run(legacy_proxy_chain).err(),
            Some(CompileError::PolicyTargetChained)
        );

        // Empty dialerProxy ("") is unchained and compiles cleanly.
        let mut empty_dialer =
            vless_node("a", "a.test", "00000000-0000-4000-8000-000000000010", None);
        empty_dialer["streamSettings"]["sockopt"] = json!({"dialerProxy": ""});
        assert!(run(empty_dialer).is_ok());

        // 2. Ambiguous profiles & non-client first outbounds -> PolicyTargetAmbiguous / PolicyGroupCycle
        let balancer_profile = json!({
            "outbounds": [
                vless_node("p1", "p1.test", "00000000-0000-4000-8000-000000000010", None),
                vless_node("p2", "p2.test", "00000000-0000-4000-8000-000000000011", None)
            ],
            "routing": {
                "balancers": [{"tag": "auto", "selector": ["p"]}],
                "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}]
            }
        });
        assert_eq!(
            run(balancer_profile).err(),
            Some(CompileError::PolicyTargetAmbiguous)
        );

        let multi_client_route = json!({
            "outbounds": [
                vless_node("p1", "p1.test", "00000000-0000-4000-8000-000000000010", None),
                vless_node("p2", "p2.test", "00000000-0000-4000-8000-000000000011", None)
            ],
            "routing": {
                "rules": [{"type": "field", "domain": ["full:other.test"], "outboundTag": "p2"}]
            }
        });
        assert_eq!(
            run(multi_client_route).err(),
            Some(CompileError::PolicyTargetAmbiguous)
        );

        let url_test_group = json!({
            "outbounds": [
                {"tag": "auto", "protocol": "blackhole", "settings": {}},
                vless_node("p1", "p1.test", "00000000-0000-4000-8000-000000000010", None)
            ],
            "elarniGroups": [
                {"name": "auto", "type": "url-test", "options": ["p1"], "selected": "p1"}
            ]
        });
        assert_eq!(
            run(url_test_group).err(),
            Some(CompileError::PolicyTargetAmbiguous)
        );

        let select_to_direct = json!({
            "outbounds": [
                {"tag": "auto", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
                vless_node("p1", "p1.test", "00000000-0000-4000-8000-000000000010", None)
            ],
            "elarniGroups": [
                {"name": "auto", "type": "select", "options": ["DIRECT", "p1"], "selected": "DIRECT"}
            ]
        });
        assert_eq!(
            run(select_to_direct).err(),
            Some(CompileError::PolicyTargetAmbiguous)
        );

        let non_client_first =
            json!({"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]});
        assert_eq!(
            run(non_client_first).err(),
            Some(CompileError::PolicyTargetAmbiguous)
        );

        let group_cycle = json!({
            "outbounds": [
                {"tag": "g1", "protocol": "blackhole", "settings": {}},
                {"tag": "g2", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "g1", "type": "select", "options": ["g2"], "selected": "g2"},
                {"name": "g2", "type": "select", "options": ["g1"], "selected": "g1"}
            ]
        });
        assert_eq!(run(group_cycle).err(), Some(CompileError::PolicyGroupCycle));

        // 3. Unsupported protocol & malformed outbound -> distinct typed errors
        let unsupported =
            json!({"protocol": "anytls", "settings": {"address": "a.test", "port": 443}});
        assert_eq!(
            run(unsupported).err(),
            Some(CompileError::PolicyTargetUnsupportedProtocol)
        );
        let hy1 = json!({"protocol": "hysteria", "settings": {"version": 1, "address": "a.test", "port": 443}});
        assert_eq!(
            run(hy1).err(),
            Some(CompileError::PolicyTargetUnsupportedProtocol)
        );
        let missing_client = json!({"outbounds": []});
        assert_eq!(
            run(missing_client).err(),
            Some(CompileError::PolicyTargetMissingClient)
        );
        let malformed = json!({"protocol": "vless", "settings": {"port": 443}});
        assert_eq!(
            run(malformed).err(),
            Some(CompileError::PolicyTargetMalformed)
        );

        // Chained WireGuard proxySettings.tag (without transportLayer) and XHTTP penetrate + download dialerProxy.
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        for proto in ["wireguard", "amneziawg"] {
            let wg_proxy_chain = json!({
                "tag": "wg",
                "protocol": proto,
                "proxySettings": {"tag": "hop"},
                "settings": {
                    "secretKey": wg_key,
                    "address": ["10.0.0.2/32"],
                    "peers": [{"endpoint": "wg.chain.test:51820", "publicKey": wg_key}]
                }
            });
            assert_eq!(
                run(wg_proxy_chain).err(),
                Some(CompileError::PolicyTargetChained),
                "{proto} proxySettings.tag must be rejected as chained"
            );
        }
        for (net, settings_key, wrapped_extra) in [
            ("xhttp", "xhttpSettings", false),
            ("xhttp", "xhttpSettings", true),
            ("splithttp", "splithttpSettings", false),
        ] {
            let dl = json!({
                "address": "down.test",
                "port": 443,
                "network": net,
                "security": "tls",
                "sockopt": {"dialerProxy": "hop"}
            });
            let transport_settings = if wrapped_extra {
                json!({"path": "/x", "extra": {"downloadSettings": dl}})
            } else {
                json!({"path": "/x", "downloadSettings": dl})
            };
            let penetrate_chain = json!({
                "protocol": "vless",
                "settings": {"address": "up.test", "port": 443, "id": "00000000-0000-4000-8000-000000000010", "encryption": "none"},
                "streamSettings": {
                    "network": net,
                    "security": "tls",
                    "sockopt": {"penetrate": true},
                    settings_key: transport_settings
                }
            });
            assert_eq!(
                run(penetrate_chain).err(),
                Some(CompileError::PolicyTargetChained),
                "{net} penetrate=true with downloadSettings.sockopt.dialerProxy must be rejected"
            );
        }

        // 4. Group referencing a missing member server slot -> PolicyReferenceMissing
        let group_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:g.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
            None,
        );
        let mut rt_with_group = policy_runtime(DeviceClass::Desktop, vec![]);
        rt_with_group
            .policy_routing
            .as_mut()
            .unwrap()
            .groups
            .push(PolicyGroupRuntime {
                slot: 0,
                strategy: crate::policy::PolicyGroupStrategy::UrlTest,
                members: vec![0],
                selected: None,
            });
        assert_eq!(
            compile_profile_v2(
                primary.clone(),
                &group_routes,
                1080,
                PacketBackend::XrayTun,
                1500,
                &rt_with_group,
                None,
            )
            .err(),
            Some(CompileError::PolicyReferenceMissing)
        );

        // 5. Missing server slot -> PolicyReferenceMissing
        let empty_rt = policy_runtime(DeviceClass::Desktop, vec![]);
        assert_eq!(
            compile_profile_v2(
                primary.clone(),
                &single_rule,
                1080,
                PacketBackend::XrayTun,
                1500,
                &empty_rt,
                None,
            )
            .err(),
            Some(CompileError::PolicyReferenceMissing)
        );

        // 6. iOS device-class unique policy server budget (max 8) -> PolicyBudgetExceeded
        let mut rules_9 = Vec::new();
        let mut servers_9 = Vec::new();
        for i in 0..9u32 {
            rules_9.push(custom_rule(
                i,
                EffectiveTarget::Server { slot: i },
                &[&format!("full:s{i}.test")],
                &[],
            ));
            servers_9.push(server_target(
                i,
                vless_node(
                    "s",
                    &format!("s{i}.fixed.test"),
                    "00000000-0000-4000-8000-000000000010",
                    None,
                ),
                None,
                BTreeMap::new(),
            ));
        }
        let ios_rt = policy_runtime(DeviceClass::Ios, servers_9);
        assert_eq!(
            compile_profile_v2(
                primary,
                &v2_routes(rules_9, Some(RouteAction::Proxy), None),
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &ios_rt,
                None,
            )
            .err(),
            Some(CompileError::PolicyBudgetExceeded {
                dimension: BudgetDimension::AdditionalUniquePolicyServers,
                actual: Some(9),
                allowed: 8,
            })
        );
    }

    #[test]
    fn http_fixed_target_drops_udp_and_unavailable_target_blocks_explicitly() {
        let primary = json!({
            "outbounds": [vless_node("proxy", "primary.test", "00000000-0000-4000-8000-000000000001", None)]
        });
        let http_target = json!({
            "tag": "corp-http",
            "protocol": "http",
            "settings": {
                "servers": [{"address": "http-proxy.fixed.test", "port": 8080}]
            }
        });
        let mut routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["domain:corp-http.test"],
                    &["203.0.113.0/24"],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Unavailable {
                        reason: UnavailableReason::Missing,
                    },
                    &["full:deleted-server.test"],
                    &["198.51.100.0/24"],
                ),
            ],
            Some(RouteAction::Direct),
            Some(RouteDomainStrategy::IpIfNonMatch),
        );
        let rt = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, http_target, None, BTreeMap::new())],
        );
        // F6 (PR 21): plain UDP-only DNS with a TCP-only HTTP target is refused with PolicyDnsConflict.
        assert!(matches!(
            compile_profile_v2(
                primary.clone(),
                &routes,
                1080,
                PacketBackend::XrayTun,
                1500,
                &rt,
                None,
            ),
            Err(CompileError::PolicyDnsConflict(_))
        ));
        routes.dns_servers = vec!["https://1.1.1.1/dns-query".into()];
        let compiled = compile_profile_v2(
            primary,
            &routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt,
            None,
        )
        .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let policy_block = outbounds
            .iter()
            .find(|o| o["tag"] == "elarni-policy-block")
            .expect("explicit policy block outbound");
        assert_eq!(policy_block["protocol"], "blackhole");

        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let pos = |tag: &str| {
            rules
                .iter()
                .position(|r| r["ruleTag"] == tag)
                .unwrap_or_else(|| panic!("missing {tag} in {rules:?}"))
        };
        let d_tcp = pos("elarni-policy-fixed-rule-0-domain-tcp");
        let d_udp = pos("elarni-policy-fixed-rule-0-domain-udp-drop");
        let ip_tcp = pos("elarni-policy-fixed-rule-0-ip-tcp");
        let ip_udp = pos("elarni-policy-fixed-rule-0-ip-udp-drop");
        let u_dom = pos("elarni-policy-unavailable-rule-1-domain");
        let u_ip = pos("elarni-policy-unavailable-rule-1-ip");

        // Adjacent TCP then UDP-drop arms for both domain and IP.
        assert_eq!(d_udp, d_tcp + 1);
        assert_eq!(ip_tcp, d_udp + 1);
        assert_eq!(ip_udp, ip_tcp + 1);
        assert_eq!(u_dom, ip_udp + 1);
        assert_eq!(u_ip, u_dom + 1);

        let http_tag = rules[d_tcp]["outboundTag"].as_str().unwrap();
        assert!(http_tag.starts_with("elarni-policy-fixed-"));
        assert_eq!(rules[d_tcp]["network"], "tcp");
        assert_eq!(rules[d_udp]["network"], "udp");
        assert_eq!(rules[d_udp]["outboundTag"], "elarni-policy-block");
        assert_eq!(rules[ip_tcp]["network"], "tcp");
        assert_eq!(rules[ip_tcp]["outboundTag"], http_tag);
        assert_eq!(rules[ip_udp]["network"], "udp");
        assert_eq!(rules[ip_udp]["outboundTag"], "elarni-policy-block");
        // Unavailable target compiles to explicit policy block (never Default Proxy or Direct).
        assert_eq!(rules[u_dom]["outboundTag"], "elarni-policy-block");
        assert_eq!(rules[u_ip]["outboundTag"], "elarni-policy-block");
    }

    #[test]
    fn provider_profile_with_match_rule_keeps_provider_on_default_proxy_below_local_policy_rules() {
        for provider_match_target in ["proxy", "direct"] {
            let provider = json!({
                "outbounds": [
                    vless_node("proxy", "provider.test", "00000000-0000-4000-8000-000000000001", None),
                    {"tag": "direct", "protocol": "freedom", "settings": {}}
                ],
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        {
                            "type": "field",
                            "domain": ["full:provider-direct.test"],
                            "outboundTag": "direct",
                            "ruleTag": "elarni-policy-spoofed"
                        },
                        {
                            "type": "field",
                            "network": "tcp,udp",
                            "outboundTag": provider_match_target
                        }
                    ]
                }
            });
            let fixed = vless_node(
                "other",
                "fixed.other-sub.test",
                "00000000-0000-4000-8000-000000000033",
                None,
            );
            let routes = v2_routes(
                vec![
                    custom_rule(
                        0,
                        EffectiveTarget::Server { slot: 0 },
                        &["full:fixed-domain.test"],
                        &["203.0.113.0/24"],
                    ),
                    EffectiveRuleV2 {
                        id: "managed:list-1".into(),
                        target: EffectiveTarget::Server { slot: 0 },
                        domains: vec!["domain:managed-fixed.test".into()],
                        ips: vec![],
                        origin: EffectiveRouteOrigin::Managed {
                            source_id: "list-1".into(),
                            index: 1,
                        },
                    },
                ],
                None,
                None,
            );
            let rt = policy_runtime(
                DeviceClass::Desktop,
                vec![server_target(0, fixed, None, BTreeMap::new())],
            );
            let compiled = compile_profile_v2(
                provider,
                &routes,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt,
                None,
            )
            .unwrap();
            let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
            let rules = cfg["routing"]["rules"].as_array().unwrap();

            let idx_fixed_dom = rules
                .iter()
                .position(|r| r["ruleTag"] == "elarni-policy-fixed-rule-0-domain")
                .unwrap();
            let idx_fixed_ip = rules
                .iter()
                .position(|r| r["ruleTag"] == "elarni-policy-fixed-rule-0-ip")
                .unwrap();
            let idx_managed = rules
                .iter()
                .position(|r| r["ruleTag"] == "elarni-policy-fixed-rule-1-domain")
                .unwrap();
            let idx_overlay_fb = rules
                .iter()
                .position(|r| {
                    r.get("fallback") == Some(&json!(true)) && r["outboundTag"] == "elarni-proxy"
                })
                .expect("overlay loopback fallback barrier");
            let idx_provider_direct = rules
                .iter()
                .position(|r| r["domain"] == json!(["full:provider-direct.test"]))
                .unwrap();
            let idx_provider_match = rules
                .iter()
                .position(|r| {
                    r["network"] == "tcp,udp"
                        && r["outboundTag"] == provider_match_target
                        && r.get("inboundTag").is_none()
                        && r.get("fallback").is_none()
                })
                .expect("provider MATCH rule preserved");
            // PR 21: primary remote DNS stays pinned to proxy even when provider MATCH is direct.
            assert!(rules.iter().any(|r| {
                r["inboundTag"] == json!(["elarni-dns-client"])
                    && r["outboundTag"] == "proxy"
                    && r["ip"] == json!(["1.1.1.1"])
            }));

            // Local policy rules + loopback barrier strictly precede all provider rules & MATCH.
            assert!(idx_fixed_dom < idx_fixed_ip);
            assert!(idx_fixed_ip < idx_managed);
            assert!(idx_managed < idx_overlay_fb);
            assert!(idx_overlay_fb < idx_provider_direct);
            assert!(idx_provider_direct < idx_provider_match);

            // Overlay rules bind strictly to ingress; spoofed provider ruleTag is renamed.
            assert_eq!(rules[idx_fixed_dom]["inboundTag"], json!(["elarni-socks"]));
            assert_eq!(rules[idx_overlay_fb]["inboundTag"], json!(["elarni-socks"]));
            assert_eq!(
                rules[idx_provider_direct]["ruleTag"],
                json!("provider-elarni-policy-spoofed")
            );
            // Provider rules stay on provider outbounds only (never rewritten to PolicyFixed).
            assert_eq!(rules[idx_provider_direct]["outboundTag"], "direct");
            assert_eq!(
                rules[idx_provider_match]["outboundTag"],
                provider_match_target
            );
        }
    }

    #[test]
    fn recovery_excludes_same_routes_false_candidates_under_active_policy_and_preserves_blocks_on_same_routes_true()
     {
        let primary = json!({
            "outbounds": [vless_node("proxy", "primary.rec.test", "00000000-0000-4000-8000-000000000001", None)]
        });
        let http_target = json!({
            "tag": "corp-http",
            "protocol": "http",
            "settings": {"servers": [{"address": "http.rec.test", "port": 8080}]}
        });
        let mut routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["domain:corp-http.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Unavailable {
                        reason: UnavailableReason::Missing,
                    },
                    &["full:deleted.rec.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Proxy),
            Some(RouteDomainStrategy::IpIfNonMatch),
        );
        routes.dns_servers = vec!["https://1.1.1.1/dns-query".into()];
        let direct_fallback_v1: RouteModel = serde_json::from_value(json!({
            "rules": [{"action": "proxy", "domains": ["domain:site.rec.test"], "ips": []}],
            "dnsServers": ["1.1.1.1"],
            "fallbackAction": "direct"
        }))
        .unwrap();
        let cand_diff_routes = crate::model::FailoverCandidate {
            server: json!({"outbounds": [vless_node("b1", "b1.rec.test", "00000000-0000-4000-8000-000000000002", None)]}),
            routes: Some(direct_fallback_v1),
            routes_v2: None,
            same_routes: false,
            preferred_ip: None,
            same_geofiles: true,
        };
        let cand_same_routes = crate::model::FailoverCandidate {
            server: json!({"outbounds": [vless_node("b2", "b2.rec.test", "00000000-0000-4000-8000-000000000003", None)]}),
            routes: None,
            routes_v2: None,
            same_routes: true,
            preferred_ip: None,
            same_geofiles: true,
        };
        let mut runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(
                0,
                http_target,
                None,
                BTreeMap::from([("http.rec.test".into(), vec!["198.51.100.80".into()])]),
            )],
        );
        runtime.failover_candidates = vec![cand_diff_routes, cand_same_routes];

        let compiled = compile_profile_v2(
            primary,
            &routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        // Fixed-only primary (no policy groups): `sameRoutes: false` distinct backup profile
        // composes into its own rule set, while `sameRoutes: true` shares the tunnel's mandatory
        // HTTP-UDP-drop and unavailable rules.
        assert!(compiled.left_out.is_empty(), "{:?}", compiled.left_out);
        let failover = compiled
            .failover
            .as_ref()
            .expect("failover with both candidates");
        assert_eq!(failover.members.len(), 3);
        assert_eq!(failover.members[1].candidate, Some(0));
        assert_eq!(failover.members[1].set.as_deref(), Some("elarni-rules-1"));
        assert_eq!(failover.members[2].candidate, Some(1));
        assert_eq!(failover.members[2].set, None);
        let manifest = compiled.policy_manifest.as_ref().expect("manifest emitted");
        assert_eq!(manifest.required_rule_sets, vec!["elarni-rules-1"]);
        manifest
            .validate_against_config(&compiled.config)
            .expect("valid manifest with composed rule set");
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        assert_eq!(cfg["elarniRuleSets"]["sets"].as_array().unwrap().len(), 1);
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-fixed-rule-0-domain-udp-drop"
                && r["outboundTag"] == "elarni-policy-block"
        }));
        assert!(rules.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-unavailable-rule-1-domain"
                && r["outboundTag"] == "elarni-policy-block"
        }));
    }

    #[test]
    fn scoped_dns_aliases_and_blocked_answers_never_fall_back_to_primary_hosts() {
        let primary = json!({
            "outbounds": [vless_node("proxy", "fixed.test", "00000000-0000-4000-8000-000000000001", None)],
            "dns": {
                "hosts": {
                    "fixed.test": "192.0.2.3",
                    "alias.test": "192.0.2.42"
                }
            }
        });
        let base_fixed = vless_node(
            "fixed",
            "fixed.test",
            "00000000-0000-4000-8000-000000000002",
            None,
        );
        let alias_target = json!({
            "outbounds": [base_fixed.clone()],
            "dns": {"hosts": {"fixed.test": "alias.test"}}
        });
        let rcode_blocked_target = json!({
            "outbounds": [base_fixed.clone()],
            "dns": {"hosts": {"fixed.test": "#3"}}
        });
        let empty_blocked_target = json!({
            "outbounds": [base_fixed.clone()],
            "dns": {"hosts": {"fixed.test": []}}
        });
        let routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:a.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Server { slot: 1 },
                    &["full:b.test"],
                    &[],
                ),
                custom_rule(
                    2,
                    EffectiveTarget::Server { slot: 2 },
                    &["full:c.test"],
                    &[],
                ),
                custom_rule(
                    3,
                    EffectiveTarget::Server { slot: 3 },
                    &["full:d.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Proxy),
            None,
        );
        let runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, alias_target, None, BTreeMap::new()),
                server_target(1, rcode_blocked_target, None, BTreeMap::new()),
                server_target(2, empty_blocked_target, None, BTreeMap::new()),
                server_target(3, base_fixed, None, BTreeMap::new()),
            ],
        );

        let compiled = compile_profile_v2(
            primary,
            &routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let tag_for = |domain: &str| {
            rules
                .iter()
                .find(|r| r["domain"] == json!([domain]))
                .and_then(|r| r["outboundTag"].as_str())
                .unwrap()
                .to_owned()
        };
        let t_alias = tag_for("full:a.test");
        let t_rcode = tag_for("full:b.test");
        let t_empty = tag_for("full:c.test");
        let t_inherit = tag_for("full:d.test");
        // All 4 DNS views differ and must remain distinct PolicyFixed tags.
        let unique: BTreeSet<&str> = [
            t_alias.as_str(),
            t_rcode.as_str(),
            t_empty.as_str(),
            t_inherit.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(unique.len(), 4);

        let addrs_of = |tag: &str| {
            let idx = outbounds.iter().position(|o| o["tag"] == tag).unwrap();
            let path = format!("/outbounds/{idx}/settings/address");
            compiled
                .endpoints
                .iter()
                .find(|e| e.address_path == path)
                .unwrap()
                .addresses
                .clone()
        };
        // Primary keeps 192.0.2.3; alias resolves via alias.test -> 192.0.2.42; #3 and [] stay empty.
        assert_eq!(addrs_of("proxy"), vec!["192.0.2.3"]);
        assert_eq!(addrs_of(&t_alias), vec!["192.0.2.42"]);
        assert!(
            addrs_of(&t_rcode).is_empty(),
            "blocked #3 must not inherit primary host"
        );
        assert!(
            addrs_of(&t_empty).is_empty(),
            "blocked [] must not inherit primary host"
        );
        assert_eq!(addrs_of(&t_inherit), vec!["192.0.2.3"]);
        assert_eq!(cfg["dns"]["hosts"]["fixed.test"], json!("192.0.2.3"));
        assert_eq!(
            cfg[POLICY_HOSTS_KEY][&t_alias]["fixed.test"],
            json!(["192.0.2.42"])
        );
        assert_eq!(cfg[POLICY_HOSTS_KEY][&t_rcode]["fixed.test"], json!([]));
        assert_eq!(cfg[POLICY_HOSTS_KEY][&t_empty]["fixed.test"], json!([]));

        // Also at the 64 names a lookup follows, with the blocked one twice in the list.
        for unused in [62, 63] {
            let mut listed = vec!["alias.test".to_owned()];
            listed.extend((0..unused).map(|index| format!("unused{index}.test")));
            listed.push("alias.test".to_owned());
            let server = |tag, last| {
                vless_node(
                    tag,
                    "a1.test",
                    &format!("00000000-0000-4000-8000-00000000000{last}"),
                    None,
                )
            };
            let compiled = compile_profile_v2(
                json!({
                    "outbounds": [server("proxy", 1)],
                    "dns": {"hosts": {"a1.test": listed, "alias.test": "192.0.2.3"}}
                }),
                &v2_routes(
                    vec![custom_rule(
                        0,
                        EffectiveTarget::Server { slot: 0 },
                        &["full:a.test"],
                        &[],
                    )],
                    Some(RouteAction::Proxy),
                    None,
                ),
                1080,
                PacketBackend::XrayTun,
                1500,
                &policy_runtime(
                    DeviceClass::Desktop,
                    vec![server_target(
                        0,
                        json!({
                            "outbounds": [server("fixed", 2)],
                            "dns": {"hosts": {"alias.test": "#3"}}
                        }),
                        None,
                        BTreeMap::new(),
                    )],
                ),
                None,
            )
            .unwrap();
            let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
            let scoped = cfg[POLICY_HOSTS_KEY].as_object();
            let (tag, hosts) = scoped.and_then(|hosts| hosts.iter().next()).unwrap();
            assert_eq!(*hosts, json!({"a1.test": []}), "{unused} unused names");
            let fixed = compiled.endpoints.iter().find(|e| e.outbound_tag == *tag);
            assert!(fixed.unwrap().addresses.is_empty());
        }
    }

    #[test]
    fn ios_device_class_enforces_768kib_input_budget_and_24_additional_endpoint_cap_with_recovery()
    {
        let primary = json!({
            "outbounds": [vless_node("proxy", "primary.ios.test", "00000000-0000-4000-8000-000000000001", None)]
        });
        // (a) 800,000-byte target transport path exceeds iOS 768 KiB combined input budget before expansion.
        let huge_path = format!("/{}", "a".repeat(800_000));
        let oversized_target = json!({
            "protocol": "vless",
            "settings": {"address": "huge.ios.test", "port": 443, "id": "00000000-0000-4000-8000-000000000002", "encryption": "none"},
            "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": huge_path}}
        });
        let single_rule = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:huge.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
            None,
        );
        let huge_rt = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, oversized_target, None, BTreeMap::new())],
        );
        assert!(matches!(
            compile_profile_v2(
                primary.clone(),
                &single_rule,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &huge_rt,
                None,
            )
            .err(),
            Some(CompileError::PolicyBudgetExceeded {
                dimension: BudgetDimension::InputBytes,
                allowed: 786_432,
                ..
            })
        ));

        // (b) 24-peer fixed WireGuard target + 1 sameRoutes Recovery candidate must NOT exceed 24
        // additional physical endpoints on iOS (candidate excluded in failoverLeftOut with "budget").
        let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let make_wg_peers = |count: usize| -> Value {
            let peers: Vec<Value> = (0..count)
                .map(|i| {
                    json!({
                        "endpoint": format!("peer{i}.wg.ios.test:51820"),
                        "publicKey": wg_key
                    })
                })
                .collect();
            json!({
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": wg_key,
                    "address": ["10.0.0.2/32"],
                    "peers": peers
                }
            })
        };
        let make_cand = |idx: usize| crate::model::FailoverCandidate {
            server: json!({"outbounds": [vless_node(
                "cand",
                &format!("cand{idx}.ios.test"),
                "00000000-0000-4000-8000-000000000099",
                None
            )]}),
            routes: None,
            routes_v2: None,
            same_routes: true,
            preferred_ip: None,
            same_geofiles: true,
        };
        let wg_rule = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:wg.ios.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
            None,
        );
        let mut rt_24 = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, make_wg_peers(24), None, BTreeMap::new())],
        );
        rt_24.failover_candidates = vec![make_cand(0)];
        let compiled_24 = compile_profile_v2(
            primary.clone(),
            &wg_rule,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_24,
            None,
        )
        .unwrap();
        assert_eq!(compiled_24.left_out.len(), 1);
        assert_eq!(compiled_24.left_out[0].candidate, 0);
        assert_eq!(compiled_24.left_out[0].reason, "budget");
        // Total physical endpoints = 1 primary + 24 additional = 25 (additional == 24 <= 24).
        let additional_24 = compiled_24
            .endpoints
            .iter()
            .filter(|e| e.physical && !e.address_path.starts_with("/outbounds/0/"))
            .count();
        assert_eq!(additional_24, 24);

        // With 23 WireGuard peers + 2 candidates: candidate 0 fits (24), candidate 1 is excluded ("budget").
        let mut rt_23 = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, make_wg_peers(23), None, BTreeMap::new())],
        );
        rt_23.failover_candidates = vec![make_cand(0), make_cand(1)];
        let compiled_23 = compile_profile_v2(
            primary,
            &wg_rule,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_23,
            None,
        )
        .unwrap();
        assert_eq!(compiled_23.left_out.len(), 1);
        assert_eq!(compiled_23.left_out[0].candidate, 1);
        assert_eq!(compiled_23.left_out[0].reason, "budget");
        let additional_23 = compiled_23
            .endpoints
            .iter()
            .filter(|e| e.physical && !e.address_path.starts_with("/outbounds/0/"))
            .count();
        assert_eq!(additional_23, 24);
    }

    #[test]
    fn ios_optional_recovery_candidates_stage_input_budget_transactionally_without_failing_compile()
    {
        let primary = json!({"outbounds": [vless_node(
            "primary",
            "primary.tx.test",
            "00000000-0000-4000-8000-000000000001",
            None,
        )]});
        let fixed_srv = vless_node(
            "fixed",
            "fixed.tx.test",
            "00000000-0000-4000-8000-000000000002",
            None,
        );
        let routes_v2 = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:fixed.tx.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
            None,
        );

        let make_ws_cand =
            |idx: u8, path_len: usize, same_routes: bool| -> crate::model::FailoverCandidate {
                let mut srv = vless_node(
                    &format!("cand-{idx}"),
                    &format!("cand-{idx}.tx.test"),
                    &format!("00000000-0000-4000-8000-0000000000{idx:02x}"),
                    None,
                );
                srv["streamSettings"] = json!({
                    "network": "ws",
                    "security": "tls",
                    "wsSettings": {"path": format!("/{}", "a".repeat(path_len))}
                });
                crate::model::FailoverCandidate {
                    server: json!({"outbounds": [srv]}),
                    routes: None,
                    routes_v2: None,
                    same_routes,
                    preferred_ip: None,
                    same_geofiles: true,
                }
            };

        // 1) 800,000-byte optional candidate followed by a valid small candidate:
        // candidate 0 is excluded ("budget"), candidate 1 is admitted, compile succeeds.
        let mut rt_oversized = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, fixed_srv.clone(), None, BTreeMap::new())],
        );
        rt_oversized.failover_candidates =
            vec![make_ws_cand(10, 800_000, true), make_ws_cand(11, 16, true)];
        let compiled_1 = compile_profile_v2(
            primary.clone(),
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_oversized,
            None,
        )
        .expect("oversized optional candidate must be excluded, not fail compile");
        assert_eq!(compiled_1.left_out.len(), 1);
        assert_eq!(compiled_1.left_out[0].candidate, 0);
        assert_eq!(compiled_1.left_out[0].reason, "budget");
        let failover_1 = compiled_1.failover.as_ref().expect("failover");
        assert_eq!(failover_1.members.len(), 2);
        assert_eq!(failover_1.members[1].candidate, Some(1));

        // 2) Same with an 800,000-byte `sameRoutes: false` candidate followed by a valid candidate.
        let mut rt_other_routes = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, fixed_srv.clone(), None, BTreeMap::new())],
        );
        rt_other_routes.failover_candidates =
            vec![make_ws_cand(12, 800_000, false), make_ws_cand(13, 16, true)];
        let compiled_2 = compile_profile_v2(
            primary.clone(),
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_other_routes,
            None,
        )
        .expect("oversized sameRoutes=false candidate must be excluded, not fail compile");
        assert_eq!(compiled_2.left_out.len(), 1);
        assert_eq!(compiled_2.left_out[0].candidate, 0);
        assert_eq!(compiled_2.left_out[0].reason, "budget");
        let failover_2 = compiled_2.failover.as_ref().expect("failover");
        assert_eq!(failover_2.members.len(), 2);
        assert_eq!(failover_2.members[1].candidate, Some(1));

        // 3) Two 400,000-byte candidates followed by a small candidate:
        // candidate 0 is admitted (~400 KiB), candidate 1 is excluded ("budget"), candidate 2 is admitted.
        let mut rt_cumulative = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, fixed_srv.clone(), None, BTreeMap::new())],
        );
        rt_cumulative.failover_candidates = vec![
            make_ws_cand(20, 400_000, true),
            make_ws_cand(21, 400_000, true),
            make_ws_cand(22, 16, true),
        ];
        let compiled_3 = compile_profile_v2(
            primary.clone(),
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_cumulative,
            None,
        )
        .expect("cumulative optional budget overflow must exclude only offending candidate");
        assert_eq!(compiled_3.left_out.len(), 1);
        assert_eq!(compiled_3.left_out[0].candidate, 1);
        assert_eq!(compiled_3.left_out[0].reason, "budget");
        let failover_3 = compiled_3.failover.as_ref().expect("failover");
        assert_eq!(failover_3.members.len(), 3);
        assert_eq!(failover_3.members[1].candidate, Some(0));
        assert_eq!(failover_3.members[2].candidate, Some(2));

        // 4) A 400,000-byte rejected candidate (introducing an undeclared policy group -> "policy")
        // must NOT commit its input bytes, leaving room for a subsequent 400,000-byte valid candidate.
        let mut rt_rollback = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, fixed_srv, None, BTreeMap::new())],
        );
        let mut rejected_cand = make_ws_cand(30, 400_000, false);
        rejected_cand.routes_v2 = Some(v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:undeclared-group.tx.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
            None,
        ));
        rt_rollback.failover_candidates = vec![rejected_cand, make_ws_cand(31, 400_000, true)];
        let compiled_4 = compile_profile_v2(
            primary,
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_rollback,
            None,
        )
        .expect("rejected candidate must not consume optional input budget");
        assert_eq!(compiled_4.left_out.len(), 1);
        assert_eq!(compiled_4.left_out[0].candidate, 0);
        assert_eq!(compiled_4.left_out[0].reason, "policy");
        let failover_4 = compiled_4.failover.as_ref().expect("failover");
        assert_eq!(failover_4.members.len(), 2);
        assert_eq!(failover_4.members[1].candidate, Some(1));

        // 5) Mixed `failoverServers` + `failoverCandidates` under `tlsFingerprint: "firefox"`:
        // two ~350 KiB `failoverServers` differing only in initial TLS fingerprint collapse to one
        // effective Recovery member (~350 KiB committed, 0 bytes charged for the discarded
        // duplicate), leaving room inside iOS's 768 KiB input budget for a ~350 KiB candidate.
        let make_fp_backup = |tag: &str, fp: Option<&str>| -> Value {
            let mut tls = json!({"serverName": "collapsed-backup.tx.test"});
            if let Some(fp) = fp {
                tls["fingerprint"] = json!(fp);
            }
            json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "address": "collapsed-backup.tx.test",
                    "port": 443,
                    "id": "00000000-0000-4000-8000-000000000055",
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": tls,
                    "wsSettings": {"path": format!("/{}", "b".repeat(350_000))}
                }
            })
        };
        let mut rt_mixed = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(
                0,
                vless_node(
                    "fixed",
                    "fixed.tx.test",
                    "00000000-0000-4000-8000-000000000002",
                    None,
                ),
                None,
                BTreeMap::new(),
            )],
        );
        rt_mixed.tls_fingerprint = serde_json::from_value(json!("firefox")).unwrap();
        rt_mixed.failover_servers = vec![
            crate::model::FailoverServer(make_fp_backup("fs-a", None)),
            crate::model::FailoverServer(make_fp_backup("fs-b", Some("chrome"))),
        ];
        rt_mixed.failover_candidates = vec![make_ws_cand(40, 350_000, true)];
        let compiled_5 = compile_profile_v2(
            json!({"outbounds": [vless_node(
                "primary",
                "primary.tx.test",
                "00000000-0000-4000-8000-000000000001",
                None,
            )]}),
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_mixed,
            None,
        )
        .expect("collapsed duplicate failoverServer must not starve subsequent failoverCandidate");
        assert!(
            compiled_5.left_out.is_empty(),
            "350 KiB candidate must fit once collapsed duplicate backup is not double-charged: {:?}",
            compiled_5.left_out
        );
        let failover_5 = compiled_5.failover.as_ref().expect("mixed failover");
        assert_eq!(
            failover_5.members.len(),
            3,
            "expected primary + 1 deduplicated failoverServer + 1 failoverCandidate: {:?}",
            failover_5.members
        );
        assert_eq!(failover_5.members[1].server, Some(0));
        assert_eq!(failover_5.members[2].candidate, Some(0));

        // 6) Stale-identity check: a cumulative-budget-rejected `failoverServer` wrapped in large
        // provider metadata must NOT pollute `known`, so a smaller `failoverCandidate` representing
        // the exact same server is admitted instead of rejected as `sameServer`.
        let small_same_srv = vless_node(
            "same-target",
            "same-target.tx.test",
            "00000000-0000-4000-8000-000000000066",
            None,
        );
        let bloated_same_profile = json!({
            "meta": {"note": "x".repeat(450_000)},
            "outbounds": [small_same_srv.clone()]
        });
        let mut rt_stale = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(
                0,
                vless_node(
                    "fixed",
                    "fixed.tx.test",
                    "00000000-0000-4000-8000-000000000002",
                    None,
                ),
                None,
                BTreeMap::new(),
            )],
        );
        rt_stale.failover_servers = vec![
            crate::model::FailoverServer(make_fp_backup("fs-large-first", None)),
            crate::model::FailoverServer(bloated_same_profile),
        ];
        rt_stale.failover_candidates = vec![crate::model::FailoverCandidate {
            server: json!({"outbounds": [small_same_srv]}),
            routes: None,
            routes_v2: None,
            same_routes: true,
            preferred_ip: None,
            same_geofiles: true,
        }];
        let compiled_6 = compile_profile_v2(
            json!({"outbounds": [vless_node(
                "primary",
                "primary.tx.test",
                "00000000-0000-4000-8000-000000000001",
                None,
            )]}),
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_stale,
            None,
        )
        .expect("budget-rejected failoverServer must not block smaller candidate of same server");
        assert!(
            compiled_6.left_out.is_empty(),
            "smaller candidate must not be rejected as sameServer: {:?}",
            compiled_6.left_out
        );
        let failover_6 = compiled_6.failover.as_ref().expect("stale failover");
        assert_eq!(failover_6.members.len(), 3);
        assert_eq!(failover_6.members[1].server, Some(0));
        assert_eq!(failover_6.members[2].candidate, Some(0));

        // 7) Member-limit check: cumulative-budget-rejected `failoverServers` must NOT count toward
        // the 8-member limit, so a 9th affordable `failoverServer` is still considered and admitted.
        let mut rt_ninth = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(
                0,
                vless_node(
                    "fixed",
                    "fixed.tx.test",
                    "00000000-0000-4000-8000-000000000002",
                    None,
                ),
                None,
                BTreeMap::new(),
            )],
        );
        let mut servers = Vec::new();
        // Server 0 takes ~400 KiB (admitted); servers 1..=7 each take ~400 KiB (exceed cumulative
        // 768 KiB budget and are rejected); server 8 is small and affordable (must be admitted!).
        for idx in 0u8..8 {
            let mut srv = vless_node(
                &format!("fs-{idx}"),
                &format!("fs-{idx}.tx.test"),
                &format!("00000000-0000-4000-8000-0000000000a{idx}"),
                None,
            );
            srv["streamSettings"] = json!({
                "network": "ws",
                "security": "tls",
                "wsSettings": {"path": format!("/{}", "c".repeat(400_000))}
            });
            servers.push(crate::model::FailoverServer(srv));
        }
        servers.push(crate::model::FailoverServer(vless_node(
            "fs-ninth",
            "fs-ninth.tx.test",
            "00000000-0000-4000-8000-0000000000a9",
            None,
        )));
        rt_ninth.failover_servers = servers;
        let compiled_7 = compile_profile_v2(
            json!({"outbounds": [vless_node(
                "primary",
                "primary.tx.test",
                "00000000-0000-4000-8000-000000000001",
                None,
            )]}),
            &routes_v2,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_ninth,
            None,
        )
        .expect("9th affordable failoverServer must be admitted after over-budget servers");
        let failover_7 = compiled_7.failover.as_ref().expect("ninth failover");
        assert_eq!(
            failover_7.members.len(),
            3,
            "expected primary + server 0 + affordable 9th server 8: {:?}",
            failover_7.members
        );
        assert_eq!(failover_7.members[1].server, Some(0));
        assert_eq!(failover_7.members[2].server, Some(8));
    }
}

mod policy_group_manifest_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};

    use crate::catalog::sha256_hex;
    use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, FailoverCandidate,
        FailoverServer, PacketBackend, PolicyGroupRuntime, PolicyRoutingRuntime,
        PolicyServerTarget, PreferredIp, ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy,
        RouteModel, RouteModelV2, RuntimeOptions,
    };
    use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};
    use crate::policy_budget::BudgetDimension;
    use crate::policy_manifest::{
        PolicyBudgetReport, PolicyGroupManifest, PolicyManifest, PolicyMemberManifest,
        PolicyOwnerManifest, PolicyRuleManifest,
    };
    use crate::profile::{
        compile_profile, compile_profile_v2, compile_profile_v2_with_retained, prepare_config,
    };

    fn vless(tag: &str, host: &str, uuid: &str) -> Value {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": uuid, "encryption": "none"},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    }

    fn http_proxy(tag: &str, host: &str, port: u16) -> Value {
        json!({
            "tag": tag,
            "protocol": "http",
            "settings": {"servers": [{"address": host, "port": port}]}
        })
    }

    fn rule(
        index: u32,
        target: EffectiveTarget,
        domains: &[&str],
        ips: &[&str],
    ) -> EffectiveRuleV2 {
        EffectiveRuleV2 {
            id: format!("r-{index}"),
            target,
            domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            ips: ips.iter().map(|s| (*s).to_owned()).collect(),
            origin: EffectiveRouteOrigin::Custom { index },
        }
    }

    fn routes(rules: Vec<EffectiveRuleV2>, fallback: Option<RouteAction>) -> RouteModelV2 {
        RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules,
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: fallback,
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        }
    }

    fn srv(slot: u32, server: Value) -> PolicyServerTarget {
        PolicyServerTarget {
            slot,
            server,
            preferred_ip: None,
            dns_hosts: BTreeMap::new(),
        }
    }

    fn rt(
        budget_class: DeviceClass,
        revision: Option<u64>,
        servers: Vec<PolicyServerTarget>,
        groups: Vec<PolicyGroupRuntime>,
    ) -> RuntimeOptions {
        RuntimeOptions {
            policy_routing: Some(PolicyRoutingRuntime {
                version: ROUTING_POLICY_VERSION,
                revision,
                budget_class,
                servers,
                groups,
            }),
            ..RuntimeOptions::default()
        }
    }

    #[test]
    fn shared_member_across_groups_f1_separation_f4_reconcile_and_fixture_comparison() {
        let primary_node = vless(
            "proxy",
            "primary.shared.test",
            "00000000-0000-4000-8000-000000000001",
        );
        let backup_node = vless(
            "backup",
            "backup.shared.test",
            "00000000-0000-4000-8000-000000000002",
        );
        let extra_node = vless(
            "extra",
            "extra.shared.test",
            "00000000-0000-4000-8000-000000000003",
        );
        let primary = json!({"outbounds": [primary_node.clone()]});

        // Server 0 == primary_node (shared by fixed rule 0, group 0 member 0, AND group 1 member 1!)
        // Server 1 == extra_node (group 0 member 1)
        // Server 2 == backup_node (group 1 member 0, also a Recovery failover_server!)
        let v2 = routes(
            vec![
                rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:fixed.test"],
                    &[],
                ),
                rule(
                    1,
                    EffectiveTarget::Group { slot: 0 },
                    &["geosite:youtube"],
                    &["198.51.100.0/24"],
                ),
                rule(
                    2,
                    EffectiveTarget::Group { slot: 1 },
                    &["full:office.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Proxy),
        );
        let mut runtime = rt(
            DeviceClass::Desktop,
            Some(42),
            vec![
                srv(0, primary_node.clone()),
                srv(1, extra_node.clone()),
                srv(2, backup_node.clone()),
            ],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![0, 1],
                    selected: None,
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![2, 0],
                    selected: Some(1),
                },
            ],
        );
        runtime.failover_servers = vec![FailoverServer(backup_node)];

        let first = compile_profile_v2_with_retained(
            primary.clone(),
            &v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
            &[],
        )
        .expect("compile shared group fixture");
        let cfg: Value = serde_json::from_slice(&first.profile.config).unwrap();
        let manifest = first.profile.policy_manifest.as_ref().expect("manifest");
        let budget = first.profile.budget.expect("budget");

        // Self-validator passes against exact serialized bytes.
        manifest
            .validate_against_config(&first.profile.config)
            .expect("manifest validates against compiled config");
        assert_eq!(manifest.config_digest, sha256_hex(&first.profile.config));
        assert_eq!(
            cfg["elarniPolicy"],
            json!({"version": 1, "revision": 42, "blockTag": "elarni-policy-block"})
        );

        // F1: Primary, Recovery, PolicyFixed, and PolicyGroup tags are strictly disjoint.
        let failover = first.profile.failover.as_ref().expect("recovery failover");
        let recovery_tag = &failover.members[1].tag;
        let fixed_tag = cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["ruleTag"] == "elarni-policy-fixed-rule-0-domain")
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap()
            .to_owned();
        let shared_group_tag = manifest.groups[0].members[0].tag.clone();
        let extra_group_tag = manifest.groups[0].members[1].tag.clone();
        let backup_group_tag = manifest.groups[1].members[0].tag.clone();

        // Common member deduplicates to ONE PolicyGroup outbound shared by both groups!
        assert_eq!(manifest.groups[1].members[1].tag, shared_group_tag);
        assert!(shared_group_tag.starts_with("elarni-policy-group-"));
        assert!(fixed_tag.starts_with("elarni-policy-fixed-"));
        assert_ne!(shared_group_tag, "proxy");
        assert_ne!(shared_group_tag, fixed_tag);
        assert_ne!(backup_group_tag, *recovery_tag);
        assert_eq!(
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["tag"] == shared_group_tag.as_str())
                .count(),
            1
        );

        // Exact fixture comparison of PolicyManifest and PolicyBudgetReport.
        let expected_manifest = PolicyManifest {
            version: 1,
            revision: 42,
            config_digest: sha256_hex(&first.profile.config),
            block_tag: "elarni-policy-block".into(),
            requires_default_proxy: true,
            required_rule_sets: Vec::new(),
            groups: vec![
                PolicyGroupManifest {
                    slot: 0,
                    balancer: "elarni-policy-group-0".into(),
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![
                        PolicyMemberManifest {
                            slot: 0,
                            tag: shared_group_tag.clone(),
                            prepared: true,
                        },
                        PolicyMemberManifest {
                            slot: 1,
                            tag: extra_group_tag.clone(),
                            prepared: true,
                        },
                    ],
                    selected: None,
                    interval_seconds: None,
                    tolerance_ms: None,
                },
                PolicyGroupManifest {
                    slot: 1,
                    balancer: "elarni-policy-group-1".into(),
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![
                        PolicyMemberManifest {
                            slot: 0,
                            tag: backup_group_tag.clone(),
                            prepared: true,
                        },
                        PolicyMemberManifest {
                            slot: 1,
                            tag: shared_group_tag.clone(),
                            prepared: true,
                        },
                    ],
                    selected: Some(1),
                    interval_seconds: None,
                    tolerance_ms: None,
                },
            ],
            rules: vec![
                PolicyRuleManifest {
                    slot: 0,
                    tags: vec![
                        "elarni-policy-group-rule-1-domain".into(),
                        "elarni-policy-group-rule-1-ip".into(),
                    ],
                    group: 0,
                },
                PolicyRuleManifest {
                    slot: 1,
                    tags: vec!["elarni-policy-group-rule-2-domain".into()],
                    group: 1,
                },
            ],
            owners: vec![
                PolicyOwnerManifest {
                    tag: shared_group_tag.clone(),
                    group: 0,
                    member: 0,
                },
                PolicyOwnerManifest {
                    tag: extra_group_tag.clone(),
                    group: 0,
                    member: 1,
                },
                PolicyOwnerManifest {
                    tag: backup_group_tag.clone(),
                    group: 1,
                    member: 0,
                },
                PolicyOwnerManifest {
                    tag: shared_group_tag.clone(),
                    group: 1,
                    member: 1,
                },
            ],
        };
        assert_eq!(*manifest, expected_manifest);
        assert_eq!(
            budget,
            PolicyBudgetReport {
                config_bytes: first.profile.config.len() as u64,
                outbounds: cfg["outbounds"].as_array().unwrap().len() as u64,
                // 1 PolicyFixed + 3 unique PolicyGroup outbounds = 4
                policy_servers: 4,
                policy_groups: 2,
            }
        );

        // Every managed balancer starts strictly at exact blackhole (even select with selected: Some(1)).
        for btag in ["elarni-policy-group-0", "elarni-policy-group-1"] {
            let bal = cfg["routing"]["balancers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["tag"] == btag)
                .expect("managed balancer");
            assert_eq!(bal["selector"], json!(["elarni-exact:elarni-policy-block"]));
            assert!(bal.get("fallbackTag").is_none());
            assert!(bal.get("strategy").is_none());
        }

        // F4 retained reconciliation preserves PolicyGroup tags across member reorder.
        let mut reordered = runtime.clone();
        reordered.policy_routing.as_mut().unwrap().groups[0].members = vec![1, 0];
        let second = compile_profile_v2_with_retained(
            primary,
            &v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &reordered,
            None,
            &first.retained,
        )
        .expect("reconcile reordered group");
        assert!(!second.reconciliation.requires_restart);
        assert!(
            second
                .reconciliation
                .preserved_tags
                .contains(&shared_group_tag)
        );
        assert!(
            second
                .reconciliation
                .preserved_tags
                .contains(&extra_group_tag)
        );
        assert!(
            second
                .reconciliation
                .preserved_tags
                .contains(&backup_group_tag)
        );
    }

    #[test]
    fn first_outbound_freedom_empty_group_absent_manual_and_automatic_groups_stay_blocked() {
        // First outbound is `freedom` — uninitialized groups must select ONLY blackhole,
        // NEVER falling back to outbounds[0] (`freedom`).
        let freedom_profile = json!({
            "outbounds": [
                {"tag": "direct-first", "protocol": "freedom", "settings": {}}
            ]
        });
        let m0 = vless(
            "node-a",
            "a.freedom.test",
            "00000000-0000-4000-8000-000000000011",
        );
        let v2 = routes(
            vec![
                rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["full:empty.test"],
                    &[],
                ),
                rule(
                    1,
                    EffectiveTarget::Group { slot: 1 },
                    &["full:absent-select.test"],
                    &[],
                ),
                rule(
                    2,
                    EffectiveTarget::Group { slot: 2 },
                    &["full:fallback.test"],
                    &[],
                ),
                rule(
                    3,
                    EffectiveTarget::Group { slot: 3 },
                    &["full:urltest.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Proxy),
        );
        let runtime = rt(
            DeviceClass::Desktop,
            Some(7),
            vec![srv(0, m0)],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![], // empty repair state
                    selected: None,
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0], // absent manual choice
                    selected: None,
                },
                PolicyGroupRuntime {
                    slot: 2,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![0],
                    selected: None,
                },
                PolicyGroupRuntime {
                    slot: 3,
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![0],
                    selected: None,
                },
            ],
        );

        let compiled = compile_profile_v2(
            freedom_profile,
            &v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .expect("compile freedom-first fixture");
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let manifest = compiled.policy_manifest.as_ref().expect("manifest");
        manifest
            .validate_against_config(&compiled.config)
            .expect("valid manifest");

        // Primary outbounds[0] is still freedom; default graph has no client -> requiresDefaultProxy == false.
        assert_eq!(cfg["outbounds"][0]["tag"], "direct-first");
        assert_eq!(cfg["outbounds"][0]["protocol"], "freedom");
        assert!(!manifest.requires_default_proxy);
        assert_eq!(manifest.groups[0].members, vec![]);
        assert_eq!(manifest.groups[0].selected, None);
        assert_eq!(manifest.groups[1].selected, None);
        assert_eq!(manifest.groups[2].selected, None);
        assert_eq!(manifest.groups[3].selected, None);

        // Every single group balancer points strictly to exact blackhole (`elarni-policy-block`).
        let block_ob = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == manifest.block_tag.as_str())
            .expect("blackhole outbound");
        assert_eq!(block_ob["protocol"], "blackhole");
        let balancers = cfg["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 4);
        for bal in balancers {
            assert_eq!(
                bal["selector"],
                json!([format!("elarni-exact:{}", manifest.block_tag)])
            );
            assert!(bal.get("fallbackTag").is_none());
            assert!(bal.get("strategy").is_none());
        }
        // Serialized manifest JSON omits `"selected"` when None.
        let m_json = serde_json::to_value(manifest).unwrap();
        for g in m_json["groups"].as_array().unwrap() {
            assert!(g.get("selected").is_none());
        }

        // Contrast requiresDefaultProxy: incidental Direct rule with Proxy fallback stays true,
        // while explicit Direct fallback with no Proxy rule is false.
        let client_primary =
            json!({"outbounds": [vless("p", "p.test", "00000000-0000-4000-8000-000000000099")]});
        let incidental_direct = routes(
            vec![
                rule(0, EffectiveTarget::Direct, &["full:local.test"], &[]),
                rule(1, EffectiveTarget::Group { slot: 0 }, &["full:g.test"], &[]),
            ],
            Some(RouteAction::Proxy),
        );
        let one_grp = rt(
            DeviceClass::Desktop,
            Some(1),
            vec![],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![],
                selected: None,
            }],
        );
        let c_proxy = compile_profile_v2(
            client_primary.clone(),
            &incidental_direct,
            1080,
            PacketBackend::XrayTun,
            1500,
            &one_grp,
            None,
        )
        .unwrap();
        assert!(c_proxy.policy_manifest.unwrap().requires_default_proxy);

        let explicit_direct_fallback = routes(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:g.test"],
                &[],
            )],
            Some(RouteAction::Direct),
        );
        let c_direct = compile_profile_v2(
            client_primary,
            &explicit_direct_fallback,
            1080,
            PacketBackend::XrayTun,
            1500,
            &one_grp,
            None,
        )
        .unwrap();
        assert!(!c_direct.policy_manifest.unwrap().requires_default_proxy);
    }

    #[test]
    fn duplicate_member_names_provider_balancer_collisions_and_wildcard_isolation() {
        // Provider profile with colliding `elarni-custom`, `elarni-policy-block`, colliding
        // provider balancers `elarni-policy-group-0` & `ELARNI-POLICY-media`, and wildcard `""`.
        let provider = json!({
            "outbounds": [
                vless("elarni-custom", "p1.coll.test", "00000000-0000-4000-8000-000000000001"),
                vless("elarni-policy-block", "p2.coll.test", "00000000-0000-4000-8000-000000000002")
            ],
            "routing": {
                "balancers": [
                    {"tag": "elarni-policy-group-0", "selector": ["elarni-custom"]},
                    {"tag": "ELARNI-POLICY-media", "selector": [""]},
                    {"tag": "provider-wild", "selector": ["elarni"]}
                ],
                "rules": [
                    {"type": "field", "domain": ["full:prov-a.test"], "balancerTag": "elarni-policy-group-0"},
                    {"type": "field", "domain": ["full:prov-b.test"], "balancerTag": "ELARNI-POLICY-media"},
                    {"type": "field", "domain": ["full:prov-c.test"], "balancerTag": "provider-wild"}
                ]
            }
        });
        // Two members with duplicate display tag & same public settings but distinct UUIDs.
        let dup_a = vless(
            "Same Name",
            "edge.dup.test",
            "00000000-0000-4000-8000-0000000000a1",
        );
        let dup_b = vless(
            "Same Name",
            "edge.dup.test",
            "00000000-0000-4000-8000-0000000000b2",
        );
        let v2 = routes(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:g.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
        );
        let runtime = rt(
            DeviceClass::Desktop,
            Some(9),
            vec![srv(0, dup_a), srv(1, dup_b)],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0, 1],
                selected: None,
            }],
        );
        let compiled = compile_profile_v2(
            provider,
            &v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .expect("compile collision isolation");
        let manifest = compiled.policy_manifest.as_ref().expect("manifest");
        manifest
            .validate_against_config(&compiled.config)
            .expect("PR 13 validator passes despite provider collisions and wildcards");

        // BlockTag avoided provider's `elarni-policy-block` while staying in `elarni-policy-*`.
        assert_eq!(manifest.block_tag, "elarni-policy-block-1");
        assert!(
            manifest.groups[0]
                .balancer
                .starts_with("elarni-policy-group-0")
        );
        assert_ne!(
            manifest.groups[0].members[0].tag,
            manifest.groups[0].members[1].tag
        );
        assert!(
            manifest.groups[0].members[0]
                .tag
                .starts_with("elarni-policy-group-")
        );
        assert!(
            manifest.groups[0].members[1]
                .tag
                .starts_with("elarni-policy-group-")
        );

        // Provider balancers were renamed out of `elarni-policy-*` and never became policy groups.
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let balancers = cfg["routing"]["balancers"].as_array().unwrap();
        assert_eq!(manifest.groups.len(), 1);
        assert!(
            balancers
                .iter()
                .any(|b| b["tag"] == "provider-elarni-policy-group-0")
        );
        assert!(
            balancers
                .iter()
                .any(|b| b["tag"] == "provider-ELARNI-POLICY-media")
        );

        // Invalid provider balancers are rejected.
        for bad_bal in [
            json!({"tag": "", "selector": ["p"]}),
            json!({"tag": "b1", "selector": ["missing"]}),
            json!({"tag": "b1", "selector": [123, "p"]}),
            json!({"tag": "b1", "selector": "p"}),
            json!({"tag": "b1", "selector": ["p"], "fallbackTag": "no-such"}),
        ] {
            let bad_profile = json!({
                "outbounds": [vless("p", "p.test", "00000000-0000-4000-8000-000000000001")],
                "routing": {"balancers": [bad_bal]}
            });
            assert_eq!(
                compile_profile_v2(
                    bad_profile,
                    &v2,
                    1080,
                    PacketBackend::XrayTun,
                    1500,
                    &runtime,
                    None
                )
                .err(),
                Some(CompileError::InvalidRoute)
            );
        }
    }

    #[test]
    fn group_validation_rejects_stale_slots_bad_selected_duplicate_members_and_http_udp_leak() {
        let primary =
            json!({"outbounds": [vless("p", "p.test", "00000000-0000-4000-8000-000000000001")]});
        let s0 = vless("s0", "s0.test", "00000000-0000-4000-8000-000000000010");
        let v2_g0 = routes(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:a.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
        );

        // Stale group slot (rule references slot 1, only slot 0 exists)
        let v2_stale = routes(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 1 },
                &["full:a.test"],
                &[],
            )],
            Some(RouteAction::Proxy),
        );
        let rt_g0 = rt(
            DeviceClass::Desktop,
            None,
            vec![srv(0, s0.clone())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
        );
        assert_eq!(
            compile_profile_v2(
                primary.clone(),
                &v2_stale,
                1080,
                PacketBackend::XrayTun,
                1500,
                &rt_g0,
                None
            )
            .err(),
            Some(CompileError::PolicyReferenceMissing)
        );
        // Non-contiguous reachable group slot (only slot 1 present and referenced)
        let rt_noncontig = rt(
            DeviceClass::Desktop,
            None,
            vec![srv(0, s0.clone())],
            vec![PolicyGroupRuntime {
                slot: 1,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
        );
        assert_eq!(
            compile_profile_v2(
                primary.clone(),
                &v2_stale,
                1080,
                PacketBackend::XrayTun,
                1500,
                &rt_noncontig,
                None
            )
            .err(),
            Some(CompileError::InvalidPolicy("groups.slot"))
        );

        // Invalid selected: out-of-range on select, selected on empty group, selected on fallback/url-test
        for (strategy, members, selected) in [
            (PolicyGroupStrategy::Select, vec![0], Some(1)),
            (PolicyGroupStrategy::Select, vec![], Some(0)),
            (PolicyGroupStrategy::Fallback, vec![0], Some(0)),
            (PolicyGroupStrategy::UrlTest, vec![0], Some(0)),
        ] {
            let bad_rt = rt(
                DeviceClass::Desktop,
                None,
                vec![srv(0, s0.clone())],
                vec![PolicyGroupRuntime {
                    slot: 0,
                    strategy,
                    members,
                    selected,
                }],
            );
            assert_eq!(
                compile_profile_v2(
                    primary.clone(),
                    &v2_g0,
                    1080,
                    PacketBackend::XrayTun,
                    1500,
                    &bad_rt,
                    None
                )
                .err(),
                Some(CompileError::InvalidPolicy("groups.selected"))
            );
        }

        // Duplicate member server slot AND two distinct server slots collapsing to identical config in one group
        let dup_slot_rt = rt(
            DeviceClass::Desktop,
            None,
            vec![srv(0, s0.clone())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0, 0],
                selected: None,
            }],
        );
        assert_eq!(
            compile_profile_v2(
                primary.clone(),
                &v2_g0,
                1080,
                PacketBackend::XrayTun,
                1500,
                &dup_slot_rt,
                None
            )
            .err(),
            Some(CompileError::InvalidPolicy("groups.members"))
        );
        let identical_slots_rt = rt(
            DeviceClass::Desktop,
            None,
            vec![srv(0, s0.clone()), srv(1, s0.clone())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0, 1],
                selected: None,
            }],
        );
        assert_eq!(
            compile_profile_v2(
                primary.clone(),
                &v2_g0,
                1080,
                PacketBackend::XrayTun,
                1500,
                &identical_slots_rt,
                None
            )
            .err(),
            Some(CompileError::InvalidPolicy("groups.members"))
        );

        // HTTP proxy group: all-HTTP drops UDP explicitly to policy-block; mixed group uses balancer.
        let h0 = http_proxy("h0", "http0.group.test", 8080);
        let mut v2_http = routes(
            vec![
                rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["full:all-http.test"],
                    &["203.0.113.0/24"],
                ),
                rule(
                    1,
                    EffectiveTarget::Group { slot: 1 },
                    &["full:mixed.test"],
                    &[],
                ),
            ],
            Some(RouteAction::Direct),
        );
        let http_rt = rt(
            DeviceClass::Desktop,
            Some(5),
            vec![srv(0, h0), srv(1, s0.clone())],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0],
                    selected: Some(0),
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![1, 0],
                    selected: None,
                },
            ],
        );
        assert!(matches!(
            compile_profile_v2(
                primary.clone(),
                &v2_http,
                1080,
                PacketBackend::XrayTun,
                1500,
                &http_rt,
                None,
            ),
            Err(CompileError::PolicyDnsConflict(_))
        ));
        v2_http.dns_servers = vec!["https://1.1.1.1/dns-query".into()];
        let compiled = compile_profile_v2(
            primary.clone(),
            &v2_http,
            1080,
            PacketBackend::XrayTun,
            1500,
            &http_rt,
            None,
        )
        .expect("compile http & mixed groups");
        let manifest = compiled.policy_manifest.as_ref().unwrap();
        manifest
            .validate_against_config(&compiled.config)
            .expect("valid http/mixed manifest");
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let rules_arr = cfg["routing"]["rules"].as_array().unwrap();
        assert!(rules_arr.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-group-rule-0-domain-tcp"
                && r["network"] == "tcp"
                && r["balancerTag"] == "elarni-policy-group-0"
        }));
        assert!(rules_arr.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-group-rule-0-domain-udp-drop"
                && r["network"] == "udp"
                && r["outboundTag"] == "elarni-policy-block"
        }));
        assert!(rules_arr.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-group-rule-0-ip-udp-drop"
                && r["network"] == "udp"
                && r["outboundTag"] == "elarni-policy-block"
        }));
        assert_eq!(
            manifest.rules[0].tags,
            vec![
                "elarni-policy-group-rule-0-domain-tcp",
                "elarni-policy-group-rule-0-ip-tcp",
            ]
        );
        assert_eq!(
            manifest.rules[1].tags,
            vec!["elarni-policy-group-rule-1-domain"]
        );

        // Recovery composition with active policy groups: `sameRoutes: true` with different IP
        // preference is admitted with a dedicated rule set carrying both managed policy balancers
        // and HTTP UDP-drop rules, while `sameRoutes: false` omitting required groups fails closed
        // with "policy"; prepare_config preserves elarniPolicy and managed balancers.
        let mut with_cands = http_rt;
        let cand_srv = vless(
            "cand",
            "cand.rec.test",
            "00000000-0000-4000-8000-000000000077",
        );
        with_cands.failover_candidates = vec![
            FailoverCandidate {
                server: cand_srv.clone(),
                routes: None,
                routes_v2: None,
                same_routes: true,
                preferred_ip: Some(PreferredIp::Ipv6),
                same_geofiles: true,
            },
            FailoverCandidate {
                server: cand_srv,
                routes: None,
                routes_v2: None,
                same_routes: false,
                preferred_ip: None,
                same_geofiles: true,
            },
        ];
        let compiled_cands = compile_profile_v2(
            primary,
            &v2_http,
            1080,
            PacketBackend::XrayTun,
            1500,
            &with_cands,
            None,
        )
        .expect("compile with composed + excluded failover candidates");
        assert_eq!(compiled_cands.left_out.len(), 1);
        assert_eq!(compiled_cands.left_out[0].candidate, 1);
        assert_eq!(compiled_cands.left_out[0].reason, "policy");
        let failover_cands = compiled_cands.failover.as_ref().expect("failover active");
        assert_eq!(failover_cands.members.len(), 2);
        assert_eq!(failover_cands.members[1].candidate, Some(0));
        assert_eq!(
            failover_cands.members[1].set.as_deref(),
            Some("elarni-rules-1")
        );
        let cand_manifest = compiled_cands.policy_manifest.as_ref().unwrap();
        assert_eq!(cand_manifest.required_rule_sets, vec!["elarni-rules-1"]);
        cand_manifest
            .validate_against_config(&compiled_cands.config)
            .expect("valid manifest with composed rule set and excluded candidate");

        let prepared = prepare_config(
            cfg,
            &BTreeMap::from([
                ("p.test".into(), "198.51.100.1".into()),
                ("http0.group.test".into(), "198.51.100.2".into()),
            ]),
            &BTreeSet::from(["s0.test".to_owned()]),
            true,
            &BTreeSet::new(),
        )
        .expect("prepare_config preserves elarniPolicy");
        assert_eq!(
            prepared["elarniPolicy"],
            json!({"version": 1, "revision": 5, "blockTag": "elarni-policy-block"})
        );
        assert_eq!(
            prepared["routing"]["balancers"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn device_class_group_and_member_caps_enforced_exactly() {
        let primary = json!({"outbounds": [vless("p", "p.cap.test", "00000000-0000-4000-8000-000000000001")]});
        let s0 = vless("s0", "s0.cap.test", "00000000-0000-4000-8000-000000000010");

        // Reachable groups cap: iOS 4, Android 12, Desktop 24 (N passes, N+1 fails).
        for (class, cap) in [
            (DeviceClass::Ios, 4usize),
            (DeviceClass::Android, 12usize),
            (DeviceClass::Desktop, 24usize),
        ] {
            let make_groups = |n: usize| {
                let rs: Vec<_> = (0..n as u32)
                    .map(|i| {
                        rule(
                            i,
                            EffectiveTarget::Group { slot: i },
                            &[&format!("full:g{i}.test")],
                            &[],
                        )
                    })
                    .collect();
                let mut gs: Vec<_> = (0..n as u32)
                    .map(|i| PolicyGroupRuntime {
                        slot: i,
                        strategy: PolicyGroupStrategy::Fallback,
                        members: vec![0],
                        selected: None,
                    })
                    .collect();
                // Extra unreachable group at slot n does NOT trigger the reachable group cap.
                gs.push(PolicyGroupRuntime {
                    slot: n as u32,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![0],
                    selected: None,
                });
                (
                    routes(rs, Some(RouteAction::Proxy)),
                    rt(class, Some(1), vec![srv(0, s0.clone())], gs),
                )
            };
            let (v2_ok, rt_ok) = make_groups(cap);
            let ok = compile_profile_v2(
                primary.clone(),
                &v2_ok,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_ok,
                None,
            )
            .expect("N reachable groups fits");
            assert_eq!(ok.policy_manifest.as_ref().unwrap().groups.len(), cap);

            let (v2_over, rt_over) = make_groups(cap + 1);
            assert_eq!(
                compile_profile_v2(
                    primary.clone(),
                    &v2_over,
                    1080,
                    PacketBackend::NativeTun2Proxy,
                    1500,
                    &rt_over,
                    None,
                )
                .err(),
                Some(CompileError::PolicyBudgetExceeded {
                    dimension: BudgetDimension::ReachablePolicyGroups,
                    actual: Some((cap + 1) as u64),
                    allowed: cap as u64,
                })
            );
        }

        // Members per reachable group cap: iOS 4, Android 12, Desktop 16 (N passes, N+1 fails).
        for (class, cap) in [
            (DeviceClass::Ios, 4usize),
            (DeviceClass::Android, 12usize),
            (DeviceClass::Desktop, 16usize),
        ] {
            let make_members = |n: usize| {
                let servers: Vec<_> = (0..n as u32)
                    .map(|i| {
                        srv(
                            i,
                            vless(
                                &format!("m{i}"),
                                &format!("m{i}.cap.test"),
                                &format!("00000000-0000-4000-8000-{i:012x}"),
                            ),
                        )
                    })
                    .collect();
                let groups = vec![PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: (0..n as u32).collect(),
                    selected: None,
                }];
                (
                    routes(
                        vec![rule(
                            0,
                            EffectiveTarget::Group { slot: 0 },
                            &["full:g.test"],
                            &[],
                        )],
                        Some(RouteAction::Proxy),
                    ),
                    rt(class, Some(2), servers, groups),
                )
            };
            let (v2_ok, rt_ok) = make_members(cap);
            let ok = compile_profile_v2(
                primary.clone(),
                &v2_ok,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_ok,
                None,
            )
            .expect("N members fits");
            assert_eq!(
                ok.policy_manifest.as_ref().unwrap().groups[0].members.len(),
                cap
            );

            let (v2_over, rt_over) = make_members(cap + 1);
            assert_eq!(
                compile_profile_v2(
                    primary.clone(),
                    &v2_over,
                    1080,
                    PacketBackend::NativeTun2Proxy,
                    1500,
                    &rt_over,
                    None,
                )
                .err(),
                Some(CompileError::PolicyBudgetExceeded {
                    dimension: BudgetDimension::MembersPerReachableGroup,
                    actual: Some((cap + 1) as u64),
                    allowed: cap as u64,
                })
            );
        }

        // Standalone compile_xray_outbound_config_v2_with_manifest produces validated manifest too.
        let (compiled, host) = compile_xray_outbound_config_v2_with_manifest(
            vless(
                "p",
                "standalone.test",
                "00000000-0000-4000-8000-000000000001",
            ),
            &routes(
                vec![rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["full:g.test"],
                    &[],
                )],
                Some(RouteAction::Proxy),
            ),
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt(
                DeviceClass::Ios,
                Some(11),
                vec![srv(0, s0)],
                vec![PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0],
                    selected: Some(0),
                }],
            ),
        )
        .expect("standalone outbound with policy group");
        assert_eq!(host, "standalone.test");
        compiled
            .policy_manifest
            .validate_against_config(&compiled.config)
            .expect("standalone manifest valid");
        assert_eq!(compiled.budget.policy_groups, 1);
        assert_eq!(compiled.budget.policy_servers, 1);
    }

    #[test]
    fn requires_default_proxy_follows_transitive_outbound_chains() {
        let client_p = vless(
            "p",
            "chain-client.test",
            "00000000-0000-4000-8000-0000000000aa",
        );
        let v2_proxy_fallback = routes(vec![], Some(RouteAction::Proxy));
        let runtime = rt(DeviceClass::Ios, Some(1), vec![], vec![]);

        // 1. Direct dialerProxy edge: freedom -> p (client) => requiresDefaultProxy == true.
        let dialer_profile = json!({
            "outbounds": [
                {
                    "tag": "f0",
                    "protocol": "freedom",
                    "settings": {},
                    "streamSettings": {"sockopt": {"dialerProxy": "p"}}
                },
                client_p.clone()
            ]
        });
        let compiled = compile_profile_v2(
            dialer_profile,
            &v2_proxy_fallback,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &runtime,
            None,
        )
        .expect("freedom -> dialerProxy -> client");
        let manifest = compiled.policy_manifest.as_ref().unwrap();
        manifest
            .validate_against_config(&compiled.config)
            .expect("valid manifest");
        assert!(manifest.requires_default_proxy);

        // 2. Multi-hop chain: freedom -> freedom -> client => requiresDefaultProxy == true.
        let multi_hop = json!({
            "outbounds": [
                {
                    "tag": "f0",
                    "protocol": "freedom",
                    "settings": {},
                    "streamSettings": {"sockopt": {"dialerProxy": "f1"}}
                },
                {
                    "tag": "f1",
                    "protocol": "freedom",
                    "settings": {},
                    "streamSettings": {"sockopt": {"dialerProxy": "p"}}
                },
                client_p.clone()
            ]
        });
        let compiled_multi = compile_profile_v2(
            multi_hop,
            &v2_proxy_fallback,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &runtime,
            None,
        )
        .expect("multi-hop chain");
        assert!(
            compiled_multi
                .policy_manifest
                .unwrap()
                .requires_default_proxy
        );

        // 3. Legacy proxySettings.tag migrated to dialerProxy => requiresDefaultProxy == true.
        let proxy_settings_chain = json!({
            "outbounds": [
                {
                    "tag": "f0",
                    "protocol": "freedom",
                    "settings": {},
                    "proxySettings": {"tag": "p"}
                },
                client_p.clone()
            ]
        });
        let compiled_ps = compile_profile_v2(
            proxy_settings_chain,
            &v2_proxy_fallback,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &runtime,
            None,
        )
        .expect("proxySettings.tag chain");
        assert!(compiled_ps.policy_manifest.unwrap().requires_default_proxy);

        // 4. xhttpSettings.downloadSettings.sockopt.dialerProxy => requiresDefaultProxy == true.
        let xhttp_dl_chain = json!({
            "outbounds": [
                {
                    "tag": "f0",
                    "protocol": "freedom",
                    "settings": {},
                    "streamSettings": {
                        "network": "xhttp",
                        "xhttpSettings": {
                            "downloadSettings": {
                                "sockopt": {"dialerProxy": "p"}
                            }
                        }
                    }
                },
                client_p.clone()
            ]
        });
        let compiled_dl = compile_profile_v2(
            xhttp_dl_chain,
            &v2_proxy_fallback,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &runtime,
            None,
        )
        .expect("xhttp downloadSettings chain");
        assert!(compiled_dl.policy_manifest.unwrap().requires_default_proxy);

        // 5. provider_rules balancer -> freedom -> dialerProxy -> client => requiresDefaultProxy == true.
        let balancer_chain = json!({
            "outbounds": [
                {"tag": "direct-first", "protocol": "freedom", "settings": {}},
                {
                    "tag": "hop",
                    "protocol": "freedom",
                    "settings": {},
                    "streamSettings": {"sockopt": {"dialerProxy": "p"}}
                },
                client_p.clone()
            ],
            "routing": {
                "balancers": [{"tag": "prov-bal", "selector": ["hop"]}],
                "rules": [{
                    "type": "field",
                    "domain": ["full:via-bal.test"],
                    "balancerTag": "prov-bal"
                }]
            }
        });
        let compiled_bal = compile_profile_v2(
            balancer_chain,
            &v2_proxy_fallback,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &runtime,
            None,
        )
        .expect("balancer transitive chain");
        assert!(compiled_bal.policy_manifest.unwrap().requires_default_proxy);

        // 6. Unchained freedom (even with an unreferenced client outbound) => requiresDefaultProxy == false.
        let unchained = json!({
            "outbounds": [
                {"tag": "direct-first", "protocol": "freedom", "settings": {}},
                client_p
            ]
        });
        let compiled_unchained = compile_profile_v2(
            unchained,
            &v2_proxy_fallback,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &runtime,
            None,
        )
        .expect("unchained freedom");
        assert!(
            !compiled_unchained
                .policy_manifest
                .unwrap()
                .requires_default_proxy
        );
    }

    #[test]
    fn legacy_v1_preserves_balancer_tag_length_and_policy_prefix_while_v2_enforces_rules() {
        let primary = vless("p", "v1compat.test", "00000000-0000-4000-8000-0000000000bb");
        let long_tag = "b".repeat(257);
        let profile_long = json!({
            "outbounds": [primary.clone()],
            "routing": {
                "balancers": [{"tag": long_tag, "selector": ["p"]}],
                "rules": [{
                    "type": "field",
                    "domain": ["full:long.test"],
                    "balancerTag": long_tag
                }]
            }
        });
        let v1_routes = RouteModel {
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: None,
            dns_policy: None,
            fake_dns: false,
        };
        let v2_routes = routes(vec![], Some(RouteAction::Proxy));

        // v1 (no routesV2): 257-byte balancer tag still compiles cleanly.
        let v1_long = compile_profile(
            profile_long.clone(),
            Some(&v1_routes),
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .expect("v1 preserves 257-byte balancer tag");
        let v1_long_cfg: Value = serde_json::from_slice(&v1_long.config).unwrap();
        assert_eq!(v1_long_cfg["routing"]["balancers"][0]["tag"], long_tag);

        // v2 (routesV2 present): 257-byte balancer tag is rejected.
        assert_eq!(
            compile_profile_v2(
                profile_long,
                &v2_routes,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
                None,
            )
            .err(),
            Some(CompileError::InvalidRoute)
        );

        // Provider balancer named `elarni-policy-provider` + mixed-case `ELARNI-POLICY-rule` ruleTag:
        let profile_policy_named = json!({
            "outbounds": [primary],
            "routing": {
                "balancers": [{"tag": "elarni-policy-provider", "selector": ["p"]}],
                "rules": [{
                    "type": "field",
                    "ruleTag": "ELARNI-POLICY-rule",
                    "domain": ["full:prov.test"],
                    "balancerTag": "elarni-policy-provider"
                }]
            }
        });
        // v1 leaves provider balancer tag and mixed-case ruleTag unchanged.
        let v1_named = compile_profile(
            profile_policy_named.clone(),
            Some(&v1_routes),
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .expect("v1 keeps provider balancer & mixed-case ruleTag unchanged");
        let v1_named_cfg: Value = serde_json::from_slice(&v1_named.config).unwrap();
        assert_eq!(
            v1_named_cfg["routing"]["balancers"][0]["tag"],
            "elarni-policy-provider"
        );
        let v1_rule = v1_named_cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain"] == json!(["full:prov.test"]))
            .unwrap();
        assert_eq!(v1_rule["balancerTag"], "elarni-policy-provider");
        assert_eq!(v1_rule["ruleTag"], "ELARNI-POLICY-rule");

        // v2 renames both into the provider-* namespace and passes manifest validation.
        let v2_named = compile_profile_v2(
            profile_policy_named,
            &v2_routes,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .expect("v2 isolates provider elarni-policy-* balancer & mixed-case ruleTag");
        v2_named
            .policy_manifest
            .as_ref()
            .unwrap()
            .validate_against_config(&v2_named.config)
            .expect("v2 manifest valid");
        let v2_named_cfg: Value = serde_json::from_slice(&v2_named.config).unwrap();
        assert_eq!(
            v2_named_cfg["routing"]["balancers"][0]["tag"],
            "provider-elarni-policy-provider"
        );
        let v2_rule = v2_named_cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain"] == json!(["full:prov.test"]))
            .unwrap();
        assert_eq!(v2_rule["balancerTag"], "provider-elarni-policy-provider");
        assert_eq!(v2_rule["ruleTag"], "provider-ELARNI-POLICY-rule");
    }

    #[test]
    fn compile_profile_v2_rejects_go_ambiguous_or_duplicate_folded_dns_host_keys() {
        let primary = vless("p", "hosts.test", "00000000-0000-4000-8000-0000000000cc");
        let v2 = routes(vec![], Some(RouteAction::Proxy));
        for bad_hosts in [
            json!({"σ.test": "1.1.1.1", "ς.test": "2.2.2.2"}),
            json!({"ſ.test": "1.1.1.1"}),
            json!({"K.test": "1.1.1.1"}),
            json!({"İ.test": "1.1.1.1"}),
        ] {
            let profile = json!({
                "outbounds": [primary.clone()],
                "dns": {"hosts": bad_hosts}
            });
            assert!(
                compile_profile_v2(
                    profile,
                    &v2,
                    1080,
                    PacketBackend::NativeTun2Proxy,
                    1500,
                    &RuntimeOptions::default(),
                    None,
                )
                .is_err(),
                "expected compile_profile_v2 to fail closed on {bad_hosts}"
            );
        }
    }

    #[test]
    fn provider_graph_has_client_expands_each_balancer_once_without_quadratic_scan() {
        let mut outbounds: Vec<Value> = (0..1000)
            .map(|i| json!({"tag": format!("ob-{i:04}"), "protocol": "freedom"}))
            .collect();
        let exact_selectors: Vec<Value> = (0..1000)
            .map(|i| json!(format!("elarni-exact:ob-{i:04}")))
            .collect();
        let balancers = vec![json!({
            "tag": "shared-bal",
            "selector": exact_selectors,
        })];
        let rules: Vec<Value> = (0..1000)
            .map(|i| {
                json!({
                    "type": "field",
                    "domain": [format!("full:r{i}.test")],
                    "balancerTag": "shared-bal",
                })
            })
            .collect();

        // Worst-case traversal (no client anywhere) must finish quickly without 10^9 comparisons.
        assert!(!crate::profile::provider_graph_has_client(
            &outbounds,
            Some(&balancers),
            &rules
        ));

        // Flip the final member to a client outbound and verify exact selector resolution detects it.
        outbounds[999] = vless(
            "ob-0999",
            "last.test",
            "00000000-0000-4000-8000-000000000999",
        );
        assert!(crate::profile::provider_graph_has_client(
            &outbounds,
            Some(&balancers),
            &rules
        ));

        // Also verify unexpanded prefix selector resolution via BTreeMap range scan.
        let prefix_balancers = vec![json!({
            "tag": "shared-bal",
            "selector": ["ob-099"],
        })];
        assert!(crate::profile::provider_graph_has_client(
            &outbounds,
            Some(&prefix_balancers),
            &rules
        ));
    }
}

mod endpoint_ownership_readiness_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};

    use crate::catalog::sha256_hex;
    use crate::compiler::CompileError;
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, FailoverCandidate,
        FailoverServer, PacketBackend, PerAppMode, PerAppTarget, PolicyGroupRuntime,
        PolicyRoutingRuntime, PolicyServerTarget, PreferredIp, RouteAction, RouteDomainStrategy,
        RouteModelV2, RuntimeOptions,
    };
    use crate::policy::PolicyGroupStrategy;
    use crate::profile::{
        EndpointContext, EndpointOwnerKind, EndpointPreparationStatus, PolicyGroupMemberRef,
        PrepareOptions, compile_profile, compile_profile_v2, prepare_config, profile_endpoints,
        profile_endpoints_with_context,
    };
    use crate::test_support::{evaluate_prepare_config, prepare_config_with_manifest};

    fn vless(tag: &str, host: &str, uuid: &str) -> Value {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "address": host,
                "port": 443,
                "id": uuid,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": host}
            }
        })
    }

    fn rule(slot: u32, target: EffectiveTarget, domains: &[&str]) -> EffectiveRuleV2 {
        EffectiveRuleV2 {
            id: format!("r-{slot}"),
            target,
            domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            ips: vec![],
            origin: EffectiveRouteOrigin::Custom { index: slot },
        }
    }

    fn routes_v2(rules: Vec<EffectiveRuleV2>, fallback: Option<RouteAction>) -> RouteModelV2 {
        RouteModelV2 {
            version: 2,
            rules,
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: fallback,
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        }
    }

    fn srv(slot: u32, outbound: Value, preferred_ip: Option<PreferredIp>) -> PolicyServerTarget {
        PolicyServerTarget {
            slot,
            server: json!({"outbounds": [outbound]}),
            preferred_ip,
            dns_hosts: BTreeMap::new(),
        }
    }

    fn policy_runtime(
        servers: Vec<PolicyServerTarget>,
        groups: Vec<PolicyGroupRuntime>,
    ) -> RuntimeOptions {
        RuntimeOptions {
            policy_routing: Some(PolicyRoutingRuntime {
                version: 1,
                budget_class: DeviceClass::Desktop,
                revision: Some(11),
                servers,
                groups,
            }),
            ..RuntimeOptions::default()
        }
    }

    fn by_tag<'a>(config: &'a Value, tag: &str) -> &'a Value {
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ob| ob["tag"] == tag)
            .unwrap_or_else(|| panic!("missing outbound {tag}"))
    }

    #[test]
    fn endpoint_ownership_metadata_classifies_all_roles_and_group_slots() {
        let primary = json!({"outbounds": [vless("main-a", "a.own.test", "00000000-0000-4000-8000-000000000001")]});
        let fixed_srv = vless(
            "fixed-b",
            "fixed.own.test",
            "00000000-0000-4000-8000-000000000002",
        );
        let grp_m0 = vless(
            "grp-m0",
            "m0.own.test",
            "00000000-0000-4000-8000-000000000003",
        );
        let grp_m1 = vless(
            "grp-m1",
            "m1.own.test",
            "00000000-0000-4000-8000-000000000004",
        );
        let rec_srv = vless(
            "rec-r",
            "rec.own.test",
            "00000000-0000-4000-8000-000000000005",
        );
        let app_srv = vless(
            "app-p",
            "app.own.test",
            "00000000-0000-4000-8000-000000000006",
        );

        let v2 = routes_v2(
            vec![
                rule(0, EffectiveTarget::Server { slot: 0 }, &["full:fixed.site"]),
                rule(1, EffectiveTarget::Group { slot: 0 }, &["full:g0.site"]),
                rule(2, EffectiveTarget::Group { slot: 1 }, &["full:g1.site"]),
            ],
            Some(RouteAction::Proxy),
        );
        let mut rt = policy_runtime(
            vec![
                srv(0, fixed_srv, None),
                srv(1, grp_m0, None),
                srv(2, grp_m1, None),
            ],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![1, 2],
                    selected: Some(0),
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![1], // shared member slot 1 across both group 0 and group 1
                    selected: None,
                },
            ],
        );
        rt.failover_servers = vec![FailoverServer(rec_srv)];
        rt.per_app_mode = PerAppMode::Bypass;
        rt.per_app_processes = vec!["firefox".into()];
        rt.per_app_targets = vec![PerAppTarget {
            process: "firefox".into(),
            target: "server".into(),
            server: Some(app_srv),
            proxy: None,
        }];

        let compiled =
            compile_profile_v2(primary, &v2, 1080, PacketBackend::XrayTun, 1500, &rt, None)
                .expect("compile mixed ownership profile");
        let manifest = compiled.policy_manifest.as_ref().unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();

        let ctx_endpoints = profile_endpoints_with_context(
            &cfg,
            &EndpointContext {
                policy_manifest: Some(manifest),
                failover: compiled.failover.as_ref(),
                reserve_failover: None,
                raw_config_bytes: Some(&compiled.config),
            },
        )
        .expect("profile_endpoints_with_context")
        .endpoints;
        assert_eq!(ctx_endpoints, compiled.endpoints);

        let find = |host: &str| {
            ctx_endpoints
                .iter()
                .find(|ep| ep.host == host)
                .unwrap_or_else(|| panic!("missing endpoint for {host}"))
        };
        assert_eq!(find("a.own.test").outbound_tag, "main-a");
        assert_eq!(
            find("a.own.test").owner_kind,
            EndpointOwnerKind::DefaultPrimary
        );
        assert!(find("a.own.test").group_slots.is_empty());

        assert_eq!(find("rec.own.test").owner_kind, EndpointOwnerKind::Recovery);
        assert_eq!(find("app.own.test").owner_kind, EndpointOwnerKind::PerApp);
        assert_eq!(
            find("fixed.own.test").owner_kind,
            EndpointOwnerKind::PolicyFixed
        );

        // A tunnel runs without any of these.
        for (host, optional) in [
            ("a.own.test", false),
            ("rec.own.test", true),
            ("app.own.test", true),
            ("fixed.own.test", true),
            ("m0.own.test", true),
        ] {
            assert_eq!(find(host).optional, optional, "{host}");
        }

        let m0 = find("m0.own.test");
        assert_eq!(m0.owner_kind, EndpointOwnerKind::PolicyGroup);
        assert_eq!(m0.group_slots, vec![0, 1]);
        assert_eq!(
            m0.member_slots,
            vec![
                PolicyGroupMemberRef {
                    group: 0,
                    member: 0
                },
                PolicyGroupMemberRef {
                    group: 1,
                    member: 0
                },
            ]
        );
        let m1 = find("m1.own.test");
        assert_eq!(m1.owner_kind, EndpointOwnerKind::PolicyGroup);
        assert_eq!(m1.group_slots, vec![0]);
        assert_eq!(
            m1.member_slots,
            vec![PolicyGroupMemberRef {
                group: 0,
                member: 1
            }]
        );

        // Legacy profile_endpoints without failover/manifest does NOT blindly infer Recovery
        // from tag names when a same-routes backup is absent from balancer selectors/rule sets.
        let plain = profile_endpoints(&cfg).expect("plain profile_endpoints");
        let find_plain = |host: &str| plain.iter().find(|ep| ep.host == host).unwrap();
        assert_eq!(
            find_plain("a.own.test").owner_kind,
            EndpointOwnerKind::DefaultPrimary
        );
        assert_eq!(
            find_plain("rec.own.test").owner_kind,
            EndpointOwnerKind::Provider
        );
        assert_eq!(
            find_plain("app.own.test").owner_kind,
            EndpointOwnerKind::PerApp
        );
        assert_eq!(
            find_plain("fixed.own.test").owner_kind,
            EndpointOwnerKind::PolicyFixed
        );
        assert_eq!(
            find_plain("m0.own.test").owner_kind,
            EndpointOwnerKind::PolicyGroup
        );

        // Tampered manifest digest is rejected fail-closed.
        let mut bad_manifest = manifest.clone();
        bad_manifest.config_digest = "0".repeat(64);
        assert!(
            profile_endpoints_with_context(
                &cfg,
                &EndpointContext {
                    policy_manifest: Some(&bad_manifest),
                    failover: None,
                    reserve_failover: None,
                    raw_config_bytes: Some(&compiled.config),
                },
            )
            .is_err()
        );
    }

    // A per-app server whose name does not resolve is closed in the tunnel, and the app that uses
    // it has no network. The profile's own outbounds are not such servers, whatever their tags.
    #[test]
    fn an_endpoint_only_listed_apps_use_is_told_by_their_rules() {
        let config = json!({
            "outbounds": [
                vless("proxy", "main.test", "00000000-0000-4000-8000-000000000001"),
                vless("elarni-app-0", "provider.test", "00000000-0000-4000-8000-000000000001"),
                {"tag": "elarni1-direct", "protocol": "freedom"},
                vless("elarni1-app-0", "listed.test", "00000000-0000-4000-8000-000000000001"),
                vless("elarni1-app-1", "unused.test", "00000000-0000-4000-8000-000000000001"),
                vless(
                    "elarni2-app-9f86d081884c7d65-1",
                    "hashed.test",
                    "00000000-0000-4000-8000-000000000001"
                ),
                {
                    "tag": "elarni-apps-0",
                    "protocol": "loopback",
                    "settings": {"inboundTag": "elarni-apps-0"}
                },
            ],
            "routing": {"rules": [
                {"ruleTag": "elarni-per-app-dns", "outboundTag": "elarni-apps-0"},
                {"ruleTag": "elarni-per-app-listed-0", "outboundTag": "elarni1-app-0"},
                {"ruleTag": "elarni-per-app-listed-1", "outboundTag": "elarni1-direct"},
                {
                    "ruleTag": "elarni-per-app-listed-2",
                    "outboundTag": "elarni2-app-9f86d081884c7d65-1"
                },
                {"ruleTag": "elarni-per-app-other", "outboundTag": "elarni-apps-0"},
                {"ruleTag": "provider-rule", "outboundTag": "elarni-app-0"},
                {"outboundTag": "proxy"},
            ]},
        });
        let per_app = |config: &Value| {
            profile_endpoints(config)
                .expect("endpoints")
                .into_iter()
                .filter(|ep| ep.owner_kind == EndpointOwnerKind::PerApp)
                .map(|ep| (ep.host, ep.optional))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            per_app(&config),
            [("listed.test".into(), true), ("hashed.test".into(), true)]
        );
        // Without per-app routing there is no such rule.
        let mut plain = config;
        plain["routing"]["rules"] = json!([]);
        assert_eq!(per_app(&plain), []);
    }

    // The apps ask the core for the addresses of each section once, and an endpoint names the
    // section that has its server's hosts.
    #[test]
    fn an_endpoint_names_the_dns_section_its_server_is_found_by() {
        let id = "00000000-0000-4000-8000-000000000001";
        let mut config = json!({
            "outbounds": [
                vless("proxy", "a.test", id),
                vless("elarni-failover-1111111111111111", "b.test", id),
                vless("elarni-policy-fixed-2222222222222222", "c.test", id),
                vless("elarni-failover-3333333333333333", "d.test", id),
                vless("elarni-failover-4444444444444444", "e.test", id),
            ],
            "dns": {
                "servers": ["192.0.2.53"],
                "hosts": {
                    "a.test": "192.0.2.1", "c.test": "192.0.2.9", "domain:test": "#3"
                },
            },
            "elarniFailoverHosts": {
                "elarni-failover-1111111111111111": {"a.test": ["192.0.2.8"], "b.test": ["192.0.2.2"]},
            },
            "elarniPolicyHosts": {
                "elarni-policy-fixed-2222222222222222": {"c.test": ["192.0.2.3"]},
            },
            "elarniRuleSets": {"sets": [
                {
                    "members": ["elarni-failover-3333333333333333"],
                    "dns": {"servers": ["192.0.2.54"], "hosts": {"d.test": "192.0.2.4"}},
                },
                {"members": ["elarni-failover-4444444444444444"], "dns": {}},
            ]},
        });
        let read = |config: &Value| {
            let found = profile_endpoints_with_context(config, &EndpointContext::default())
                .expect("endpoints");
            let sections = found
                .dns_sections
                .iter()
                .map(|section| serde_json::from_str::<Value>(section).unwrap())
                .collect::<Vec<_>>();
            let endpoints = found
                .endpoints
                .into_iter()
                .map(|ep| (ep.host, ep.addresses, ep.dns_section))
                .collect::<Vec<_>>();
            (endpoints, sections)
        };
        let (endpoints, sections) = read(&config);
        let named = |host: &str, address: &str, section: usize| {
            (host.to_owned(), vec![address.to_owned()], Some(section))
        };
        assert_eq!(
            endpoints,
            [
                named("a.test", "192.0.2.1", 0),
                named("b.test", "192.0.2.2", 0),
                named("c.test", "192.0.2.3", 1),
                named("d.test", "192.0.2.4", 2),
                ("e.test".to_owned(), vec![], None),
            ]
        );
        // A policy server's own answer stands alone: no rule of the tunnel's hosts, whichever way
        // it is written, comes before it. A backup's own waits for what the tunnel's hosts say.
        assert_eq!(
            sections,
            [
                json!({"dns": {"hosts": {
                    "a.test": "192.0.2.1", "c.test": "192.0.2.9", "domain:test": "#3"
                }}}),
                json!({"dns": {"hosts": {"c.test": ["192.0.2.3"]}}}),
                json!({"dns": {"hosts": {"d.test": "192.0.2.4"}}}),
            ]
        );
        // The server's own denial is an answer too, and the tunnel's own name stands before a
        // backup's.
        let mut denied = config.clone();
        denied["elarniPolicyHosts"]["elarni-policy-fixed-2222222222222222"]["c.test"] = json!([]);
        denied["dns"]["hosts"]["b.test"] = json!("192.0.2.7");
        let (endpoints, sections) = read(&denied);
        assert_eq!(endpoints[1], named("b.test", "192.0.2.7", 0));
        assert_eq!(endpoints[2], ("c.test".to_owned(), vec![], Some(1)));
        assert_eq!(sections[1], json!({"dns": {"hosts": {"c.test": []}}}));
        // The core prefers an exact name to a wildcard, be it an address or a denial.
        for hosts in [
            json!({"*.test": "192.0.2.77"}),
            json!({"*.test": "#3"}),
            json!({"*.test.": "192.0.2.77"}),
        ] {
            let mut covered = config.clone();
            covered["dns"]["hosts"] = hosts;
            let (endpoints, sections) = read(&covered);
            assert_eq!(endpoints[0], ("a.test".to_owned(), vec![], Some(0)));
            assert_eq!(endpoints[1], named("b.test", "192.0.2.2", 1));
            assert_eq!(
                sections[1],
                json!({"dns": {"hosts": {"b.test": ["192.0.2.2"]}}})
            );
        }
        // An exact name of the tunnel stays with its section, however it is written.
        let mut named_twice = config.clone();
        named_twice["dns"]["hosts"] = json!({"*.test": "192.0.2.77", "b.test.": "192.0.2.7"});
        assert_eq!(read(&named_twice).0[1].2, Some(0));
        // Without hosts there is nothing to ask the core for.
        for key in [
            "dns",
            "elarniFailoverHosts",
            "elarniPolicyHosts",
            "elarniRuleSets",
        ] {
            config.as_object_mut().unwrap().remove(key);
        }
        let (endpoints, sections) = read(&config);
        assert!(endpoints.iter().all(|(_, _, section)| section.is_none()));
        assert_eq!(sections, [] as [Value; 0]);
    }

    // The tunnel's hosts may be megabytes, and the reply to an app has a limit.
    #[test]
    fn servers_with_their_own_addresses_do_not_repeat_the_tunnels_hosts() {
        let id = "00000000-0000-4000-8000-000000000001";
        let mut config = json!({"outbounds": [vless("proxy", "a.test", id)]});
        let hosts = (0..5000)
            .map(|n| (format!("name-{n}.example"), json!("192.0.2.1")))
            .collect::<serde_json::Map<_, _>>();
        let size = serde_json::to_string(&hosts).unwrap().len();
        config["dns"]["hosts"] = Value::Object(hosts);
        for n in 0..32 {
            let (fixed, backup) = (
                format!("elarni-policy-fixed-{n:016x}"),
                format!("elarni-failover-{n:016x}"),
            );
            let (host, spare) = (format!("fixed-{n}.test"), format!("backup-{n}.test"));
            let outbounds = config["outbounds"].as_array_mut().unwrap();
            outbounds.push(vless(&fixed, &host, id));
            outbounds.push(vless(&backup, &spare, id));
            config["elarniPolicyHosts"][&fixed] = json!({host: ["192.0.2.2"]});
            config["elarniFailoverHosts"][&backup] = json!({spare: ["192.0.2.3"]});
        }
        let found = profile_endpoints_with_context(&config, &EndpointContext::default())
            .expect("endpoints");
        assert!(
            found.endpoints[1..]
                .iter()
                .all(|ep| ep.addresses.len() == 1)
        );
        assert_eq!(found.dns_sections.len(), 33);
        assert!(found.dns_sections.iter().map(String::len).sum::<usize>() < size + 4096);
    }

    // A provider's hop may bear a name a policy's servers have. Without a policy it is still a part
    // of the main server, which does not start without it.
    #[test]
    fn a_providers_outbound_named_as_a_policys_is_a_policys_only_with_one() {
        let id = "00000000-0000-4000-8000-000000000001";
        for tag in [
            "elarni-policy-fixed-1234",
            "elarni-policy-group-1234",
            "elarni-policy-provider-1234",
        ] {
            let mut config = json!({"outbounds": [
                vless("proxy", "main.test", id),
                vless(tag, "hop.test", id),
            ]});
            config["outbounds"][0]["streamSettings"]["sockopt"] = json!({"dialerProxy": tag});
            let hop = |config: &Value| profile_endpoints(config).expect("endpoints").remove(1);
            let plain = hop(&config);
            assert_eq!(plain.owner_kind, EndpointOwnerKind::Provider, "{tag}");
            assert!(!plain.optional, "{tag}");
            config["elarniPolicy"] = json!({});
            assert_ne!(
                hop(&config).owner_kind,
                EndpointOwnerKind::Provider,
                "{tag}"
            );
        }
    }

    #[test]
    fn f2_main_unresolved_fails_despite_healthy_fixed_per_app_or_policy_group() {
        let primary = json!({"outbounds": [vless("main-a", "main-a.f2.test", "00000000-0000-4000-8000-000000000011")]});
        let secondary_b = vless(
            "sec-b",
            "sec-b.f2.test",
            "00000000-0000-4000-8000-000000000012",
        );

        // 1. Healthy PolicyFixed target B cannot satisfy Default Proxy readiness.
        let v2_fixed = routes_v2(
            vec![rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:office.test"],
            )],
            Some(RouteAction::Proxy),
        );
        let rt_fixed = policy_runtime(vec![srv(0, secondary_b.clone(), None)], vec![]);
        let c_fixed = compile_profile_v2(
            primary.clone(),
            &v2_fixed,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_fixed,
            None,
        )
        .unwrap();
        let cfg_fixed: Value = serde_json::from_slice(&c_fixed.config).unwrap();
        let manifest_fixed = c_fixed.policy_manifest.as_ref().unwrap();
        let resolved_b = BTreeMap::from([("sec-b.f2.test".into(), "198.51.100.2".into())]);
        let unavail_a = BTreeSet::from(["main-a.f2.test".into()]);

        assert_eq!(
            prepare_config(
                cfg_fixed.clone(),
                &resolved_b,
                &unavail_a,
                true,
                &BTreeSet::new()
            ),
            Err(CompileError::InvalidOutbound)
        );
        let opts_fixed = PrepareOptions {
            policy_manifest: Some(manifest_fixed),
            failover: None,
            allow_recovery_fallback: true,
            raw_config_bytes: Some(&c_fixed.config),
        };
        assert_eq!(
            prepare_config_with_manifest(
                cfg_fixed.clone(),
                &resolved_b,
                &unavail_a,
                true,
                &BTreeSet::new(),
                &opts_fixed,
            ),
            Err(CompileError::InvalidOutbound)
        );
        let diag = evaluate_prepare_config(
            cfg_fixed,
            &resolved_b,
            &unavail_a,
            true,
            &BTreeSet::new(),
            &opts_fixed,
        )
        .unwrap();
        assert!(diag.readiness.requires_default_proxy);
        assert!(!diag.readiness.default_ready);
        assert!(!diag.readiness.primary_usable);
        assert!(diag.readiness.recovery_required);
        assert!(diag.readiness.usable_recovery_tags.is_empty());
        assert_eq!(diag.closed_outbounds, vec!["main-a"]);
        assert!(diag.path_outcomes.iter().any(|o| {
            o.host == "main-a.f2.test"
                && o.owner_kind == EndpointOwnerKind::DefaultPrimary
                && o.status == EndpointPreparationStatus::Failed
        }));
        assert!(diag.path_outcomes.iter().any(|o| {
            o.host == "sec-b.f2.test"
                && o.owner_kind == EndpointOwnerKind::PolicyFixed
                && o.status == EndpointPreparationStatus::Prepared
                && o.resolved_address.as_deref() == Some("198.51.100.2")
        }));

        // 2. Healthy Per-App server B cannot satisfy Default Proxy readiness.
        let rt_app = RuntimeOptions {
            per_app_mode: PerAppMode::Bypass,
            per_app_processes: vec!["curl".into()],
            per_app_targets: vec![PerAppTarget {
                process: "curl".into(),
                target: "server".into(),
                server: Some(secondary_b.clone()),
                proxy: None,
            }],
            ..RuntimeOptions::default()
        };
        let c_app = compile_profile(
            primary.clone(),
            None,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_app,
            None,
        )
        .unwrap();
        let cfg_app: Value = serde_json::from_slice(&c_app.config).unwrap();
        assert_eq!(
            prepare_config(
                cfg_app.clone(),
                &resolved_b,
                &unavail_a,
                true,
                &BTreeSet::new()
            ),
            Err(CompileError::InvalidOutbound)
        );
        let diag_app = evaluate_prepare_config(
            cfg_app,
            &resolved_b,
            &unavail_a,
            true,
            &BTreeSet::new(),
            &PrepareOptions::default(),
        )
        .unwrap();
        assert!(diag_app.readiness.requires_default_proxy);
        assert!(!diag_app.readiness.default_ready);
        assert!(!diag_app.readiness.primary_usable);

        // 3. Healthy PolicyGroup member B cannot satisfy Default Proxy readiness.
        let v2_grp = routes_v2(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:media.test"],
            )],
            Some(RouteAction::Proxy),
        );
        let rt_grp = policy_runtime(
            vec![srv(0, secondary_b, None)],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0],
                selected: None,
            }],
        );
        let c_grp = compile_profile_v2(
            primary,
            &v2_grp,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_grp,
            None,
        )
        .unwrap();
        let cfg_grp: Value = serde_json::from_slice(&c_grp.config).unwrap();
        let manifest_grp = c_grp.policy_manifest.as_ref().unwrap();
        let opts_grp = PrepareOptions {
            policy_manifest: Some(manifest_grp),
            failover: None,
            allow_recovery_fallback: true,
            raw_config_bytes: Some(&c_grp.config),
        };
        assert_eq!(
            prepare_config_with_manifest(
                cfg_grp.clone(),
                &resolved_b,
                &unavail_a,
                true,
                &BTreeSet::new(),
                &opts_grp,
            ),
            Err(CompileError::InvalidOutbound)
        );
        let diag_grp = evaluate_prepare_config(
            cfg_grp,
            &resolved_b,
            &unavail_a,
            true,
            &BTreeSet::new(),
            &opts_grp,
        )
        .unwrap();
        assert!(!diag_grp.readiness.default_ready);
        assert_eq!(diag_grp.readiness.prepared_policy_groups, 1);
        assert_eq!(diag_grp.readiness.total_policy_groups, 1);
    }

    #[test]
    fn f2_main_unresolved_succeeds_with_compatible_prepared_recovery_backup() {
        let primary = json!({"outbounds": [vless("main-a", "a.rec.test", "00000000-0000-4000-8000-000000000021")]});
        let grp_mem = vless("g0", "g0.rec.test", "00000000-0000-4000-8000-000000000022");
        let rec_r1 = vless("r1", "r1.rec.test", "00000000-0000-4000-8000-000000000023");
        let rec_r2 = vless("r2", "r2.rec.test", "00000000-0000-4000-8000-000000000024");
        let v2 = routes_v2(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:grp.test"],
            )],
            Some(RouteAction::Proxy),
        );

        // 1. Recovery backup sharing tunnel rules (`failover_servers`) takes over cleanly.
        let mut rt_srv = policy_runtime(
            vec![srv(0, grp_mem.clone(), None)],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
        );
        rt_srv.failover_servers = vec![FailoverServer(rec_r1.clone())];
        let c_srv = compile_profile_v2(
            primary.clone(),
            &v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_srv,
            None,
        )
        .unwrap();
        let cfg_srv: Value = serde_json::from_slice(&c_srv.config).unwrap();
        let manifest_srv = c_srv.policy_manifest.as_ref().unwrap();
        let r1_tag = c_srv.failover.as_ref().unwrap().members[1].tag.clone();
        let report_srv = prepare_config_with_manifest(
            cfg_srv,
            &BTreeMap::from([
                ("g0.rec.test".into(), "198.51.100.10".into()),
                ("r1.rec.test".into(), "198.51.100.20".into()),
            ]),
            &BTreeSet::from(["a.rec.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: Some(manifest_srv),
                failover: c_srv.failover.as_ref(),
                allow_recovery_fallback: true,
                raw_config_bytes: Some(&c_srv.config),
            },
        )
        .expect("compatible Recovery backup must satisfy readiness");
        assert!(report_srv.readiness.requires_default_proxy);
        assert!(report_srv.readiness.default_ready);
        assert!(!report_srv.readiness.primary_usable);
        assert!(report_srv.readiness.recovery_required);
        assert_eq!(
            report_srv.readiness.usable_recovery_tags,
            vec![r1_tag.clone()]
        );
        assert_eq!(
            report_srv.readiness.selected_recovery_tag.as_deref(),
            Some(r1_tag.as_str())
        );
        assert_eq!(
            by_tag(&report_srv.config, "main-a")["protocol"],
            "blackhole"
        );
        assert_eq!(
            by_tag(&report_srv.config, &r1_tag)["settings"]["address"],
            "198.51.100.20"
        );
        let fb_bal = report_srv.config["routing"]["balancers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["tag"] == "elarni-failover")
            .expect("failover balancer preserved");
        assert_eq!(
            fb_bal["selector"],
            json!([format!("elarni-exact:{r1_tag}")])
        );
        let rep_manifest = report_srv.policy_manifest.as_ref().unwrap();
        assert_eq!(
            rep_manifest.config_digest,
            sha256_hex(&report_srv.config_bytes)
        );
        rep_manifest
            .validate_against_config(&report_srv.config_bytes)
            .expect("re-prepared manifest with promoted Recovery must validate");

        // 2. Recovery candidates in rule sets: failed R1 drops elarni-rules-1 while surviving R2
        //    takes over via elarniRuleSets.start and elarni-rules-2 stays in requiredRuleSets.
        let mut rt_cands = policy_runtime(
            vec![srv(0, grp_mem, None)],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
        );
        rt_cands.failover_candidates = vec![
            FailoverCandidate {
                server: rec_r1,
                routes: None,
                routes_v2: None,
                same_routes: true,
                preferred_ip: Some(PreferredIp::Ipv4),
                same_geofiles: true,
            },
            FailoverCandidate {
                server: rec_r2,
                routes: None,
                routes_v2: None,
                same_routes: true,
                preferred_ip: Some(PreferredIp::Ipv6),
                same_geofiles: true,
            },
        ];
        let c_cands = compile_profile_v2(
            primary,
            &v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_cands,
            None,
        )
        .unwrap();
        let cfg_cands: Value = serde_json::from_slice(&c_cands.config).unwrap();
        let manifest_cands = c_cands.policy_manifest.as_ref().unwrap();
        assert_eq!(
            manifest_cands.required_rule_sets,
            vec!["elarni-rules-1", "elarni-rules-2"]
        );
        let r2_tag = c_cands.failover.as_ref().unwrap().members[2].tag.clone();
        let report_cands = prepare_config_with_manifest(
            cfg_cands.clone(),
            &BTreeMap::from([
                ("g0.rec.test".into(), "198.51.100.10".into()),
                ("r2.rec.test".into(), "2001:db8::2".into()),
            ]),
            &BTreeSet::from(["a.rec.test".into(), "r1.rec.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: Some(manifest_cands),
                failover: c_cands.failover.as_ref(),
                allow_recovery_fallback: true,
                raw_config_bytes: Some(&c_cands.config),
            },
        )
        .expect("surviving rule-set Recovery R2 must satisfy readiness");
        assert_eq!(
            report_cands.readiness.usable_recovery_tags,
            vec![r2_tag.clone()]
        );
        assert_eq!(
            report_cands.readiness.selected_recovery_tag.as_deref(),
            Some(r2_tag.as_str())
        );
        assert_eq!(
            report_cands.config["elarniRuleSets"]["start"],
            json!({"balancer": "elarni-failover", "member": r2_tag, "set": "elarni-rules-2"})
        );
        let rep_cands_manifest = report_cands.policy_manifest.as_ref().unwrap();
        assert_eq!(
            rep_cands_manifest.required_rule_sets,
            vec!["elarni-rules-2"]
        );
        rep_cands_manifest
            .validate_against_config(&report_cands.config_bytes)
            .expect("re-prepared manifest with pruned rule set and start must validate");

        // 3. When ALL Recovery backups also fail, readiness fails closed despite healthy group member.
        assert_eq!(
            prepare_config_with_manifest(
                cfg_cands,
                &BTreeMap::from([("g0.rec.test".into(), "198.51.100.10".into())]),
                &BTreeSet::from([
                    "a.rec.test".into(),
                    "r1.rec.test".into(),
                    "r2.rec.test".into(),
                ]),
                true,
                &BTreeSet::new(),
                &PrepareOptions {
                    policy_manifest: Some(manifest_cands),
                    failover: c_cands.failover.as_ref(),
                    allow_recovery_fallback: true,
                    raw_config_bytes: Some(&c_cands.config),
                },
            ),
            Err(CompileError::InvalidOutbound)
        );
    }

    #[test]
    fn f2_healthy_main_closes_failed_fixed_and_groups_and_reprepares_valid_manifest() {
        let primary = json!({"outbounds": [vless("main-a", "a.mix.test", "00000000-0000-4000-8000-000000000031")]});
        let fixed_b = vless(
            "fixed-b",
            "fixed.mix.test",
            "00000000-0000-4000-8000-000000000032",
        );
        let m0 = vless("m0", "m0.mix.test", "00000000-0000-4000-8000-000000000033");
        let m1 = vless("m1", "m1.mix.test", "00000000-0000-4000-8000-000000000034");
        let v2 = routes_v2(
            vec![
                rule(0, EffectiveTarget::Server { slot: 0 }, &["full:fixed.test"]),
                rule(1, EffectiveTarget::Group { slot: 0 }, &["full:g0.test"]),
                rule(2, EffectiveTarget::Group { slot: 1 }, &["full:g1.test"]),
                rule(3, EffectiveTarget::Group { slot: 2 }, &["full:g2.test"]),
            ],
            Some(RouteAction::Proxy),
        );
        let rt = policy_runtime(
            vec![srv(0, fixed_b, None), srv(1, m0, None), srv(2, m1, None)],
            vec![
                // Select group 0: selected member 0 (m0) fails while member 1 (m1) survives -> closed, selected cleared!
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![1, 2],
                    selected: Some(0),
                },
                // Fallback group 1: only member m0 fails -> 0 prepared members -> closed!
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![1],
                    selected: None,
                },
                // UrlTest group 2: m0 fails, m1 survives -> remains open!
                PolicyGroupRuntime {
                    slot: 2,
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![1, 2],
                    selected: None,
                },
            ],
        );
        let compiled =
            compile_profile_v2(primary, &v2, 1080, PacketBackend::XrayTun, 1500, &rt, None)
                .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let manifest = compiled.policy_manifest.as_ref().unwrap();

        let report = prepare_config_with_manifest(
            cfg,
            &BTreeMap::from([
                ("a.mix.test".into(), "198.51.100.1".into()),
                ("m1.mix.test".into(), "198.51.100.4".into()),
            ]),
            &BTreeSet::from(["fixed.mix.test".into(), "m0.mix.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: Some(manifest),
                failover: None,
                allow_recovery_fallback: true,
                raw_config_bytes: Some(&compiled.config),
            },
        )
        .expect("healthy main A survives failed optional fixed target and group members");

        assert!(report.readiness.default_ready);
        assert!(report.readiness.primary_usable);
        assert!(!report.readiness.recovery_required);
        assert_eq!(report.readiness.prepared_policy_groups, 1);
        assert_eq!(report.readiness.total_policy_groups, 3);
        assert_eq!(report.closed_groups, vec![0, 1]);
        assert_eq!(report.group_statuses[0].prepared_members, 1);
        assert_eq!(report.group_statuses[0].requested_selected, Some(0));
        assert_eq!(report.group_statuses[0].selected_prepared, Some(false));
        assert!(report.group_statuses[0].closed);
        assert_eq!(report.group_statuses[1].prepared_members, 0);
        assert!(report.group_statuses[1].closed);
        assert_eq!(report.group_statuses[2].prepared_members, 1);
        assert!(!report.group_statuses[2].closed);

        let rep_manifest = report.policy_manifest.as_ref().unwrap();
        assert!(!rep_manifest.groups[0].members[0].prepared);
        assert!(rep_manifest.groups[0].members[1].prepared);
        assert_eq!(rep_manifest.groups[0].selected, None);
        assert!(!rep_manifest.groups[1].members[0].prepared);
        assert!(!rep_manifest.groups[2].members[0].prepared);
        assert!(rep_manifest.groups[2].members[1].prepared);
        assert_eq!(rep_manifest.config_digest, sha256_hex(&report.config_bytes));
        rep_manifest
            .validate_against_config(&report.config_bytes)
            .expect("re-prepared manifest must pass independent validation");
    }

    #[test]
    fn f2_direct_fallback_vs_incidental_direct_and_group_only_placeholder_selectors() {
        let client_primary = json!({"outbounds": [vless("main-a", "a.dir.test", "00000000-0000-4000-8000-000000000041")]});
        let m0 = vless("m0", "m0.dir.test", "00000000-0000-4000-8000-000000000042");
        let m1 = vless("m1", "m1.dir.test", "00000000-0000-4000-8000-000000000043");

        // 1. Incidental Direct rule with Proxy fallback does NOT exempt dead main A.
        let incidental_v2 = routes_v2(
            vec![
                rule(0, EffectiveTarget::Direct, &["full:local.test"]),
                rule(1, EffectiveTarget::Group { slot: 0 }, &["full:g.test"]),
            ],
            Some(RouteAction::Proxy),
        );
        let rt_one = policy_runtime(
            vec![srv(0, m0.clone(), None)],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0],
                selected: None,
            }],
        );
        let c_inc = compile_profile_v2(
            client_primary.clone(),
            &incidental_v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_one,
            None,
        )
        .unwrap();
        let cfg_inc: Value = serde_json::from_slice(&c_inc.config).unwrap();
        assert!(
            c_inc
                .policy_manifest
                .as_ref()
                .unwrap()
                .requires_default_proxy
        );
        assert_eq!(
            prepare_config(
                cfg_inc.clone(),
                &BTreeMap::from([("m0.dir.test".into(), "198.51.100.2".into())]),
                &BTreeSet::from(["a.dir.test".into()]),
                true,
                &BTreeSet::new(),
            ),
            Err(CompileError::InvalidOutbound)
        );
        assert_eq!(
            prepare_config_with_manifest(
                cfg_inc,
                &BTreeMap::from([("m0.dir.test".into(), "198.51.100.2".into())]),
                &BTreeSet::from(["a.dir.test".into()]),
                true,
                &BTreeSet::new(),
                &PrepareOptions {
                    policy_manifest: c_inc.policy_manifest.as_ref(),
                    failover: None,
                    allow_recovery_fallback: true,
                    raw_config_bytes: Some(&c_inc.config),
                },
            ),
            Err(CompileError::InvalidOutbound)
        );

        // 2. Intentional explicit Direct fallback preserves readiness even if unused main A fails.
        let explicit_dir_v2 = routes_v2(
            vec![rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:g.test"],
            )],
            Some(RouteAction::Direct),
        );
        let c_dir = compile_profile_v2(
            client_primary,
            &explicit_dir_v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_one,
            None,
        )
        .unwrap();
        let cfg_dir: Value = serde_json::from_slice(&c_dir.config).unwrap();
        let r_dir = prepare_config_with_manifest(
            cfg_dir,
            &BTreeMap::from([("m0.dir.test".into(), "198.51.100.2".into())]),
            &BTreeSet::from(["a.dir.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: c_dir.policy_manifest.as_ref(),
                failover: None,
                allow_recovery_fallback: true,
                raw_config_bytes: Some(&c_dir.config),
            },
        )
        .expect("explicit Direct fallback remains ready");
        assert!(!r_dir.readiness.requires_default_proxy);
        assert!(r_dir.readiness.explicit_direct_fallback);
        assert!(r_dir.readiness.default_ready);
        assert_eq!(r_dir.readiness.prepared_policy_groups, 1);

        // 3. Group-only profile with unchained freedom primary and placeholder blackhole selectors.
        let freedom_primary =
            json!({"outbounds": [{"tag": "direct-first", "protocol": "freedom", "settings": {}}]});
        let group_only_v2 = routes_v2(
            vec![
                rule(0, EffectiveTarget::Group { slot: 0 }, &["full:g0.test"]),
                rule(1, EffectiveTarget::Group { slot: 1 }, &["full:g1.test"]),
            ],
            Some(RouteAction::Proxy),
        );
        let rt_two = policy_runtime(
            vec![srv(0, m0, None), srv(1, m1, None)],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![0],
                    selected: None,
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![1],
                    selected: None,
                },
            ],
        );
        let c_go = compile_profile_v2(
            freedom_primary,
            &group_only_v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            &rt_two,
            None,
        )
        .unwrap();
        let cfg_go: Value = serde_json::from_slice(&c_go.config).unwrap();
        let manifest_go = c_go.policy_manifest.as_ref().unwrap();
        assert!(!manifest_go.requires_default_proxy);
        let r_go = prepare_config_with_manifest(
            cfg_go,
            &BTreeMap::from([("m0.dir.test".into(), "198.51.100.10".into())]),
            &BTreeSet::from(["m1.dir.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: Some(manifest_go),
                failover: None,
                allow_recovery_fallback: true,
                raw_config_bytes: Some(&c_go.config),
            },
        )
        .expect("group-only freedom profile evaluates group readiness from manifest");
        assert!(!r_go.readiness.requires_default_proxy);
        assert!(r_go.readiness.default_ready);
        assert_eq!(r_go.readiness.prepared_policy_groups, 1);
        assert_eq!(r_go.readiness.total_policy_groups, 2);
        assert_eq!(r_go.closed_groups, vec![1]);
        // Both managed policy balancers retain their exact blackhole placeholder selector!
        let balancers = r_go.config["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 2);
        for bal in balancers {
            assert_eq!(
                bal["selector"],
                json!([format!("elarni-exact:{}", manifest_go.block_tag)])
            );
        }
        r_go.policy_manifest
            .as_ref()
            .unwrap()
            .validate_against_config(&r_go.config_bytes)
            .expect("re-prepared group-only manifest valid");
    }

    #[test]
    fn f2_transitive_chain_propagation_closes_all_dependants_and_marks_outcomes() {
        // Multi-hop chain covering proxySettings.tag, dialerProxy, and xhttp downloadSettings.
        let mut hop_mid = vless(
            "hop-mid",
            "mid.chain.test",
            "00000000-0000-4000-8000-000000000051",
        );
        hop_mid["streamSettings"]["network"] = json!("xhttp");
        hop_mid["streamSettings"]["xhttpSettings"] = json!({
            "downloadSettings": {
                "address": "dl.chain.test",
                "port": 443,
                "sockopt": {"dialerProxy": "hop-leaf"}
            }
        });
        let mut top = vless(
            "top-proxy",
            "top.chain.test",
            "00000000-0000-4000-8000-000000000052",
        );
        top["proxySettings"] = json!({"tag": "hop-mid"});
        let leaf = vless(
            "hop-leaf",
            "leaf.chain.test",
            "00000000-0000-4000-8000-000000000053",
        );

        let cfg = json!({
            "outbounds": [top, hop_mid, leaf],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "top-proxy"}]}
        });

        let diag = evaluate_prepare_config(
            cfg.clone(),
            &BTreeMap::from([("mid.chain.test".into(), "198.51.100.5".into())]),
            &BTreeSet::from(["leaf.chain.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions::default(),
        )
        .unwrap();
        assert!(!diag.readiness.default_ready);
        assert_eq!(
            diag.closed_outbounds,
            vec!["hop-leaf", "hop-mid", "top-proxy"]
        );
        assert_eq!(by_tag(&diag.config, "hop-leaf")["protocol"], "blackhole");
        assert_eq!(by_tag(&diag.config, "hop-mid")["protocol"], "blackhole");
        assert_eq!(by_tag(&diag.config, "top-proxy")["protocol"], "blackhole");

        let status_for = |host: &str| {
            diag.path_outcomes
                .iter()
                .find(|o| o.host == host)
                .unwrap()
                .status
        };
        assert_eq!(
            status_for("leaf.chain.test"),
            EndpointPreparationStatus::Failed
        );
        assert_eq!(
            status_for("mid.chain.test"),
            EndpointPreparationStatus::ClosedByDependency
        );
        assert_eq!(
            status_for("dl.chain.test"),
            EndpointPreparationStatus::ClosedByDependency
        );
        assert_eq!(
            status_for("top.chain.test"),
            EndpointPreparationStatus::ClosedByDependency
        );

        // When leaf succeeds, non-physical inner hops report `Skipped` and physical endpoints `Prepared`.
        let ok = prepare_config_with_manifest(
            cfg,
            &BTreeMap::from([
                ("mid.chain.test".into(), "198.51.100.5".into()),
                ("leaf.chain.test".into(), "198.51.100.6".into()),
            ]),
            &BTreeSet::new(),
            true,
            &BTreeSet::new(),
            &PrepareOptions::default(),
        )
        .expect("healthy chain prepares");
        assert!(ok.readiness.default_ready);
        assert!(ok.readiness.primary_usable);
        assert!(ok.closed_outbounds.is_empty());
        assert_eq!(
            ok.path_outcomes
                .iter()
                .find(|o| o.host == "top.chain.test")
                .unwrap()
                .status,
            EndpointPreparationStatus::Skipped
        );
        assert_eq!(
            ok.path_outcomes
                .iter()
                .find(|o| o.host == "leaf.chain.test")
                .unwrap()
                .status,
            EndpointPreparationStatus::Prepared
        );

        // Also cover tlsSettings.echSockopt.dialerProxy closing a physical outbound by dependency.
        let mut ech_outer = vless(
            "ech-outer",
            "outer.ech.test",
            "00000000-0000-4000-8000-000000000054",
        );
        ech_outer["streamSettings"]["tlsSettings"]["echSockopt"] =
            json!({"dialerProxy": "ech-hop"});
        let ech_hop = vless(
            "ech-hop",
            "hop.ech.test",
            "00000000-0000-4000-8000-000000000055",
        );
        let ech_cfg = json!({"outbounds": [ech_outer, ech_hop]});
        let ech_diag = evaluate_prepare_config(
            ech_cfg,
            &BTreeMap::from([("outer.ech.test".into(), "198.51.100.7".into())]),
            &BTreeSet::from(["hop.ech.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions::default(),
        )
        .unwrap();
        assert!(!ech_diag.readiness.default_ready);
        assert_eq!(ech_diag.closed_outbounds, vec!["ech-hop", "ech-outer"]);
        assert_eq!(
            ech_diag
                .path_outcomes
                .iter()
                .find(|o| o.host == "outer.ech.test")
                .unwrap()
                .status,
            EndpointPreparationStatus::ClosedByDependency
        );
    }

    #[test]
    fn per_path_same_hostname_different_mappings_pin_and_fail_independently() {
        let primary = json!({
            "dns": {"hosts": {"edge.shared.test": "198.51.100.1"}},
            "outbounds": [vless("main-a", "edge.shared.test", "00000000-0000-4000-8000-000000000061")]
        });
        let fixed_same_host = PolicyServerTarget {
            slot: 0,
            server: json!({
                "dns": {"hosts": {"edge.shared.test": "198.51.100.2"}},
                "outbounds": [vless("fixed-b", "edge.shared.test", "00000000-0000-4000-8000-000000000062")]
            }),
            preferred_ip: Some(PreferredIp::Ipv4),
            dns_hosts: BTreeMap::new(),
        };
        let v2 = routes_v2(
            vec![rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:office.test"],
            )],
            Some(RouteAction::Proxy),
        );
        let rt = policy_runtime(vec![fixed_same_host], vec![]);
        let compiled =
            compile_profile_v2(primary, &v2, 1080, PacketBackend::XrayTun, 1500, &rt, None)
                .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let manifest = compiled.policy_manifest.as_ref().unwrap();
        let ep_a = compiled
            .endpoints
            .iter()
            .find(|e| e.owner_kind == EndpointOwnerKind::DefaultPrimary)
            .unwrap();
        let ep_b = compiled
            .endpoints
            .iter()
            .find(|e| e.owner_kind == EndpointOwnerKind::PolicyFixed)
            .unwrap();
        assert_eq!(ep_a.host, "edge.shared.test");
        assert_eq!(ep_b.host, "edge.shared.test");
        assert_ne!(ep_a.address_path, ep_b.address_path);
        assert_eq!(ep_a.addresses, vec!["198.51.100.1"]);
        assert_eq!(ep_b.addresses, vec!["198.51.100.2"]);

        let opts = PrepareOptions {
            policy_manifest: Some(manifest),
            failover: None,
            allow_recovery_fallback: true,
            raw_config_bytes: Some(&compiled.config),
        };

        // 1. Independent per-path pinning to distinct IPs.
        let both_pinned = prepare_config_with_manifest(
            cfg.clone(),
            &BTreeMap::from([
                (ep_a.address_path.clone(), "198.51.100.1".into()),
                (ep_b.address_path.clone(), "198.51.100.2".into()),
            ]),
            &BTreeSet::new(),
            true,
            &BTreeSet::new(),
            &opts,
        )
        .unwrap();
        assert_eq!(
            both_pinned.config.pointer(&ep_a.address_path),
            Some(&json!("198.51.100.1"))
        );
        assert_eq!(
            both_pinned.config.pointer(&ep_b.address_path),
            Some(&json!("198.51.100.2"))
        );

        // 2. Failing only path B closes ONLY B while keeping path A pinned and live.
        let b_failed = prepare_config_with_manifest(
            cfg.clone(),
            &BTreeMap::from([(ep_a.address_path.clone(), "198.51.100.1".into())]),
            &BTreeSet::from([ep_b.address_path.clone()]),
            true,
            &BTreeSet::new(),
            &opts,
        )
        .unwrap();
        assert!(b_failed.readiness.default_ready);
        assert_eq!(
            b_failed.config.pointer(&ep_a.address_path),
            Some(&json!("198.51.100.1"))
        );
        assert_eq!(
            by_tag(&b_failed.config, &ep_b.outbound_tag)["protocol"],
            "blackhole"
        );
        assert_eq!(b_failed.closed_outbounds, vec![ep_b.outbound_tag.clone()]);

        // 3. Explicit per-path resolution for A beats coarse host-level unavailability for shared host!
        let coarse_unavail = prepare_config_with_manifest(
            cfg,
            &BTreeMap::from([(ep_a.address_path.clone(), "198.51.100.1".into())]),
            &BTreeSet::from(["edge.shared.test".into()]),
            true,
            &BTreeSet::new(),
            &opts,
        )
        .unwrap();
        assert!(coarse_unavail.readiness.default_ready);
        assert_eq!(
            coarse_unavail.config.pointer(&ep_a.address_path),
            Some(&json!("198.51.100.1"))
        );
        assert_eq!(
            by_tag(&coarse_unavail.config, &ep_b.outbound_tag)["protocol"],
            "blackhole"
        );

        // 4. Per-path pin_hosts with pin=false pins ONLY the matching path.
        let plain_cfg = json!({
            "outbounds": [
                vless("first", "edge.shared.test", "00000000-0000-4000-8000-000000000063"),
                vless("second", "edge.shared.test", "00000000-0000-4000-8000-000000000064")
            ]
        });
        let selective = prepare_config_with_manifest(
            plain_cfg,
            &BTreeMap::from([
                (
                    "/outbounds/0/settings/address".into(),
                    "198.51.100.11".into(),
                ),
                (
                    "/outbounds/1/settings/address".into(),
                    "198.51.100.22".into(),
                ),
            ]),
            &BTreeSet::new(),
            false,
            &BTreeSet::from(["/outbounds/0/settings/address".into()]),
            &PrepareOptions::default(),
        )
        .unwrap();
        assert_eq!(
            selective.config["outbounds"][0]["settings"]["address"],
            "198.51.100.11"
        );
        assert_eq!(
            selective.config["outbounds"][1]["settings"]["address"],
            "edge.shared.test"
        );
        assert!(selective.path_outcomes[0].pinned);
        assert!(!selective.path_outcomes[1].pinned);
        assert_eq!(
            selective.path_outcomes[1].resolved_address.as_deref(),
            Some("198.51.100.22")
        );
    }

    #[test]
    fn f3_repreparation_from_immutable_original_restores_member_and_changes_digest_even_with_same_ip_union()
     {
        let primary = json!({"outbounds": [vless("main-a", "a.f3.test", "00000000-0000-4000-8000-000000000071")]});
        let member_b = vless("mem-b", "b.f3.test", "00000000-0000-4000-8000-000000000072");
        let v2 = routes_v2(
            vec![
                rule(0, EffectiveTarget::Group { slot: 0 }, &["full:manual.test"]),
                rule(1, EffectiveTarget::Group { slot: 1 }, &["full:auto.test"]),
            ],
            Some(RouteAction::Proxy),
        );
        let rt = policy_runtime(
            vec![srv(0, member_b, None)],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0],
                    selected: Some(0),
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![0],
                    selected: None,
                },
            ],
        );
        let compiled =
            compile_profile_v2(primary, &v2, 1080, PacketBackend::XrayTun, 1500, &rt, None)
                .unwrap();
        let immutable_cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let immutable_manifest = compiled.policy_manifest.as_ref().unwrap();
        let member_tag = immutable_manifest.groups[0].members[0].tag.clone();
        let opts = PrepareOptions {
            policy_manifest: Some(immutable_manifest),
            failover: None,
            allow_recovery_fallback: true,
            raw_config_bytes: Some(&compiled.config),
        };

        // Run 1: A resolves to 198.51.100.1, B unavailable (address union = {198.51.100.1}).
        let run1 = prepare_config_with_manifest(
            immutable_cfg.clone(),
            &BTreeMap::from([("a.f3.test".into(), "198.51.100.1".into())]),
            &BTreeSet::from(["b.f3.test".into()]),
            true,
            &BTreeSet::new(),
            &opts,
        )
        .expect("run 1 prepares with B closed");
        assert_eq!(by_tag(&run1.config, &member_tag)["protocol"], "blackhole");
        assert_eq!(run1.closed_groups, vec![0, 1]);
        let m1 = run1.policy_manifest.as_ref().unwrap();
        assert!(!m1.groups[0].members[0].prepared);
        assert_eq!(m1.groups[0].selected, None);
        assert!(!m1.groups[1].members[0].prepared);
        m1.validate_against_config(&run1.config_bytes).unwrap();

        // Run 2: Re-prepare the SAME immutable config when B recovers to the EXACT SAME IP
        // 198.51.100.1 (address union is STILL {198.51.100.1}, F3 #5!).
        let run2 = prepare_config_with_manifest(
            immutable_cfg.clone(),
            &BTreeMap::from([
                ("a.f3.test".into(), "198.51.100.1".into()),
                ("b.f3.test".into(), "198.51.100.1".into()),
            ]),
            &BTreeSet::new(),
            true,
            &BTreeSet::new(),
            &opts,
        )
        .expect("run 2 restores B from immutable original");
        assert_eq!(by_tag(&run2.config, &member_tag)["protocol"], "vless");
        assert_eq!(
            by_tag(&run2.config, &member_tag)["settings"]["address"],
            "198.51.100.1"
        );
        assert!(run2.closed_groups.is_empty());
        assert!(run2.closed_outbounds.is_empty());
        let m2 = run2.policy_manifest.as_ref().unwrap();
        assert!(m2.groups[0].members[0].prepared);
        assert_eq!(m2.groups[0].selected, Some(0));
        assert!(m2.groups[1].members[0].prepared);
        m2.validate_against_config(&run2.config_bytes).unwrap();

        // Digests must differ between Run 1 and Run 2 despite identical IP union, and be deterministic.
        assert_ne!(run1.preparation_digest, run2.preparation_digest);
        assert_ne!(m1.config_digest, m2.config_digest);
        assert_eq!(run2.preparation_digest.len(), 64);

        let run3 = prepare_config_with_manifest(
            immutable_cfg,
            &BTreeMap::from([
                ("a.f3.test".into(), "198.51.100.1".into()),
                ("b.f3.test".into(), "198.51.100.1".into()),
            ]),
            &BTreeSet::new(),
            true,
            &BTreeSet::new(),
            &opts,
        )
        .unwrap();
        assert_eq!(run2.preparation_digest, run3.preparation_digest);
    }

    #[test]
    fn r1_f4_invalid_path_resolution_never_overrides_host_unavailability() {
        let cfg = json!({
            "outbounds": [vless("main-a", "a.test", "00000000-0000-4000-8000-000000000091")]
        });
        let eps = profile_endpoints(&cfg).unwrap();
        let path_a = eps[0].address_path.clone();
        assert_eq!(eps[0].domain_strategy, "AsIs");

        // Bogus non-IP resolution for `address_path` must NOT suppress host-level `unavailable`.
        let eval = evaluate_prepare_config(
            cfg.clone(),
            &BTreeMap::from([(path_a.clone(), "bogus".into())]),
            &BTreeSet::from(["a.test".into()]),
            false,
            &BTreeSet::new(),
            &PrepareOptions::default(),
        )
        .unwrap();
        assert!(!eval.readiness.default_ready);
        assert!(!eval.readiness.primary_usable);
        assert_eq!(eval.closed_outbounds, vec!["main-a"]);
        assert_eq!(
            eval.path_outcomes[0].status,
            EndpointPreparationStatus::Failed
        );
        assert_eq!(eval.path_outcomes[0].reason.as_deref(), Some("unavailable"));
        assert_eq!(eval.path_outcomes[0].resolved_address, None);
        assert_eq!(
            prepare_config_with_manifest(
                cfg.clone(),
                &BTreeMap::from([(path_a.clone(), "bogus".into())]),
                &BTreeSet::from(["a.test".into()]),
                false,
                &BTreeSet::new(),
                &PrepareOptions::default(),
            ),
            Err(CompileError::InvalidOutbound)
        );

        // A valid IP at `address_path` still overrides host-level unavailability cleanly.
        let ok = prepare_config_with_manifest(
            cfg,
            &BTreeMap::from([(path_a, "198.51.100.77".into())]),
            &BTreeSet::from(["a.test".into()]),
            false,
            &BTreeSet::new(),
            &PrepareOptions::default(),
        )
        .expect("valid IP at address_path overrides host unavailability");
        assert!(ok.readiness.default_ready);
        assert!(ok.readiness.primary_usable);
        assert_eq!(
            ok.path_outcomes[0].status,
            EndpointPreparationStatus::Prepared
        );
        assert_eq!(
            ok.path_outcomes[0].resolved_address.as_deref(),
            Some("198.51.100.77")
        );
    }

    #[test]
    fn clash_capability_gated_elarni_groups_parity_and_gating() {
        use super::node;
        use crate::catalog::{node_identity, node_identity_digest};
        use crate::profile::{ImportedGroupType, ImportedPolicyGroup, validate_elarni_groups};
        use crate::subscription::{MergeRequest, SubscriptionError, merge};

        let valid_auto = json!({
            "outbounds": [
                node("one", "one.example.com"),
                node("two", "two.example.com"),
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}},
                {"tag": "FB", "protocol": "blackhole", "settings": {}},
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
                {"tag": "REJECT", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "AUTO", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 300, "toleranceMs": 50},
                {"name": "FB", "type": "fallback", "options": ["two", "one"], "intervalSeconds": 60},
                {"name": "PROXY", "type": "select", "options": ["AUTO", "FB", "DIRECT", "REJECT"], "selected": "AUTO"}
            ]
        });
        let valid_select = json!({
            "outbounds": [
                node("one", "one.example.com"),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["one", "DIRECT"], "selected": "one"}
            ]
        });

        // 1. Capability disabled (0) rejects automatic elarniGroups consistently across profile,
        //    compile_profile (PR 24 does not execute imported auto groups), catalog, and subscription merge,
        //    while existing select profiles keep working identically.
        assert!(validate_elarni_groups(&valid_auto, 0).is_err());
        assert!(
            compile_profile(
                valid_auto.clone(),
                None,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
                None,
            )
            .is_err()
        );
        assert!(validate_elarni_groups(&valid_select, 0).is_ok());
        assert!(
            compile_profile(
                valid_select.clone(),
                None,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
                None,
            )
            .is_ok()
        );

        // Out-of-range capability versions fail closed.
        for bad_ver in [2_u32, 99] {
            assert!(validate_elarni_groups(&valid_select, bad_ver).is_err());
            assert!(validate_elarni_groups(&valid_auto, bad_ver).is_err());
        }

        // 2. Enabled (1) parses exact typed provider-local DTOs and catalog identities preserve
        //    automatic group strategy/interval/tolerance without stripping forged selected fields.
        let parsed = validate_elarni_groups(&valid_auto, 1).expect("v1 auto groups valid");
        assert_eq!(
            parsed,
            vec![
                ImportedPolicyGroup {
                    name: "AUTO".into(),
                    kind: ImportedGroupType::UrlTest,
                    options: vec!["one".into(), "two".into()],
                    selected: None,
                    interval_seconds: Some(300),
                    tolerance_ms: Some(50),
                },
                ImportedPolicyGroup {
                    name: "FB".into(),
                    kind: ImportedGroupType::Fallback,
                    options: vec!["two".into(), "one".into()],
                    selected: None,
                    interval_seconds: Some(60),
                    tolerance_ms: None,
                },
                ImportedPolicyGroup {
                    name: "PROXY".into(),
                    kind: ImportedGroupType::Select,
                    options: vec!["AUTO".into(), "FB".into(), "DIRECT".into(), "REJECT".into()],
                    selected: Some("AUTO".into()),
                    interval_seconds: None,
                    tolerance_ms: None,
                },
            ]
        );
        let mut tweaked = valid_auto.clone();
        tweaked["elarniGroups"][0]["toleranceMs"] = json!(100);
        validate_elarni_groups(&tweaked, 1).unwrap();
        assert_ne!(
            node_identity(valid_auto.clone()),
            node_identity(tweaked.clone())
        );
        assert_ne!(
            node_identity_digest(&valid_auto),
            node_identity_digest(&tweaked)
        );
        let mut forged_sel = valid_auto.clone();
        forged_sel["elarniGroups"][0]["selected"] = json!("one");
        assert_ne!(node_identity(valid_auto.clone()), node_identity(forged_sel));

        // 3. subscription::merge gates raw elarniGroups (default 0 rejects whole merge without partial
        //    replacement; v1 accepts valid auto groups and never writes manual overrides onto them).
        let merge_req = |ver: Option<u32>, imported: Vec<Value>, previous: Vec<Value>| {
            let mut payload = json!({
                "previous": previous,
                "imported": imported,
                "now": 100.0,
            });
            if let Some(v) = ver {
                payload["policyGroupImportVersion"] = json!(v);
            }
            serde_json::from_value::<MergeRequest>(payload).unwrap()
        };
        let auto_imported = json!({"format": "xrayProfile", "config": valid_auto, "name": "Auto"});
        let sel_imported =
            json!({"format": "xrayProfile", "config": valid_select, "name": "Select"});
        assert_eq!(
            merge(merge_req(
                None,
                vec![sel_imported.clone(), auto_imported.clone()],
                vec![]
            ))
            .err(),
            Some(SubscriptionError::Invalid("elarniGroups"))
        );
        assert_eq!(
            merge(merge_req(Some(2), vec![sel_imported.clone()], vec![])).err(),
            Some(SubscriptionError::Invalid("policyGroupImportVersion"))
        );
        let prev_with_overrides = json!({
            "id": "p1",
            "format": "xrayProfile",
            "config": valid_auto,
            "name": "Auto",
            "groupOverrides": {"AUTO": "two", "FB": "one", "PROXY": "FB"}
        });
        let merged = merge(merge_req(
            Some(1),
            vec![auto_imported],
            vec![prev_with_overrides],
        ))
        .expect("v1 merge accepts valid automatic elarniGroups");
        let updated = merged.nodes[0]
            .config
            .as_ref()
            .expect("PROXY override applied");
        assert!(updated["elarniGroups"][0].get("selected").is_none());
        assert!(updated["elarniGroups"][1].get("selected").is_none());
        assert_eq!(updated["elarniGroups"][2]["selected"], json!("FB"));

        // 4. Exhaustive negative matrix under v1 (Go/Rust parity).
        let mut chained_dialer = node("one", "one.example.com");
        chained_dialer["streamSettings"] = json!({"sockopt": {"dialerProxy": "two"}});
        let mut chained_dl = node("one", "one.example.com");
        chained_dl["streamSettings"] = json!({
            "network": "xhttp",
            "sockopt": {"penetrate": true},
            "xhttpSettings": {"extra": {"downloadSettings": {"sockopt": {"dialerProxy": "two"}}}}
        });
        let mut chained_proxy_set = node("one", "one.example.com");
        chained_proxy_set["proxySettings"] = json!({"tag": "two"});
        let mut dials_auto = node("two", "two.example.com");
        dials_auto["streamSettings"] = json!({"sockopt": {"dialerProxy": "A"}});

        let rejected_values: &[(&str, Value)] = &[
            (
                "interval below 60",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "intervalSeconds": 59}]}),
            ),
            (
                "interval above 3600",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "fallback", "options": ["one"], "intervalSeconds": 3601}]}),
            ),
            (
                "interval float",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "intervalSeconds": 300.0}]}),
            ),
            (
                "tolerance negative",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "toleranceMs": -1}]}),
            ),
            (
                "tolerance above max",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "toleranceMs": 60001}]}),
            ),
            (
                "tolerance on fallback",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "fallback", "options": ["one"], "toleranceMs": 50}]}),
            ),
            (
                "selected on auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "selected": "one"}]}),
            ),
            (
                "forged url field",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "url": "https://evil.invalid/204"}]}),
            ),
            (
                "forged lazy field",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"], "lazy": true}]}),
            ),
            (
                "unsupported strategy",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "load-balance", "options": ["one"]}]}),
            ),
            (
                "DIRECT in auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "DIRECT", "protocol": "freedom"}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one", "DIRECT"]}]}),
            ),
            (
                "REJECT in fallback",
                json!({"outbounds": [node("one", "a.test"), {"tag": "REJECT", "protocol": "blackhole"}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "fallback", "options": ["one", "REJECT"]}]}),
            ),
            (
                "nested group in auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "S", "protocol": "blackhole"}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "S", "type": "select", "options": ["one"], "selected": "one"}, {"name": "A", "type": "url-test", "options": ["S"]}]}),
            ),
            (
                "dup option in auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one", "one"]}]}),
            ),
            (
                "non-blackhole placeholder",
                json!({"outbounds": [node("one", "a.test"), node("A", "b.test")], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "dangling outbound",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one", "missing"]}]}),
            ),
            (
                "unselected hidden cycle",
                json!({"outbounds": [node("one", "a.test"), {"tag": "P", "protocol": "blackhole"}, {"tag": "C1", "protocol": "blackhole"}, {"tag": "C2", "protocol": "blackhole"}], "elarniGroups": [{"name": "P", "type": "select", "options": ["one", "C1"], "selected": "one"}, {"name": "C1", "type": "select", "options": ["C2"], "selected": "C2"}, {"name": "C2", "type": "select", "options": ["C1"], "selected": "C1"}]}),
            ),
            (
                "chained dialerProxy",
                json!({"outbounds": [chained_dialer, node("two", "b.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "chained penetrate download",
                json!({"outbounds": [chained_dl, node("two", "b.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "chained proxySettings",
                json!({"outbounds": [chained_proxy_set, node("two", "b.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "fallback", "options": ["one"]}]}),
            ),
            (
                "dialer targets auto",
                json!({"outbounds": [node("one", "a.test"), dials_auto, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "balancer wildcard auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}], "routing": {"balancers": [{"tag": "b", "selector": [""]}]}}),
            ),
            (
                "balancer fallback auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}], "routing": {"balancers": [{"tag": "b", "selector": ["one"], "fallbackTag": "A"}]}}),
            ),
            (
                "observatory wildcard auto",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}], "observatory": {"subjectSelector": [""]}}),
            ),
            (
                "reserved exact tag",
                json!({"outbounds": [node("one", "a.test"), {"tag": "elarni-exact:a", "protocol": "blackhole"}], "elarniGroups": [{"name": "elarni-exact:a", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "forged cap top-level",
                json!({"policyGroupImportVersion": 1, "outbounds": [node("one", "a.test")]}),
            ),
            (
                "forged consent nested",
                json!({"outbounds": [node("one", "a.test")], "routing": {"allowBuiltinProbeSubstitution": true}}),
            ),
            (
                "forged clashCap",
                json!({"clashGroupImport": 1, "outbounds": [node("one", "a.test")]}),
            ),
            (
                "miscased elarniGroups",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "ElarniGroups": [{"name": "A", "type": "select", "options": ["one"], "selected": "one"}]}),
            ),
            (
                "nested elarniGroups",
                json!({"outbounds": [node("one", "a.test")], "routing": {"elarniGroups": []}}),
            ),
        ];
        for (name, bad) in rejected_values {
            assert!(
                validate_elarni_groups(bad, 1).is_err(),
                "invalid raw JSON case {name} unexpectedly passed validate_elarni_groups"
            );
        }
        // Duplicate JSON keys inside raw JSON elarniGroups are rejected by the strict merge request.
        let once = r#"{"outbounds":[{"tag":"one","protocol":"vless","settings":{"address":"a.test","port":443}},{"tag":"A","protocol":"blackhole"}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}"#;
        let twice = once.replace(r#""type":"#, r#""type":"select","type":"#);
        let raw_merge = |config: &str| {
            let request = format!(
                r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyVersion":1,"policyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{config},"name":"Auto"}}],"now":100.0}}}}"#
            );
            crate::test_support::ffi_raw(request.as_bytes()).0
        };
        assert_eq!(raw_merge(once), crate::ffi::ELARNI_STATUS_OK);
        assert_eq!(
            raw_merge(&twice),
            crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT
        );

        // StrictMergeRequest (`policyVersion: 1`) rejects explicit null and unknown values for
        // policyGroupImportVersion and gates raw automatic elarniGroups identically.
        let ffi_merge = |payload: Value| -> (u32, Value) {
            let req =
                json!({"schemaVersion": 1, "operation": "subscriptionMerge", "payload": payload});
            let bytes = serde_json::to_vec(&req).unwrap();
            let handle = crate::ffi::elarni_handle_new();
            let mut out = crate::ffi::ElarniBuffer::default();
            let status = unsafe {
                crate::ffi::elarni_request(handle, bytes.as_ptr(), bytes.len(), &mut out)
            };
            let reply: Value = if !out.data.is_null() {
                let slice = unsafe { std::slice::from_raw_parts(out.data, out.len) };
                serde_json::from_slice(slice).unwrap()
            } else {
                Value::Null
            };
            unsafe {
                crate::ffi::elarni_buffer_free(out);
                crate::ffi::elarni_handle_free(handle);
            }
            (status, reply)
        };
        let (st_null, _) = ffi_merge(json!({
            "policyVersion": 1,
            "policyGroupImportVersion": null,
            "previous": [],
            "imported": [sel_imported.clone()],
            "now": 100.0
        }));
        assert_eq!(st_null, crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT);
        let (st_dis, _) = ffi_merge(json!({
            "policyVersion": 1,
            "previous": [],
            "imported": [{"format": "xrayProfile", "config": valid_auto.clone(), "name": "Auto"}],
            "now": 100.0
        }));
        assert_eq!(st_dis, crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT);
        let (st_ok, reply_ok) = ffi_merge(json!({
            "policyVersion": 1,
            "policyGroupImportVersion": 1,
            "previous": [],
            "imported": [{"format": "xrayProfile", "config": valid_auto, "name": "Auto"}],
            "now": 100.0
        }));
        assert_eq!(st_ok, crate::ffi::ELARNI_STATUS_OK, "{reply_ok}");
    }

    #[test]
    fn pr24_round1_refused_bypass_duplicate_keys_and_reserved_tag_parity() {
        use super::node;
        use crate::profile::validate_elarni_groups;

        let ffi_raw = |raw: &str| -> (u32, Value) {
            let bytes = raw.as_bytes();
            let handle = crate::ffi::elarni_handle_new();
            let mut out = crate::ffi::ElarniBuffer::default();
            let status = unsafe {
                crate::ffi::elarni_request(handle, bytes.as_ptr(), bytes.len(), &mut out)
            };
            let reply: Value = if !out.data.is_null() {
                let slice = unsafe { std::slice::from_raw_parts(out.data, out.len) };
                serde_json::from_slice(slice).unwrap()
            } else {
                Value::Null
            };
            unsafe {
                crate::ffi::elarni_buffer_free(out);
                crate::ffi::elarni_handle_free(handle);
            }
            (status, reply)
        };
        let ffi_merge_val = |payload: Value| -> (u32, Value) {
            let req =
                json!({"schemaVersion": 1, "operation": "subscriptionMerge", "payload": payload});
            ffi_raw(&serde_json::to_string(&req).unwrap())
        };

        let valid_plain = json!({"outbounds": [node("one", "one.example.com")]});
        let valid_auto = json!({
            "outbounds": [
                node("one", "one.example.com"),
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "AUTO", "type": "url-test", "options": ["one"], "intervalSeconds": 300}
            ]
        });
        let malformed_auto = json!({
            "outbounds": [
                node("one", "one.example.com"),
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "AUTO", "type": "url-test", "options": ["one", "DIRECT"], "intervalSeconds": 300}
            ]
        });

        // Finding 2B: refused: true automatic-group profile must fail the whole merge (both ordinary
        // and strict policyVersion=1), never succeeding with 1 accepted node.
        for policy_ver in [None, Some(1u32)] {
            let mut payload = json!({
                "previous": [],
                "imported": [
                    {"format": "xrayProfile", "config": valid_plain.clone(), "name": "Good"},
                    {"format": "xrayProfile", "config": valid_auto.clone(), "name": "Auto", "refused": true}
                ],
                "now": 100.0
            });
            if let Some(pv) = policy_ver {
                payload["policyVersion"] = json!(pv);
            }
            let (st, reply) = ffi_merge_val(payload);
            assert_eq!(
                st,
                crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT,
                "refused auto at v0 (policyVersion={policy_ver:?}) bypassed merge: {reply}"
            );

            let mut malformed_payload = json!({
                "policyGroupImportVersion": 1,
                "previous": [],
                "imported": [
                    {"format": "xrayProfile", "config": valid_plain.clone(), "name": "Good"},
                    {"format": "xrayProfile", "config": malformed_auto.clone(), "name": "BadAuto", "refused": true}
                ],
                "now": 100.0
            });
            if let Some(pv) = policy_ver {
                malformed_payload["policyVersion"] = json!(pv);
            }
            let (st_bad, reply_bad) = ffi_merge_val(malformed_payload);
            assert_eq!(
                st_bad,
                crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT,
                "refused malformed auto at v1 (policyVersion={policy_ver:?}) bypassed merge: {reply_bad}"
            );
        }
        // Telegram-formatted node smuggling elarniGroups (refused or accepted) fails whole merge.
        let (st_tg, reply_tg) = ffi_merge_val(json!({
            "previous": [],
            "imported": [
                {"format": "xrayProfile", "config": valid_plain.clone(), "name": "Good"},
                {"format": "telegram", "config": valid_auto.clone(), "name": "Smuggle", "refused": true}
            ],
            "now": 100.0
        }));
        assert_eq!(
            st_tg,
            crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT,
            "{reply_tg}"
        );
        // Ordinary refused node without elarniGroups (even with a compiler-rejected field like script)
        // continues to be skipped cleanly.
        let (st_refused_ok, reply_refused_ok) = ffi_merge_val(json!({
            "previous": [],
            "imported": [
                {"format": "xrayProfile", "config": valid_plain.clone(), "name": "Good"},
                {"format": "xrayProfile", "config": {"outbounds": [node("two", "two.example.com")], "routing": {"script": "return 1"}}, "name": "Refused", "refused": true}
            ],
            "selected": null,
            "now": 100.0
        }));
        assert_eq!(
            st_refused_ok,
            crate::ffi::ELARNI_STATUS_OK,
            "{reply_refused_ok}"
        );
        assert_eq!(reply_refused_ok["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(reply_refused_ok["skipped"]["count"], json!(1));

        // Finding 3B: ordinary AND strict subscriptionMerge reject duplicate/case-folded keys from raw bytes.
        let valid_auto_str = serde_json::to_string(&valid_auto).unwrap();
        let dup_type_cfg = r#"{"outbounds":[{"tag":"one","protocol":"vless","settings":{"vnext":[{"address":"one.example.com","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]}},{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","type":"select","options":["one"],"selected":"one"}]}"#;
        let folded_type_cfg = r#"{"outbounds":[{"tag":"one","protocol":"vless","settings":{"vnext":[{"address":"one.example.com","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]}},{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","Type":"select","options":["one"],"selected":"one"}]}"#;
        let dup_requests = [
            (
                "ordinary dup policyGroupImportVersion",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyGroupImportVersion":0,"policyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{valid_auto_str},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "ordinary miscased PolicyGroupImportVersion",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"PolicyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{valid_auto_str},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "ordinary dup elarniGroups type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"previous":[],"imported":[{{"format":"xrayProfile","config":{dup_type_cfg},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "ordinary folded elarniGroups Type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"previous":[],"imported":[{{"format":"xrayProfile","config":{folded_type_cfg},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "ordinary dup outer payload",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyGroupImportVersion":0,"previous":[],"imported":[],"now":100.0}},"payload":{{"policyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{valid_auto_str},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "ordinary case-folded outer Payload",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyGroupImportVersion":0,"previous":[],"imported":[],"now":100.0}},"Payload":{{"policyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{valid_auto_str},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "strict dup policyGroupImportVersion",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyVersion":1,"policyGroupImportVersion":0,"policyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{valid_auto_str},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "strict dup elarniGroups type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{dup_type_cfg},"name":"Auto"}}],"now":100.0}}}}"#
                ),
            ),
            (
                "ordinary compileProfile dup elarniGroups type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"compileProfile","payload":{{"profile":{dup_type_cfg},"socksPort":1080,"tunMtu":1500}}}}"#
                ),
            ),
            (
                "ordinary compileProfile positional array with dup elarniGroups type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"compileProfile","payload":[{dup_type_cfg},null,1080,"nativeTun2Proxy",1500,{{}},null]}}"#
                ),
            ),
            (
                "ordinary compileProfile dup profile field auto then ordinary",
                format!(
                    r#"{{"schemaVersion":1,"operation":"compileProfile","payload":{{"profile":{valid_auto_str},"profile":{{"outbounds":[{{"tag":"one","protocol":"vless","settings":{{"vnext":[{{"address":"one.example.com","port":443,"users":[{{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}}]}}]}}}}]}},"socksPort":1080,"tunMtu":1500}}}}"#
                ),
            ),
            (
                "ordinary directSources dup elarniGroups type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"directSources","payload":{{"profile":{dup_type_cfg},"socksPort":1080,"tunMtu":1500}}}}"#
                ),
            ),
            (
                "ordinary directSources positional array with dup elarniGroups type",
                format!(
                    r#"{{"schemaVersion":1,"operation":"directSources","payload":[{dup_type_cfg},null,1080,"nativeTun2Proxy",1500,{{}},null]}}"#
                ),
            ),
        ];
        for (name, raw) in dup_requests {
            let (st, reply) = ffi_raw(&raw);
            assert_eq!(
                st,
                crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT,
                "duplicate-key case {name} unexpectedly succeeded: {reply}"
            );
        }

        // Finding 5: identical reserved outbound tags (elarni-policy-* and elarni-exact:* case-folded)
        // across every outbound (including unreferenced additional outbounds and empty elarniGroups)
        // and canonical key casing parity with Go.
        let parity_rejected: &[(&str, Value)] = &[
            (
                "extra outbound elarni-exact:x",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}, {"tag": "elarni-exact:x", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound ELARNI-EXACT:x",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}, {"tag": "ELARNI-EXACT:x", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound elarni-policy-x",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}, {"tag": "elarni-policy-x", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound ELARNI-POLICY-x",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}, {"tag": "ELARNI-POLICY-x", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound unicode dotted-I tag",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}, {"tag": "elarn\u{0130}-pol\u{0130}cy-x", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "empty elarniGroups elarni-exact:x",
                json!({"outbounds": [node("one", "a.test"), {"tag": "elarni-exact:x", "protocol": "blackhole"}], "elarniGroups": []}),
            ),
            (
                "empty elarniGroups elarni-policy-x",
                json!({"outbounds": [node("one", "a.test"), {"tag": "elarni-policy-x", "protocol": "blackhole"}], "elarniGroups": []}),
            ),
            (
                "miscased outbound Tag",
                json!({"outbounds": [node("one", "a.test"), {"Tag": "extra", "protocol": "blackhole"}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "miscased outbound Protocol",
                json!({"outbounds": [node("one", "a.test"), {"tag": "A", "Protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "miscased Outbounds",
                json!({"Outbounds": [node("one", "a.test"), {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "duplicate folded outbound tag/Tag",
                json!({"outbounds": [node("one", "a.test"), {"tag": "extra", "Tag": "extra2", "protocol": "blackhole"}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound unicode dotted-I interval key",
                json!({"outbounds": [node("one", "a.test"), {"tag": "extra", "protocol": "blackhole", "\u{0130}nterval": 1}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound unicode dotted-I ip key",
                json!({"outbounds": [node("one", "a.test"), {"tag": "extra", "protocol": "blackhole", "\u{0130}p": 1}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
            (
                "extra outbound unicode sigma/final-sigma keys",
                json!({"outbounds": [node("one", "a.test"), {"tag": "extra", "protocol": "blackhole", "\u{03C3}": 1, "\u{03C2}": 2}, {"tag": "A", "protocol": "blackhole"}], "elarniGroups": [{"name": "A", "type": "url-test", "options": ["one"]}]}),
            ),
        ];
        for (name, bad) in parity_rejected {
            assert!(
                validate_elarni_groups(bad, 1).is_err(),
                "parity case {name} unexpectedly passed validate_elarni_groups"
            );
            let bad_str = serde_json::to_string(bad).unwrap();
            let req = format!(
                r#"{{"schemaVersion":1,"operation":"subscriptionMerge","payload":{{"policyGroupImportVersion":1,"previous":[],"imported":[{{"format":"xrayProfile","config":{bad_str},"name":"Bad"}}],"now":100.0}}}}"#
            );
            let (st, reply) = ffi_raw(&req);
            assert_eq!(
                st,
                crate::ffi::ELARNI_STATUS_INVALID_ARGUMENT,
                "parity case {name} unexpectedly passed subscriptionMerge FFI: {reply}"
            );
        }
    }

    #[test]
    fn imported_auto_groups_compile_isolate_prepare_and_gate_fail_closed() {
        use crate::model::{
            DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, FailoverCandidate,
            PacketBackend, PolicyGroupRuntime, PolicyRoutingRuntime, PolicyServerTarget,
            ROUTE_MODEL_V2_VERSION, RouteModelV2, RuntimeOptions,
        };
        use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};
        use crate::policy_manifest::{EXACT_SELECTOR_PREFIX, POLICY_MARKER_KEY, PolicyManifest};
        use crate::profile::{
            PrepareOptions, compile_profile, compile_profile_v2, validate_elarni_groups,
        };
        use crate::test_support::{evaluate_prepare_config, prepare_config_with_manifest};
        use std::collections::{BTreeMap, BTreeSet};

        let ffi_raw = |raw: &str| -> (u32, Value) {
            let bytes = raw.as_bytes();
            let handle = crate::ffi::elarni_handle_new();
            let mut out = crate::ffi::ElarniBuffer::default();
            let status = unsafe {
                crate::ffi::elarni_request(handle, bytes.as_ptr(), bytes.len(), &mut out)
            };
            let reply: Value = if !out.data.is_null() {
                let slice = unsafe { std::slice::from_raw_parts(out.data, out.len) };
                serde_json::from_slice(slice).unwrap()
            } else {
                Value::Null
            };
            unsafe {
                crate::ffi::elarni_buffer_free(out);
                crate::ffi::elarni_handle_free(handle);
            }
            (status, reply)
        };

        let socks = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": host, "port": port}]}});
        let http = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "http", "settings": {"servers": [{"address": host, "port": port}]}});
        let match_auto_profile = |selected_proxy: &str| {
            json!({
                "outbounds": [
                    socks("one", "one.test", 1081),
                    socks("two", "two.test", 1082),
                    {"tag": "AUTO", "protocol": "blackhole", "settings": {}},
                    {"tag": "FB", "protocol": "blackhole", "settings": {}},
                    {"tag": "SUB", "protocol": "blackhole", "settings": {}},
                    {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                    {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
                    {"tag": "REJECT", "protocol": "blackhole", "settings": {}}
                ],
                "elarniGroups": [
                    {"name": "AUTO", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 180, "toleranceMs": 50},
                    {"name": "FB", "type": "fallback", "options": ["two", "one"], "intervalSeconds": 90},
                    {"name": "SUB", "type": "select", "options": ["AUTO", "FB", "two"], "selected": "AUTO"},
                    {"name": "PROXY", "type": "select", "options": ["SUB", "AUTO", "FB", "one", "DIRECT", "REJECT"], "selected": selected_proxy}
                ],
                "routing": {
                    "rules": [
                        {"type": "field", "domain": ["domain:media.test"], "outboundTag": "FB"},
                        {"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}
                    ]
                }
            })
        };

        // 1. Disabled capability (0, default) rejects automatic elarniGroups on compile_profile,
        //    compile_profile_v2, and FFI compileProfile (including forged profile fields).
        let profile = match_auto_profile("SUB");
        let v2_empty = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            dns_policy: None,
            static_hosts: BTreeMap::new(),
            domain_strategy: None,
            fallback_action: None,
            fake_dns: false,
        };
        assert!(
            compile_profile(
                profile.clone(),
                None,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
                None
            )
            .is_err()
        );
        assert!(
            compile_profile_v2(
                profile.clone(),
                &v2_empty,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
                None
            )
            .is_err()
        );
        let (st_v0, _) = ffi_raw(
            &serde_json::to_string(&json!({
                "schemaVersion": 1, "operation": "compileProfile",
                "payload": {"policyVersion": 1, "profile": profile, "socksPort": 1080}
            }))
            .unwrap(),
        );
        assert_ne!(st_v0, crate::ffi::ELARNI_STATUS_OK);
        let (st_explicit_v0, _) = ffi_raw(&serde_json::to_string(&json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "policyGroupImportVersion": 0, "profile": profile, "socksPort": 1080}
        })).unwrap());
        assert_ne!(st_explicit_v0, crate::ffi::ELARNI_STATUS_OK);
        let mut forged = profile.clone();
        forged["policyGroupImportVersion"] = json!(1);
        let rt_v1 = RuntimeOptions {
            policy_group_import_version: 1,
            ..Default::default()
        };
        assert!(
            compile_profile(
                forged,
                None,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_v1,
                None
            )
            .is_err()
        );

        // Indirect select -> auto targeted by dialerProxy/balancer/observatory must be rejected even if unselected.
        let mut indirect_dialer = match_auto_profile("one");
        indirect_dialer["outbounds"][0]["streamSettings"] =
            json!({"sockopt": {"dialerProxy": "PROXY"}});
        assert!(validate_elarni_groups(&indirect_dialer, 1).is_err());

        // 2. Enabled (1): compiles select->select->url-test (AUTO) + fallback (FB) into isolated
        //    runtime slots with fail-closed blockTag selectors, intervalSeconds & toleranceMs,
        //    and YAML-shaped vs raw-JSON parity.
        let compiled_a = compile_profile(
            profile.clone(),
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("v1 compile");
        let raw_json_equivalent: Value =
            serde_json::from_str(&serde_json::to_string(&profile).unwrap()).unwrap();
        let compiled_b = compile_profile(
            raw_json_equivalent,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("raw json compile");
        assert_eq!(compiled_a.config, compiled_b.config);
        assert_eq!(compiled_a.policy_manifest, compiled_b.policy_manifest);

        let cfg: Value = serde_json::from_slice(&compiled_a.config).unwrap();
        assert!(cfg.get("elarniGroups").is_none());
        assert!(cfg.get(POLICY_MARKER_KEY).is_some());
        let manifest = compiled_a
            .policy_manifest
            .as_ref()
            .expect("manifest emitted");
        assert!(manifest.requires_default_proxy);
        assert_eq!(manifest.groups.len(), 2);
        assert_eq!(manifest.groups[0].strategy, PolicyGroupStrategy::UrlTest);
        assert_eq!(manifest.groups[0].interval_seconds, Some(180));
        assert_eq!(manifest.groups[0].tolerance_ms, Some(50));
        assert_eq!(manifest.groups[0].selected, None);
        assert!(
            manifest.groups[0]
                .balancer
                .starts_with("elarni-policy-provider-group-")
        );
        assert_eq!(manifest.groups[1].strategy, PolicyGroupStrategy::Fallback);
        assert_eq!(manifest.groups[1].interval_seconds, Some(90));
        assert_eq!(manifest.groups[1].tolerance_ms, None);
        for g in &manifest.groups {
            for m in &g.members {
                assert!(
                    m.tag.starts_with("elarni-policy-provider-"),
                    "unexpected tag {}",
                    m.tag
                );
            }
            let bal = cfg["routing"]["balancers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["tag"] == g.balancer)
                .unwrap();
            assert_eq!(
                bal["selector"],
                json!([format!("{EXACT_SELECTOR_PREFIX}{}", manifest.block_tag)])
            );
        }

        // Unselected automatic group allocates 0 runtime slots when PROXY chooses concrete/DIRECT/REJECT.
        let mut only_select = match_auto_profile("DIRECT");
        only_select["routing"]["rules"] =
            json!([{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]);
        let direct_compiled = compile_profile(
            only_select,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("direct manual branch");
        assert!(direct_compiled.policy_manifest.is_none());
        let mut reject_branch = match_auto_profile("REJECT");
        reject_branch["routing"]["rules"] =
            json!([{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]);
        let reject_compiled = compile_profile(
            reject_branch,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("reject manual branch");
        assert!(reject_compiled.policy_manifest.is_none());

        // All-HTTP imported automatic group splits catch-all into UDP block + TCP balancer.
        let http_auto = json!({
            "outbounds": [
                http("h1", "h1.test", 8081),
                http("h2", "h2.test", 8082),
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [{"name": "AUTO", "type": "url-test", "options": ["h1", "h2"], "intervalSeconds": 120, "toleranceMs": 0}],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "AUTO"}]}
        });
        let http_compiled = compile_profile(
            http_auto,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("http auto compile");
        let http_cfg: Value = serde_json::from_slice(&http_compiled.config).unwrap();
        let http_manifest = http_compiled.policy_manifest.as_ref().unwrap();
        assert_eq!(http_manifest.groups[0].tolerance_ms, Some(0));
        let has_udp_block = http_cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["network"] == "udp" && r["outboundTag"] == http_manifest.block_tag);
        assert!(
            has_udp_block,
            "all-HTTP imported auto group must fail-close UDP"
        );

        // 3. Name collision with local user policy group ("AUTO", "Media" sharing the exact same server):
        //    strictly disjoint runtime slots, disjoint balancer/member tags, and distinct owners.
        let mut rt_collide = rt_v1.clone();
        rt_collide.policy_routing = Some(PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            budget_class: DeviceClass::Desktop,
            revision: Some(7),
            servers: vec![PolicyServerTarget {
                slot: 0,
                server: socks("local-one", "one.test", 1081),
                preferred_ip: None,
                dns_hosts: BTreeMap::new(),
            }],
            groups: vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0],
                selected: None,
            }],
        });
        let v2_collide = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![EffectiveRuleV2 {
                id: "AUTO".into(),
                origin: EffectiveRouteOrigin::Custom { index: 0 },
                domains: vec!["domain:local-auto.test".into()],
                ips: vec![],
                target: EffectiveTarget::Group { slot: 0 },
            }],
            dns_servers: vec!["1.1.1.1".into()],
            dns_policy: None,
            static_hosts: BTreeMap::new(),
            domain_strategy: None,
            fallback_action: None,
            fake_dns: false,
        };
        let collided = compile_profile_v2(
            profile.clone(),
            &v2_collide,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_collide,
            None,
        )
        .expect("colliding groups compile");
        let c_manifest = collided.policy_manifest.as_ref().unwrap();
        assert_eq!(c_manifest.groups.len(), 3); // slot 0 local, slots 1..2 provider AUTO & FB
        assert_eq!(c_manifest.groups[0].slot, 0);
        assert_eq!(c_manifest.groups[0].balancer, "elarni-policy-group-0");
        assert_eq!(c_manifest.groups[1].slot, 1);
        assert_eq!(
            c_manifest.groups[1].balancer,
            "elarni-policy-provider-group-0"
        );
        assert_eq!(c_manifest.groups[2].slot, 2);
        assert_eq!(
            c_manifest.groups[2].balancer,
            "elarni-policy-provider-group-1"
        );
        let local_tag = &c_manifest.groups[0].members[0].tag;
        let provider_tags: BTreeSet<&str> = c_manifest.groups[1]
            .members
            .iter()
            .map(|m| m.tag.as_str())
            .collect();
        assert!(local_tag.starts_with("elarni-policy-group-"));
        assert!(
            !provider_tags.contains(local_tag.as_str()),
            "local and provider policy groups must never share member tags"
        );

        // 4. F2 preparation readiness on MATCH,AUTO with colliding local group:
        //    - partial member DNS failure succeeds using surviving member
        //    - total provider AUTO failure fails closed even when local policy group stays live!
        let c_cfg: Value = serde_json::from_slice(&collided.config).unwrap();
        let prep_opts = PrepareOptions {
            policy_manifest: Some(c_manifest),
            failover: collided.failover.as_ref(),
            raw_config_bytes: Some(&collided.config),
            allow_recovery_fallback: false,
        };
        let partial = prepare_config_with_manifest(
            c_cfg.clone(),
            &BTreeMap::from([("two.test".into(), "127.0.0.1".into())]),
            &BTreeSet::from(["one.test".into()]),
            true,
            &BTreeSet::new(),
            &prep_opts,
        )
        .expect("partial AUTO survival must stay ready");
        assert!(partial.readiness.default_ready);
        let p_manifest = partial.policy_manifest.as_ref().unwrap();
        assert!(!p_manifest.groups[1].members[0].prepared);
        assert!(p_manifest.groups[1].members[1].prepared);

        // Local policy group uses a separate live host, while both AUTO members fail DNS -> MUST fail closed!
        let mut rt_local_live = rt_collide.clone();
        rt_local_live.policy_routing.as_mut().unwrap().servers[0].server =
            socks("local-live", "live.test", 1099);
        let local_live = compile_profile_v2(
            profile.clone(),
            &v2_collide,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_local_live,
            None,
        )
        .expect("compile");
        let ll_cfg: Value = serde_json::from_slice(&local_live.config).unwrap();
        let ll_manifest = local_live.policy_manifest.as_ref().unwrap();
        let ll_opts = PrepareOptions {
            policy_manifest: Some(ll_manifest),
            failover: local_live.failover.as_ref(),
            raw_config_bytes: Some(&local_live.config),
            allow_recovery_fallback: false,
        };
        let eval_dead = evaluate_prepare_config(
            ll_cfg.clone(),
            &BTreeMap::from([("live.test".into(), "127.0.0.1".into())]),
            &BTreeSet::from(["one.test".into(), "two.test".into()]),
            true,
            &BTreeSet::new(),
            &ll_opts,
        )
        .expect("evaluate");
        assert!(
            !eval_dead.readiness.default_ready,
            "healthy local policy group must never mask dead MATCH,AUTO"
        );
        assert!(
            prepare_config_with_manifest(
                ll_cfg,
                &BTreeMap::from([("live.test".into(), "127.0.0.1".into())]),
                &BTreeSet::from(["one.test".into(), "two.test".into()]),
                true,
                &BTreeSet::new(),
                &ll_opts,
            )
            .is_err()
        );

        // 5. Recovery isolation: primary with MATCH,AUTO leaves candidates out as "selected";
        //    plain primary leaves a backup candidate carrying MATCH,AUTO out as "choosesAmongServers".
        let mut rt_rec = rt_v1.clone();
        rt_rec.failover_candidates = vec![FailoverCandidate {
            server: socks("bak", "bak.test", 1088),
            routes: None,
            routes_v2: None,
            same_routes: true,
            same_geofiles: true,
            preferred_ip: None,
        }];
        let rec_primary = compile_profile(
            profile.clone(),
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_rec,
            None,
        )
        .expect("rec primary");
        assert!(rec_primary.failover.is_none());
        assert_eq!(rec_primary.left_out.len(), 1);
        assert_eq!(rec_primary.left_out[0].reason, "selected");

        let mut rt_rec_cand = rt_v1.clone();
        rt_rec_cand.failover_candidates = vec![FailoverCandidate {
            server: profile.clone(),
            routes: None,
            routes_v2: None,
            same_routes: true,
            same_geofiles: true,
            preferred_ip: None,
        }];
        let rec_cand = compile_profile(
            json!({"outbounds": [socks("plain", "plain.test", 1089)]}),
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_rec_cand,
            None,
        )
        .expect("plain primary with auto candidate");
        assert_eq!(rec_cand.left_out.len(), 1);
        assert_eq!(rec_cand.left_out[0].reason, "choosesAmongServers");

        // 6. PolicyManifest strict validation of intervalSeconds and toleranceMs bounds.
        let mut valid_m_val = serde_json::to_value(manifest).unwrap();
        let valid_m_bytes = serde_json::to_vec(&valid_m_val).unwrap();
        assert!(PolicyManifest::from_json_bytes(&valid_m_bytes).is_ok());
        for mutate in [
            |v: &mut Value| {
                v["groups"][0]["intervalSeconds"] = json!(59);
            },
            |v: &mut Value| {
                v["groups"][0]["intervalSeconds"] = json!(3601);
            },
            |v: &mut Value| {
                v["groups"][0]["intervalSeconds"] = Value::Null;
            },
            |v: &mut Value| {
                v["groups"][0]["toleranceMs"] = json!(60001);
            },
            |v: &mut Value| {
                v["groups"][0]["toleranceMs"] = Value::Null;
            },
            |v: &mut Value| {
                v["groups"][1]["toleranceMs"] = json!(10);
            }, // fallback forbids toleranceMs
        ] {
            let mut bad = valid_m_val.clone();
            mutate(&mut bad);
            assert!(
                PolicyManifest::from_json_bytes(&serde_json::to_vec(&bad).unwrap()).is_err(),
                "expected invalid manifest rejected: {bad}"
            );
        }
        valid_m_val["groups"][0]["toleranceMs"] = json!(0);
        assert!(
            PolicyManifest::from_json_bytes(&serde_json::to_vec(&valid_m_val).unwrap()).is_ok()
        );
    }

    #[test]
    fn imported_auto_catchall_network_port_dns_pinning_readiness_and_ip_if_non_match_fallback() {
        use crate::model::{ROUTE_MODEL_V2_VERSION, RouteModel};
        use crate::profile::POLICY_GROUP_IMPORT_V1;
        let rt_v1 = RuntimeOptions {
            policy_group_import_version: POLICY_GROUP_IMPORT_V1,
            ..Default::default()
        };
        let socks = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": host, "port": port}]}});
        let http = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "http", "settings": {"servers": [{"address": host, "port": port}]}});
        let legacy_routes: RouteModel = serde_json::from_value(json!({
            "rules": [],
            "dnsServers": ["198.51.100.53"],
            "dnsPolicy": {
                "remote": {"address": "198.51.100.53"},
                "domestic": {"address": "203.0.113.53"}
            },
            "fallbackAction": "proxy"
        }))
        .unwrap();
        let v2_routes: RouteModelV2 = serde_json::from_value(json!({
            "version": ROUTE_MODEL_V2_VERSION,
            "rules": [],
            "dnsServers": ["198.51.100.53"],
            "dnsPolicy": {
                "remote": {"address": "198.51.100.53"},
                "domestic": {"address": "203.0.113.53"}
            },
            "staticHosts": {}
        }))
        .unwrap();

        // Findings 3 & 5: unrelated healthy first outbound ("other") + MATCH,AUTO catch-all using
        // alternate Xray NetworkList encodings and full PortList ranges must BOTH pin owned DNS to
        // the managed automatic balancer AND fail closed readiness when all AUTO members are dead
        // (across both legacy and v2 routes).
        for (label, catchall_rule) in [
            (
                "udp,tcp",
                json!({"type": "field", "network": "udp,tcp", "outboundTag": "AUTO"}),
            ),
            (
                "array tcp,udp",
                json!({"type": "field", "network": ["tcp", "udp"], "outboundTag": "AUTO"}),
            ),
            (
                "array udp,tcp",
                json!({"type": "field", "network": ["udp", "tcp"], "outboundTag": "AUTO"}),
            ),
            (
                "port 1-65535",
                json!({"type": "field", "network": "tcp,udp", "port": "1-65535", "outboundTag": "AUTO"}),
            ),
            (
                "port 0-65535",
                json!({"type": "field", "network": "udp,tcp", "port": "0-65535", "outboundTag": "AUTO"}),
            ),
            (
                "merged full port range + array network",
                json!({"type": "field", "network": ["UDP", "TCP"], "port": "1025-65535,1-1024", "outboundTag": "AUTO"}),
            ),
            (
                "omitted network + port 1-65535",
                json!({"type": "field", "port": "1-65535", "outboundTag": "AUTO"}),
            ),
        ] {
            let prof = json!({
                "outbounds": [
                    socks("other", "other.test", 1080),
                    socks("one", "one.test", 1081),
                    socks("two", "two.test", 1082),
                    {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
                ],
                "elarniGroups": [
                    {"name": "AUTO", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 180, "toleranceMs": 50}
                ],
                "routing": {"rules": [catchall_rule]}
            });

            let compiled_legacy = compile_profile(
                prof.clone(),
                Some(&legacy_routes),
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_v1,
                None,
            )
            .unwrap_or_else(|e| panic!("{label} legacy compile failed: {e:?}"));
            let compiled_v2 = compile_profile_v2(
                prof,
                &v2_routes,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_v1,
                None,
            )
            .unwrap_or_else(|e| panic!("{label} v2 compile failed: {e:?}"));

            for (route_kind, compiled) in [("legacy", &compiled_legacy), ("v2", &compiled_v2)] {
                let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
                let manifest = compiled
                    .policy_manifest
                    .as_ref()
                    .unwrap_or_else(|| panic!("{label}/{route_kind} missing policy_manifest"));
                let expected_bal = &manifest.groups[0].balancer;

                // Finding 3: owned elarni-dns-client rule must be pinned to the managed balancer,
                // never to the unrelated first outbound ("other").
                let dns_rule = cfg["routing"]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["inboundTag"] == json!(["elarni-dns-client"]))
                    .unwrap_or_else(|| {
                        panic!("{label}/{route_kind} missing elarni-dns-client rule")
                    });
                assert_eq!(
                    dns_rule["balancerTag"].as_str(),
                    Some(expected_bal.as_str()),
                    "{label}/{route_kind} DNS rule bypassed imported auto balancer: {dns_rule}"
                );
                assert!(
                    dns_rule.get("outboundTag").is_none(),
                    "{label}/{route_kind} DNS rule must not pin to unrelated outboundTag: {dns_rule}"
                );

                // Finding 5: with healthy unrelated `other.test` and ALL AUTO members dead,
                // readiness must report default_ready=false, primary_usable=false, and prepare
                // must fail closed (`NoUsableOutbound`).
                let prep_opts = PrepareOptions {
                    policy_manifest: Some(manifest),
                    failover: compiled.failover.as_ref(),
                    raw_config_bytes: Some(&compiled.config),
                    allow_recovery_fallback: false,
                };
                let resolved = BTreeMap::from([("other.test".into(), "127.0.0.1".into())]);
                let unavailable = BTreeSet::from(["one.test".into(), "two.test".into()]);
                let eval = evaluate_prepare_config(
                    cfg.clone(),
                    &resolved,
                    &unavailable,
                    true,
                    &BTreeSet::new(),
                    &prep_opts,
                )
                .expect("evaluate_prepare_config");
                assert!(
                    !eval.readiness.default_ready && !eval.readiness.primary_usable,
                    "{label}/{route_kind} dead default AUTO reported ready: {:?}",
                    eval.readiness
                );
                assert!(
                    matches!(
                        prepare_config_with_manifest(
                            cfg,
                            &resolved,
                            &unavailable,
                            true,
                            &BTreeSet::new(),
                            &prep_opts,
                        ),
                        Err(CompileError::InvalidOutbound)
                    ),
                    "{label}/{route_kind} prepare_config_with_manifest must fail closed"
                );
            }
        }

        // Finding 5 sibling: all-HTTP AUTO catch-all with `port: "1-65535"` must also fail closed
        // readiness when both HTTP members are dead despite a healthy unrelated first outbound.
        let http_port_prof = json!({
            "outbounds": [
                socks("other", "other.test", 1080),
                http("h1", "h1.test", 8081),
                http("h2", "h2.test", 8082),
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "AUTO", "type": "url-test", "options": ["h1", "h2"], "intervalSeconds": 180}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "port": "1-65535", "outboundTag": "AUTO"}]}
        });
        let http_compiled = compile_profile(
            http_port_prof,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("http port catchall compile");
        let http_cfg: Value = serde_json::from_slice(&http_compiled.config).unwrap();
        let http_manifest = http_compiled.policy_manifest.as_ref().unwrap();
        let http_eval = evaluate_prepare_config(
            http_cfg,
            &BTreeMap::from([("other.test".into(), "127.0.0.1".into())]),
            &BTreeSet::from(["h1.test".into(), "h2.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: Some(http_manifest),
                failover: http_compiled.failover.as_ref(),
                raw_config_bytes: Some(&http_compiled.config),
                allow_recovery_fallback: false,
            },
        )
        .expect("http eval");
        assert!(
            !http_eval.readiness.default_ready && !http_eval.readiness.primary_usable,
            "all-HTTP dead catch-all with port 1-65535 must fail readiness: {:?}",
            http_eval.readiness
        );

        // Negative control for Finding 5: partial port range (`1-52,54-65535`) is NOT a catch-all,
        // so unrelated healthy `other` remains the effective default target and stays ready.
        let partial_port_prof = json!({
            "outbounds": [
                socks("other", "other.test", 1080),
                socks("one", "one.test", 1081),
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "AUTO", "type": "fallback", "options": ["one"], "intervalSeconds": 120}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "port": "1-52,54-65535", "outboundTag": "AUTO"}]}
        });
        let partial_compiled = compile_profile(
            partial_port_prof,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None,
        )
        .expect("partial port compile");
        let partial_cfg: Value = serde_json::from_slice(&partial_compiled.config).unwrap();
        let partial_eval = evaluate_prepare_config(
            partial_cfg,
            &BTreeMap::from([("other.test".into(), "127.0.0.1".into())]),
            &BTreeSet::from(["one.test".into()]),
            true,
            &BTreeSet::new(),
            &PrepareOptions {
                policy_manifest: partial_compiled.policy_manifest.as_ref(),
                failover: partial_compiled.failover.as_ref(),
                raw_config_bytes: Some(&partial_compiled.config),
                allow_recovery_fallback: false,
            },
        )
        .expect("partial eval");
        assert!(
            partial_eval.readiness.default_ready && partial_eval.readiness.primary_usable,
            "partial port range rule must not steal default readiness from healthy first outbound"
        );

        // Finding 4: profile whose first outbound is AUTO, with `IPIfNonMatch` and an earlier IP
        // rule, must emit `"fallback": true` on EVERY generated trailing automatic fallback arm
        // (both normal `tcp,udp` balancer and all-HTTP `udp` block + `tcp` balancer split).
        for (label, members, expected_fallback_arms) in [
            (
                "normal auto first outbound",
                vec![
                    socks("one", "one.test", 1081),
                    socks("two", "two.test", 1082),
                ],
                1usize,
            ),
            (
                "all-HTTP auto first outbound",
                vec![http("h1", "h1.test", 8081), http("h2", "h2.test", 8082)],
                2usize,
            ),
        ] {
            let mut obs = vec![json!({"tag": "AUTO", "protocol": "blackhole", "settings": {}})];
            let opt_names: Vec<String> = members
                .iter()
                .map(|m| m["tag"].as_str().unwrap().to_owned())
                .collect();
            obs.extend(members);
            obs.push(json!({"tag": "DIRECT", "protocol": "freedom", "settings": {}}));
            let first_auto_prof = json!({
                "outbounds": obs,
                "elarniGroups": [
                    {"name": "AUTO", "type": "url-test", "options": opt_names, "intervalSeconds": 180}
                ],
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        {"type": "field", "ip": ["198.51.100.7/32"], "outboundTag": "DIRECT"}
                    ]
                }
            });
            let compiled = compile_profile(
                first_auto_prof,
                None,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_v1,
                None,
            )
            .unwrap_or_else(|e| panic!("{label} compile failed: {e:?}"));
            let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
            let manifest = compiled.policy_manifest.as_ref().unwrap();
            let rules = cfg["routing"]["rules"].as_array().unwrap();
            let tail = &rules[rules.len() - expected_fallback_arms..];
            for arm in tail {
                assert_eq!(
                    arm.get("fallback"),
                    Some(&json!(true)),
                    "{label}: trailing automatic fallback arm missing fallback:true: {arm}"
                );
            }
            let last = tail.last().unwrap();
            assert_eq!(last["balancerTag"], manifest.groups[0].balancer);
            if expected_fallback_arms == 2 {
                assert_eq!(tail[0]["network"], "udp");
                assert_eq!(tail[0]["outboundTag"], manifest.block_tag);
                assert_eq!(tail[1]["network"], "tcp");
            }
        }

        // R2 Finding 2 (plus Xray PortList / StringList / NetworkList siblings): an earlier rule
        // with an explicitly empty/non-matching condition (`port: " "`, `port: ""`, `port: ","`,
        // `sourcePort: " "`, `localPort: " "`, `vlessRoute: ""`, `vlessRoute: " "`, `protocol: ""`,
        // `network: "tcp, udp"`) does NOT match all traffic in Xray, so the subsequent `MATCH,AUTO`
        // rule remains the effective default: owned DNS must pin to AUTO's managed balancer and
        // readiness must fail closed when all AUTO members are unavailable (legacy & v2 routes).
        for (label, non_catchall_rule) in [
            (
                "whitespace port",
                json!({"type": "field", "network": "tcp,udp", "port": " ", "outboundTag": "other"}),
            ),
            (
                "empty string port",
                json!({"type": "field", "network": "tcp,udp", "port": "", "outboundTag": "other"}),
            ),
            (
                "comma-only port",
                json!({"type": "field", "network": "tcp,udp", "port": ",", "outboundTag": "other"}),
            ),
            (
                "whitespace sourcePort",
                json!({"type": "field", "network": "tcp,udp", "sourcePort": " ", "outboundTag": "other"}),
            ),
            (
                "whitespace localPort",
                json!({"type": "field", "network": "tcp,udp", "localPort": " ", "outboundTag": "other"}),
            ),
            (
                "empty vlessRoute",
                json!({"type": "field", "network": "tcp,udp", "vlessRoute": "", "outboundTag": "other"}),
            ),
            (
                "whitespace vlessRoute",
                json!({"type": "field", "network": "tcp,udp", "vlessRoute": " ", "outboundTag": "other"}),
            ),
            (
                "empty string protocol",
                json!({"type": "field", "network": "tcp,udp", "protocol": "", "outboundTag": "other"}),
            ),
            (
                "space-padded network string",
                json!({"type": "field", "network": "tcp, udp", "outboundTag": "other"}),
            ),
        ] {
            let prof = json!({
                "outbounds": [
                    socks("other", "other.test", 1080),
                    socks("one", "one.test", 1081),
                    socks("two", "two.test", 1082),
                    {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
                ],
                "elarniGroups": [
                    {"name": "AUTO", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 180, "toleranceMs": 50}
                ],
                "routing": {
                    "rules": [
                        non_catchall_rule,
                        {"type": "field", "network": "tcp,udp", "outboundTag": "AUTO"}
                    ]
                }
            });

            let compiled_legacy = compile_profile(
                prof.clone(),
                Some(&legacy_routes),
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_v1,
                None,
            )
            .unwrap_or_else(|e| panic!("{label} legacy compile failed: {e:?}"));
            let compiled_v2 = compile_profile_v2(
                prof,
                &v2_routes,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &rt_v1,
                None,
            )
            .unwrap_or_else(|e| panic!("{label} v2 compile failed: {e:?}"));

            for (route_kind, compiled) in [("legacy", &compiled_legacy), ("v2", &compiled_v2)] {
                let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
                let manifest = compiled
                    .policy_manifest
                    .as_ref()
                    .unwrap_or_else(|| panic!("{label}/{route_kind} missing policy_manifest"));
                let expected_bal = &manifest.groups[0].balancer;

                let dns_rule = cfg["routing"]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["inboundTag"] == json!(["elarni-dns-client"]))
                    .unwrap_or_else(|| {
                        panic!("{label}/{route_kind} missing elarni-dns-client rule")
                    });
                assert_eq!(
                    dns_rule["balancerTag"].as_str(),
                    Some(expected_bal.as_str()),
                    "{label}/{route_kind} non-catchall earlier rule stole DNS pin: {dns_rule}"
                );
                assert!(
                    dns_rule.get("outboundTag").is_none(),
                    "{label}/{route_kind} DNS rule must not pin to `other`: {dns_rule}"
                );

                let prep_opts = PrepareOptions {
                    policy_manifest: Some(manifest),
                    failover: compiled.failover.as_ref(),
                    raw_config_bytes: Some(&compiled.config),
                    allow_recovery_fallback: false,
                };
                let resolved = BTreeMap::from([("other.test".into(), "127.0.0.1".into())]);
                let unavailable = BTreeSet::from(["one.test".into(), "two.test".into()]);
                let eval = evaluate_prepare_config(
                    cfg.clone(),
                    &resolved,
                    &unavailable,
                    true,
                    &BTreeSet::new(),
                    &prep_opts,
                )
                .expect("evaluate_prepare_config");
                assert!(
                    !eval.readiness.default_ready && !eval.readiness.primary_usable,
                    "{label}/{route_kind} non-catchall earlier rule bypassed dead AUTO readiness: {:?}",
                    eval.readiness
                );
                assert!(
                    matches!(
                        prepare_config_with_manifest(
                            cfg,
                            &resolved,
                            &unavailable,
                            true,
                            &BTreeSet::new(),
                            &prep_opts,
                        ),
                        Err(CompileError::InvalidOutbound)
                    ),
                    "{label}/{route_kind} prepare_config_with_manifest must fail closed"
                );
            }
        }
    }
}

/// 1000 servers and a blackhole, with [extra] sections.
fn tls_server(tag: &str) -> Value {
    json!({
        "tag": tag, "protocol": "trojan",
        "settings": {"address": "a.example", "port": 443, "password": "x"},
        "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": "a.example"}}
    })
}

fn many_servers(extra: Value) -> Value {
    let mut outbounds: Vec<Value> = (0..1000)
        .map(|index| tls_server(&format!("a{index}")))
        .collect();
    outbounds.push(json!({"tag": "block", "protocol": "blackhole"}));
    let mut profile = extra;
    profile["outbounds"] = json!(outbounds);
    profile
}

fn profile_request(profile: &Value) -> Value {
    json!({"profile": profile, "socksPort": 10890, "packetBackend": "xrayTun", "tunMtu": 1500, "runtime": {}})
}

/// A 300 KB list of selectors took seconds, and one as long as an import may be took minutes, when
/// each selector was compared with each server.
#[test]
fn long_selector_lists_are_read_once() {
    let selectors = |last: &str| {
        let mut list = vec!["x"; 200_000];
        list.push(last);
        json!(list)
    };
    let profile = many_servers(json!({
        "observatory": {"subjectSelector": selectors("a")},
        "routing": {
            "rules": [{"network": "tcp,udp", "balancerTag": "b"}],
            "balancers": [{"tag": "b", "selector": selectors("elarni-exact:a7")}]
        }
    }));
    let started = crate::test_support::WorkClock::start();
    let (status, reply) = crate::test_support::ffi("compileProfile", profile_request(&profile));
    assert_eq!(status, crate::ffi::ELARNI_STATUS_OK, "{reply}");
    let config: Value = serde_json::from_str(reply["configUtf8"].as_str().unwrap()).unwrap();
    assert_eq!(
        config["observatory"]["subjectSelector"]
            .as_array()
            .unwrap()
            .len(),
        1000
    );
    assert_eq!(
        config["routing"]["balancers"][0]["selector"],
        json!(["elarni-exact:a7"])
    );
    let (status, reply) = crate::test_support::ffi("directSources", profile_request(&profile));
    assert_eq!(status, crate::ffi::ELARNI_STATUS_OK, "{reply}");
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

/// Compiles [profile] as an app that imports automatic groups does, with a rule to [server].
fn compile_timed(profile: &Value, server: Option<&Value>) -> (u32, Value, f64) {
    let mut request = profile_request(profile);
    request["policyVersion"] = json!(1);
    request["policyGroupImportVersion"] = json!(1);
    request["routesV2"] = json!({
        "version": 2, "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy", "rules": []
    });
    if let Some(server) = server {
        request["routesV2"]["rules"] = json!([{
            "id": "r0", "origin": {"index": 0, "kind": "custom"}, "domains": ["full:x.test"],
            "ips": [], "target": {"kind": "server", "slot": 0}
        }]);
        request["runtime"] = json!({"policyRouting": {
            "version": 1, "budgetClass": "desktop", "servers": [{"slot": 0, "server": server}]
        }});
    }
    let started = crate::test_support::WorkClock::start();
    let (status, reply) = crate::test_support::ffi("compileProfile", request);
    (status, reply, started.elapsed().as_secs_f64())
}

/// A group within a group took one pass over all groups when the names were in rising order.
#[test]
fn nested_groups_compile_quickly_in_either_order() {
    const COUNT: usize = 650;
    let mut replies = Vec::new();
    for rising in [true, false] {
        let name = |index: usize| format!("g{:04}", if rising { index } else { 9999 - index });
        let mut outbounds = vec![tls_server("a")];
        let mut groups = Vec::new();
        for index in 0..COUNT {
            outbounds.push(json!({"tag": name(index), "protocol": "blackhole"}));
            let mut options = vec![json!("a"); 500];
            let last = index == COUNT - 1;
            if !last {
                options.push(json!(name(index + 1)));
            }
            groups.push(if last {
                json!({"name": name(index), "type": "fallback", "options": ["a"]})
            } else {
                json!({"name": name(index), "type": "select", "selected": "a", "options": options})
            });
        }
        let mut profile = json!({"outbounds": outbounds, "elarniGroups": groups});
        let (status, reply, took) = compile_timed(&profile, None);
        assert_eq!(status, crate::ffi::ELARNI_STATUS_OK, "{reply}");
        assert!(took < 5.0, "rising {rising}: {took} s");
        replies.push(
            reply["configUtf8"]
                .as_str()
                .unwrap()
                .replace(&name(0), "first"),
        );
        // The outermost group still counts as one that reaches the automatic group.
        profile["routing"] =
            json!({"rules": [], "balancers": [{"tag": "b", "selector": [name(0)]}]});
        let (status, ..) = compile_timed(&profile, None);
        assert_ne!(status, crate::ffi::ELARNI_STATUS_OK);
    }
    assert_eq!(replies[0].len(), replies[1].len());
}

/// Provider lists whose lengths multiplied in the compiler: each entry is read once, or the profile
/// is refused before it fills the memory.
#[test]
fn long_provider_lists_do_not_multiply() {
    fn each(count: usize, item: impl Fn(usize) -> Value) -> Vec<Value> {
        (0..count).map(item).collect()
    }
    let hosts = |prefix: &str, count: usize| -> Value {
        let hosts = (0..count).map(|index| (format!("{prefix}{index}.example"), json!("1.1.1.1")));
        Value::Object(hosts.collect())
    };
    let servers = |count| each(count, |index| tls_server(&format!("a{index}")));
    let placeholders = |count| {
        each(
            count,
            |index| json!({"tag": format!("g{index}"), "protocol": "blackhole"}),
        )
    };
    let ok = crate::ffi::ELARNI_STATUS_OK;
    let too_large = crate::ffi::ELARNI_STATUS_RESPONSE_TOO_LARGE;

    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let peers = each(
        5000,
        |index| json!({"publicKey": key, "endpoint": format!("p{index}.example:1")}),
    );
    let mut dialed = each(1000, |index| {
        let next = (index > 0).then(|| format!("f{}", index - 1));
        json!({"tag": format!("f{index}"), "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": next}}})
    });
    dialed.insert(0, json!({
        "tag": "w", "protocol": "wireguard", "streamSettings": {"sockopt": {"dialerProxy": "f999"}},
        "settings": {"secretKey": key, "address": ["10.0.0.2/32"], "peers": peers}
    }));
    let listeners: Vec<String> = (0..100_000).map(|index| format!("i{index}")).collect();
    let listed: Vec<&String> = listeners.iter().rev().collect();
    let mut long_server = tls_server("a0");
    long_server["streamSettings"]["tlsSettings"]["alpn"] = json!(vec!["h2"; 100_000]);
    let member_names = each(64, |index| json!(format!("a{index}")));
    let mut aliases = json!({"a.example": "n0.example"});
    for index in 0..20_000 {
        aliases[format!("n{index}.example")] = json!(format!("n{}.example", index + 1));
    }

    // As many different servers in as many automatic groups as a config takes, and a table of hosts.
    let grouped = |groups: usize, each_group: usize, hosts: Value| {
        let server = |index: usize| {
            let mut server = tls_server(&format!("a{index}"));
            server["settings"]["address"] = json!(format!("a{index}.example"));
            server
        };
        let members = |group: usize| {
            (0..each_group).map(move |index| format!("a{}", group * each_group + index))
        };
        json!({
            "outbounds": ([each(groups * each_group, server), placeholders(groups)].concat()),
            "elarniGroups": each(groups, |index| json!({"name": format!("g{index}"), "type": "fallback", "options": members(index).collect::<Vec<_>>()})),
            "routing": {"rules": each(groups, |index| json!({"domain": [format!("d{index}")], "outboundTag": format!("g{index}")}))},
            "dns": {"hosts": hosts}
        })
    };
    let mut patterns = hosts("domain:h", 5000);
    patterns["domain:h9.example"] = json!("192.0.2.10");
    let mut led = hosts("a", 10_000);
    for index in 0..10_000 {
        led[format!("domain:h{index}.example")] = json!(format!("a{index}.example"));
    }
    // Half of a policy server's copies would fill a reply, and none of them goes into one.
    let mut aliased = long_server.clone();
    aliased["streamSettings"]["tlsSettings"]["alpn"] = json!(vec!["h2"; 6000]);

    for (name, status, profile, server) in [
        ("members and patterns", ok, grouped(16, 16, patterns), None),
        (
            "members and patterns that lead to names",
            ok,
            grouped(15, 32, led),
            None,
        ),
        (
            "unused copies of a server",
            ok,
            json!({"outbounds": servers(1)}),
            Some(json!({
                "outbounds": ([vec![aliased], placeholders(1000)].concat()),
                "elarniGroups": each(1000, |index| json!({"name": format!("g{index}"), "type": "select", "selected": "a0", "options": ["a0"]}))
            })),
        ),
        (
            "rules whose names differ by a dash",
            ok,
            json!({
                "outbounds": servers(1),
                "routing": {"rules": each(3800, |index| json!({"ruleTag": format!("elarni-per-app-{}", "-".repeat(index / 2)), "port": 1, "outboundTag": "a0"}))}
            }),
            None,
        ),
        (
            "members and hosts",
            ok,
            json!({
                "outbounds": ([servers(64), placeholders(60)].concat()),
                "elarniGroups": each(60, |index| json!({"name": format!("g{index}"), "type": "fallback", "options": member_names})),
                "routing": {"rules": each(60, |index| json!({"domain": [format!("d{index}")], "outboundTag": format!("g{index}")}))},
                "dns": {"hosts": hosts("h", 5000)}
            }),
            None,
        ),
        ("peers and dialers", ok, json!({"outbounds": dialed}), None),
        (
            "listeners and tags",
            ok,
            json!({
                "inbounds": listeners.iter().map(|tag| json!({"tag": tag})).collect::<Vec<_>>(),
                "outbounds": servers(1),
                "routing": {"rules": [{"inboundTag": listed, "outboundTag": "a0"}]}
            }),
            None,
        ),
        (
            "servers and addresses",
            ok,
            json!({
                "outbounds": servers(500), "dns": {"hosts": {"a.example": vec!["1.1.1.1"; 50_000]}}
            }),
            None,
        ),
        (
            "servers and aliases",
            ok,
            json!({
                "outbounds": servers(500), "dns": {"hosts": aliases}
            }),
            None,
        ),
        (
            "tunnel and own hosts",
            ok,
            json!({
                "outbounds": servers(1), "dns": {"hosts": hosts("h", 10_000)}
            }),
            Some(json!({"outbounds": servers(1), "dns": {"hosts": hosts("q", 10_000)}})),
        ),
        (
            "copies of a server",
            too_large,
            json!({
                "outbounds": ([vec![long_server], placeholders(1000)].concat()),
                "elarniGroups": each(1000, |index| json!({"name": format!("g{index}"), "type": "select", "selected": "a0", "options": ["a0"]}))
            }),
            None,
        ),
        (
            "rules of one name",
            ok,
            json!({
                "outbounds": servers(1),
                "routing": {"rules": each(20_000, |_| json!({"ruleTag": "elarni-per-app-", "port": 1, "outboundTag": "a0"}))}
            }),
            None,
        ),
    ] {
        let (answer, reply, took) = compile_timed(&profile, server.as_ref());
        assert_eq!(answer, status, "{name}: {reply}");
        assert!(took < 8.0, "{name}: {took} s");
    }
}

/// All rules were searched for each inbound that a loopback leads to. A thousand loopbacks to as many
/// inbounds take no longer than a thousand to one.
#[test]
fn rules_are_not_searched_again_for_each_loopback() {
    let catch_all = |inbounds: Value, outbound: String| json!({"network": "tcp,udp", "inboundTag": inbounds, "outboundTag": outbound});
    let profile = |inbounds: usize| {
        let mut outbounds = vec![tls_server("a0")];
        let mut rules = vec![catch_all(json!(vec!["y"; 100]), "a0".into()); 1000];
        for index in 0..1000 {
            let next = match index {
                0 => "a0".into(),
                _ => format!("l{}", index - 1),
            };
            rules.push(catch_all(json!([format!("x{index}")]), next));
            outbounds.push(json!({
                "tag": format!("l{index}"), "protocol": "loopback",
                "settings": {"inboundTag": format!("x{}", index % inbounds)}
            }));
        }
        rules.push(json!({"network": "tcp,udp", "outboundTag": "l999"}));
        json!({"outbounds": outbounds, "routing": {"rules": rules}})
    };
    let profiles = [profile(1), profile(1000)];
    // The least of three, as other work on the machine only adds to a time.
    let mut least = [f64::MAX; 2];
    for _ in 0..3 {
        for (profile, least) in profiles.iter().zip(&mut least) {
            let (status, reply, took) = compile_timed(profile, None);
            assert_eq!(status, crate::ffi::ELARNI_STATUS_OK, "{reply}");
            *least = least.min(took);
        }
    }
    let [one, many] = least;
    assert!(many < one * 1.6, "{many} s against {one} s");
}

/// A reply holds the copy of a server for each group that chose it, so copies that overfill one are
/// refused before they are made; but not for what a compiled config leaves out.
#[test]
fn copies_that_overfill_a_reply_are_refused_before_they_are_made() {
    let long = json!("x".repeat(1024 * 1024));
    let profile = |change: &dyn Fn(&mut Value)| {
        let mut server = tls_server("a");
        change(&mut server);
        let mut outbounds = vec![server];
        let groups: Vec<Value> = (0..14)
            .map(|index| {
                outbounds.push(json!({"tag": format!("g{index}"), "protocol": "blackhole"}));
                // Every other group chose the group before it.
                let before = format!("g{}", index - index % 2);
                let chosen = if index % 2 == 1 { &before } else { "a" };
                json!({"name": format!("g{index}"), "type": "select", "selected": chosen, "options": [chosen]})
            })
            .collect();
        json!({"outbounds": outbounds, "elarniGroups": groups})
    };
    let answers = |profile: &Value, operation| {
        crate::test_support::ffi(operation, profile_request(profile)).0
    };

    let too_large = crate::ffi::ELARNI_STATUS_RESPONSE_TOO_LARGE;
    // One long text, and many short ones, most of whose room is quotes and commas.
    let short = json!(vec!["h2"; 130_000]);
    for mut overfull in [
        profile(&|server| server["settings"]["password"] = long.clone()),
        profile(&|server| server["streamSettings"]["tlsSettings"]["alpn"] = short.clone()),
    ] {
        // A compile finds this section right after it made the copies.
        overfull["transport"] = json!({"unsupported": true});
        assert_eq!(answers(&overfull, "compileProfile"), too_large);
        assert_eq!(answers(&overfull, "directSources"), too_large);
    }
    let ok = crate::ffi::ELARNI_STATUS_OK;

    let dropped = profile(&|server| server["sendThrough"] = long.clone());
    assert_eq!(answers(&dropped, "compileProfile"), ok);
    let replaced = profile(&|server| {
        server["streamSettings"]["security"] = json!("reality");
        server["streamSettings"]["realitySettings"] = json!({
            "publicKey": "A".repeat(43), "serverName": "a.example", "serverNames": [long]
        });
    });
    assert_eq!(answers(&replaced, "compileProfile"), ok);
}

/// The largest profiles one could expect: as many servers, groups of all of them and automatic groups as
/// a config takes, 20,000 rules and 20,000 hosts.
#[test]
fn very_large_profiles_compile() {
    for (count, automatic) in [(780, false), (380, true)] {
        let names: Vec<String> = (0..count).map(|index| format!("s{index}")).collect();
        let mut groups: Vec<Value> = (0..200)
            .map(|index| {
                let selected = &names[index % count];
                json!({"name": format!("g{index}"), "type": "select", "selected": selected, "options": names})
            })
            .collect();
        for (index, members) in names.chunks(64).enumerate().filter(|_| automatic) {
            groups
                .push(json!({"name": format!("u{index}"), "type": "url-test", "options": members}));
        }
        let mut outbounds: Vec<Value> = names.iter().map(|name| tls_server(name)).collect();
        for (name, server) in names.iter().zip(&mut outbounds) {
            server["settings"]["address"] = json!(format!("{name}.example"));
        }
        let placeholder = |group: &Value| json!({"tag": group["name"], "protocol": "blackhole"});
        outbounds.extend(groups.iter().map(placeholder));
        let rules: Vec<Value> = (0..20_000)
            .map(|index| {
                let group = &groups[index % groups.len()]["name"];
                json!({"domain": [format!("d{index}.test")], "outboundTag": group})
            })
            .collect();
        // Names with an address, patterns that lead to one of those, and names that do.
        let hosts: serde_json::Map<String, Value> = (0..20_000)
            .map(|index| match index % 3 {
                0 => (format!("s{index}.example"), json!("192.0.2.1")),
                1 => (
                    format!("domain:s{index}.example"),
                    json!(format!("s{}.example", index - 1)),
                ),
                _ => (
                    format!("s{index}.example"),
                    json!(format!("s{}.example", index - 2)),
                ),
            })
            .collect();
        let (status, reply, took) = compile_timed(
            &json!({
                "outbounds": outbounds, "elarniGroups": groups,
                "routing": {"rules": rules}, "dns": {"hosts": hosts}
            }),
            None,
        );
        assert_eq!(status, crate::ffi::ELARNI_STATUS_OK, "{count}: {reply}");
        assert!(took < 20.0, "{count}: {took} s");
    }
}

/// The new name of a provider's rule is a free one.
#[test]
fn rules_with_reserved_names_get_free_names() {
    let names = [
        "elarni-per-app-",
        "elarni-per-app---",
        "elarni-per-app-",
        "provider-elarni-per-app----",
        "elarni-per-app-",
        "elarni-per-app-",
        "elarni-per-app-x",
        "elarni-per-app-x",
    ];
    let rules = names.map(|name| json!({"ruleTag": name, "port": 1, "outboundTag": "a"}));
    let profile = json!({"outbounds": [tls_server("a")], "routing": {"rules": rules}});
    let config = compile(profile, None);
    let named: Vec<&str> = config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["ruleTag"].as_str())
        .filter(|name| name.starts_with("provider-"))
        .collect();
    assert_eq!(
        named,
        [
            "provider-elarni-per-app-",
            "provider-elarni-per-app---",
            "provider-elarni-per-app--1",
            "provider-elarni-per-app----",
            "provider-elarni-per-app--2",
            "provider-elarni-per-app--3",
            "provider-elarni-per-app-x",
            "provider-elarni-per-app-x-4",
        ]
    );
}

/// A list of addresses past the 64 a server keeps: each name gives its first 64, and the smallest of
/// all stay.
#[test]
fn a_host_with_more_addresses_than_kept_keeps_the_smallest() {
    let addresses = |net: &str, count: usize| -> Vec<Value> {
        (0..count)
            .map(|index| json!(format!("{net}.{index}")))
            .collect()
    };
    let mut listed = addresses("198.51.100", 63);
    listed.push(json!("b.example"));
    let endpoints = crate::profile::profile_endpoints(&json!({
        "outbounds": [tls_server("a")],
        "dns": {"hosts": {"a.example": listed, "b.example": addresses("192.0.2", 100)}}
    }))
    .unwrap();
    let mut expected: Vec<String> = (0..64).map(|index| format!("192.0.2.{index}")).collect();
    expected.sort();
    assert_eq!(endpoints[0].addresses, expected);
}

/// Each short balancer picks all 1000 servers: 190 KB expand to over 90 MB, which no reply holds.
#[test]
fn balancers_that_expand_past_a_reply_are_refused_early() {
    let balancers: Vec<Value> = (0..5000)
        .map(|index| json!({"tag": format!("b{index}"), "selector": ["a"]}))
        .collect();
    let profile = many_servers(json!({
        "routing": {"rules": [{"network": "tcp,udp", "balancerTag": "b0"}], "balancers": balancers}
    }));
    let allowed = crate::profile::MAX_EXPANDED_BYTES as u64;
    let refused = compile_with(profile.clone(), None, &RuntimeOptions::default()).err();
    assert!(
        matches!(
            refused,
            Some(CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::FfiResponseBytes,
                actual: Some(actual),
                allowed: limit,
            }) if limit == allowed && actual > allowed && actual < allowed + 100_000
        ),
        "{refused:?}"
    );
    assert_eq!(
        crate::test_support::ffi("compileProfile", profile_request(&profile)),
        (crate::ffi::ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null)
    );
}

// Regression: with "Only listed" a tunnel started, and showed as connected, without the server its listed apps
// use. In the other modes that start failed, and failover moved on.
#[test]
fn only_listed_needs_the_server_its_apps_follow_the_rules_to() {
    use std::collections::{BTreeMap, BTreeSet};
    let start = |processes: Value, targets: Value, routes: Option<&RouteModel>, up: bool| {
        let runtime: RuntimeOptions = serde_json::from_value(json!({
            "perAppMode": "proxyOnly", "perAppProcesses": processes, "perAppTargets": targets}))
        .unwrap();
        let compiled = compile_profile(
            json!({"outbounds": [node("proxy", "edge.example.com"),
                {"tag": "direct", "protocol": "freedom", "settings": {}}]}),
            routes,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        let edge = "edge.example.com".to_owned();
        crate::profile::prepare_config(
            serde_json::from_slice(&compiled.config).unwrap(),
            &BTreeMap::from_iter(up.then(|| (edge.clone(), "198.51.100.1".to_owned()))),
            &BTreeSet::from_iter((!up).then_some(edge)),
            true,
            &BTreeSet::new(),
        )
        .is_ok()
    };
    let started = |targets, routes, up| start(json!(["telegram", "game"]), targets, routes, up);
    let one = json!([{"process": "game", "target": "direct"}]);
    let all = json!([{"process": "game", "target": "direct"}, {"process": "telegram", "target": "block"}]);
    for targets in [json!([]), one] {
        assert!(started(targets.clone(), None, true), "{targets}");
        assert!(!started(targets.clone(), None, false), "{targets}");
    }
    // Nothing in the tunnel uses the server.
    assert!(started(all, None, false));
    let direct: RouteModel = serde_json::from_value(json!({
        "rules": [], "dnsServers": ["1.1.1.1"], "fallbackAction": "direct"}))
    .unwrap();
    assert!(started(json!([]), Some(&direct), false));
    // Unidentified traffic, listed by the user, counts as an app.
    for target in ["direct", "block"] {
        let own = json!([{"process": "-1", "target": target}]);
        assert!(start(json!(["-1"]), own, None, false), "{target}");
    }
    assert!(!start(json!(["-1"]), json!([]), None, false));
}

/// The one place that says "this server is Trojan with Mux on", for every platform's notice.
#[test]
fn trojan_with_mux_is_named_only_for_the_server_in_use() {
    let server = |tag: &str, protocol: &str, mux: Value, via: Option<&str>| {
        let mut outbound = node(tag, &format!("{tag}.example.com"));
        if protocol == "trojan" {
            outbound["protocol"] = json!("trojan");
            outbound["settings"] = json!({"servers": [{"address": format!("{tag}.example.com"), "port": 443, "password": "p"}]});
        }
        if !mux.is_null() {
            outbound["mux"] = mux;
        }
        if let Some(via) = via {
            outbound["streamSettings"]["sockopt"] = json!({"dialerProxy": via});
        }
        outbound
    };
    let on = json!({"enabled": true, "concurrency": 8});
    let direct = json!({"tag": "direct", "protocol": "freedom"});
    let fragment = json!({"tag": "fragment", "protocol": "freedom",
        "streamSettings": {"sockopt": {"dialerProxy": "hop"}}});
    let into_proxy = json!({"tag": "out", "protocol": "freedom",
        "streamSettings": {"sockopt": {"dialerProxy": "proxy"}}});
    let trojan = |mux: &Value| server("proxy", "trojan", mux.clone(), None);
    let cases = [
        ("Mux on", vec![trojan(&on)], Some(0)),
        (
            "Mux on by its defaults",
            vec![trojan(&json!({"enabled": true}))],
            Some(0),
        ),
        (
            "Mux off",
            vec![trojan(&json!({"enabled": false, "concurrency": 8}))],
            None,
        ),
        ("no Mux", vec![trojan(&Value::Null)], None),
        // A negative number leaves TCP outside Mux.
        (
            "Mux for UDP only",
            vec![trojan(&json!({"enabled": true, "concurrency": -1}))],
            None,
        ),
        (
            "VLESS with Mux",
            vec![server("proxy", "vless", on.clone(), None)],
            None,
        ),
        (
            "helpers around it",
            vec![direct.clone(), trojan(&on), direct.clone()],
            Some(1),
        ),
        (
            "the exit of a chain",
            vec![
                server("proxy", "trojan", on.clone(), Some("hop")),
                server("hop", "vless", Value::Null, None),
            ],
            Some(0),
        ),
        (
            "the hop of a chain",
            vec![
                server("hop", "trojan", on.clone(), None),
                server("proxy", "vless", on.clone(), Some("hop")),
            ],
            Some(0),
        ),
        (
            "a hop behind a helper",
            vec![
                server("proxy", "vless", Value::Null, Some("fragment")),
                fragment,
                server("hop", "trojan", on.clone(), None),
            ],
            Some(2),
        ),
        (
            "a server that a helper dials",
            vec![into_proxy.clone(), trojan(&on)],
            Some(1),
        ),
        (
            "a chain that a helper dials",
            vec![
                into_proxy,
                server("proxy", "vless", Value::Null, Some("hop")),
                server("hop", "trojan", on.clone(), None),
            ],
            Some(2),
        ),
        // Nothing here says which of the servers carries the traffic.
        (
            "a group",
            vec![trojan(&on), server("other", "trojan", on.clone(), None)],
            None,
        ),
        (
            "two servers through one hop",
            vec![
                server("proxy", "trojan", on.clone(), Some("hop")),
                server("other", "vless", Value::Null, Some("hop")),
                server("hop", "vless", Value::Null, None),
            ],
            None,
        ),
    ];
    for (name, outbounds, expected) in cases {
        let (status, reply) = crate::test_support::ffi(
            "profileEndpoints",
            json!({"config": {"outbounds": outbounds}}),
        );
        assert_eq!(status, crate::ffi::ELARNI_STATUS_OK, "{name}: {reply}");
        assert_eq!(
            reply.get("trojanMux"),
            expected.map(|index| json!(index)).as_ref(),
            "{name}"
        );
    }
}
