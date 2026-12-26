use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniStatus};
use crate::model::{PacketBackend, RuntimeOptions};
use crate::per_app::{
    MAX_PER_APP_NODE_ID_BYTES, MAX_PER_APP_PROFILE_BYTES, MAX_PER_APP_RULE_BYTES, MAX_PER_APP_RULES,
};
use crate::profile::compile_profile;
use crate::test_support::{assert_golden, ffi, fixture_text};

const PER_APP_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/per_app_routing.json"
);
const PER_APP_FIXTURE_ABOUT: &str = "Golden cases for perAppRouting (validateProxy, validateSettings, decodeProfile, encodeProfile, deleteTargets, remapTargets). Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain per_app_routing_fixture.";

fn call(payload: Value) -> (ElarniStatus, Value) {
    ffi("perAppRouting", payload)
}

fn golden_cases() -> Vec<(&'static str, Value)> {
    let valid_v1_macos = serde_json::to_string_pretty(&json!({
        "format": "elarni-per-app",
        "version": 1,
        "platform": "macos",
        "mode": "bypass",
        "processes": ["/Applications/Example.app/", "/usr/bin/curl"],
    }))
    .unwrap();
    let valid_v2_windows = serde_json::to_string_pretty(&json!({
        "format": "elarni-per-app",
        "version": 2,
        "platform": "windows",
        "mode": "bypass",
        "processes": ["steam.exe", "game.exe", "telegram.exe"],
        "targets": {
            "game.exe": "block",
            "steam.exe": "proxy:socks5://127.0.0.1:1080",
        },
    }))
    .unwrap();
    let v2_android_self_only = serde_json::to_string(&json!({
        "format": "elarni-per-app",
        "version": 2,
        "platform": "android",
        "mode": "bypass",
        "processes": ["com.elarni.debug"],
        "targets": {"com.elarni.debug": "block"},
    }))
    .unwrap();
    let v2_android_proxy = serde_json::to_string(&json!({
        "format": "elarni-per-app",
        "version": 2,
        "platform": "android",
        "mode": "bypass",
        "processes": ["com.a.app"],
        "targets": {"com.a.app": "proxy:socks5://127.0.0.1:10890"},
    }))
    .unwrap();
    let v2_with_node = serde_json::to_string(&json!({
        "format": "elarni-per-app",
        "version": 2,
        "platform": "windows",
        "mode": "bypass",
        "processes": ["game.exe"],
        "targets": {"game.exe": "node:abc"},
    }))
    .unwrap();
    let v1_extra_key = serde_json::to_string(&json!({
        "format": "elarni-per-app",
        "version": 1,
        "platform": "windows",
        "mode": "bypass",
        "processes": ["game.exe"],
        "unexpected": true,
    }))
    .unwrap();
    let v1_float_version = serde_json::to_string(&json!({
        "format": "elarni-per-app",
        "version": 1.5,
        "platform": "android",
        "mode": "bypass",
        "processes": ["com.a.app"],
    }))
    .unwrap();
    let v1_android_valid = serde_json::to_string(&json!({
        "format": "elarni-per-app",
        "version": 1,
        "platform": "android",
        "mode": "proxyOnly",
        "processes": ["com.example.app"],
    }))
    .unwrap();

    let proxy = |text: &str, http_port: u16, http_enabled: bool| {
        json!({
            "op": "validateProxy",
            "text": text,
            "socksPort": 10890,
            "httpPort": http_port,
            "httpInboundEnabled": http_enabled,
        })
    };
    let settings = |platform: &str, processes: &[&str]| {
        json!({
            "op": "validateSettings",
            "platform": platform,
            "mode": "bypass",
            "processes": processes,
            "targets": {},
            "xrayTunEnabled": true,
        })
    };

    vec![
        // --- validateProxy ---
        (
            "proxy: valid socks5 ipv4 loopback",
            proxy("socks5://127.0.0.1:1080", 10891, false),
        ),
        (
            "proxy: dot-segment path normalized to root still rejected",
            proxy("http://localhost:8000/abc/..", 10891, false),
        ),
        (
            "proxy: empty userinfo marker rejected",
            proxy("socks5://@localhost:1080", 10891, false),
        ),
        (
            "proxy: port above 65535 rejected",
            proxy("http://localhost:65536", 10891, false),
        ),
        (
            "proxy: negative port rejected",
            proxy("http://localhost:-1", 10891, false),
        ),
        (
            "proxy: signed positive port rejected",
            proxy("http://localhost:+80", 10891, false),
        ),
        (
            "proxy: oversized port overflow rejected without throwing",
            proxy("http://example.org:999999999999999999999999", 10891, false),
        ),
        (
            "proxy: backslash normalized path rejected before url parse",
            proxy("http://localhost:8080\\abc\\..", 10891, false),
        ),
        (
            "proxy: valid trimmed socks localhost uppercase",
            proxy(" socks://LOCALHOST:1080 ", 10891, false),
        ),
        (
            "proxy: valid http ipv6 loopback",
            proxy("http://[::1]:8080", 10891, true),
        ),
        (
            "proxy: valid socks5 127/8 loopback",
            proxy("socks5://127.8.9.10:1080", 10891, false),
        ),
        (
            "proxy: valid http default port 80",
            proxy("http://127.0.0.1", 10891, false),
        ),
        (
            "proxy: valid http trailing slash",
            proxy("http://127.0.0.1:3128/", 10891, false),
        ),
        (
            "proxy: http port allowed when http inbound disabled",
            proxy("http://127.0.0.1:10891", 10891, false),
        ),
        (
            "proxy: reject https scheme",
            proxy("https://127.0.0.1:1080", 10891, false),
        ),
        (
            "proxy: reject missing scheme",
            proxy("127.0.0.1:1080", 10891, false),
        ),
        (
            "proxy: reject embedded space",
            proxy("socks5://127.0.0.1:1080 x", 10891, false),
        ),
        (
            "proxy: reject non-loopback ip",
            proxy("socks5://192.0.2.1:1080", 10891, false),
        ),
        (
            "proxy: reject remote hostname",
            proxy("socks5://proxy.example:1080", 10891, false),
        ),
        (
            "proxy: reject socks without port",
            proxy("socks5://127.0.0.1", 10891, false),
        ),
        (
            "proxy: reject port zero",
            proxy("http://127.0.0.1:0", 10891, false),
        ),
        (
            "proxy: reject userinfo",
            proxy("socks5://user:secret@127.0.0.1:1080", 10891, false),
        ),
        (
            "proxy: reject non-root path",
            proxy("http://127.0.0.1:8080/path", 10891, false),
        ),
        (
            "proxy: reject query string",
            proxy("http://127.0.0.1:8080?x=1", 10891, false),
        ),
        (
            "proxy: reject fragment",
            proxy("http://127.0.0.1:8080#frag", 10891, false),
        ),
        (
            "proxy: reject own socks port",
            proxy("socks5://127.0.0.1:10890", 10891, false),
        ),
        (
            "proxy: reject own enabled http port",
            proxy("http://127.0.0.1:10891", 10891, true),
        ),
        (
            "proxy: reject own enabled http default port 80",
            proxy("http://127.0.0.1", 80, true),
        ),
        // --- validateSettings ---
        (
            "settings: valid windows with service and targets",
            json!({
                "op": "validateSettings",
                "platform": "windows",
                "mode": "bypass",
                "processes": [
                    "C:\\Program Files\\Example\\Example.exe",
                    "service:BITS",
                    "children:steam.exe",
                    "browser.exe"
                ],
                "targets": {
                    "service:BITS": "routing",
                    "children:steam.exe": "node:nl-4",
                    "browser.exe": "proxy:socks5://127.0.0.1:1080",
                },
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        (
            "settings: valid linux with flatpak and appimage",
            json!({
                "op": "validateSettings",
                "platform": "linux",
                "mode": "proxyOnly",
                "processes": [
                    "flatpak:org.mozilla.firefox",
                    "exact:appimage:/home/u/Cursor-1.2.0.AppImage",
                    "children:/opt/claude/claude"
                ],
                "targets": {
                    "flatpak:org.mozilla.firefox": "block",
                },
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        (
            "settings: valid macos with bundle and binary",
            json!({
                "op": "validateSettings",
                "platform": "macos",
                "mode": "bypass",
                "processes": ["/Applications/Example.app/", "/usr/bin/curl"],
                "targets": {"/Applications/Example.app/": "direct"},
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        (
            "settings: reject ios platform",
            json!({
                "op": "validateSettings",
                "platform": "ios",
                "mode": "off",
                "processes": [],
                "targets": {},
                "xrayTunEnabled": true,
            }),
        ),
        (
            "settings: reject unknown mode",
            json!({
                "op": "validateSettings",
                "platform": "windows",
                "mode": "all",
                "processes": ["steam.exe"],
                "targets": {},
                "xrayTunEnabled": true,
            }),
        ),
        (
            "settings: reject active mode without vpn",
            json!({
                "op": "validateSettings",
                "platform": "android",
                "mode": "bypass",
                "processes": ["com.a.app"],
                "targets": {},
                "xrayTunEnabled": false,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        (
            "settings: reject active mode empty draft vs loaded",
            json!({
                "op": "validateSettings",
                "platform": "linux",
                "mode": "bypass",
                "processes": [],
                "targets": {},
                "xrayTunEnabled": true,
                "edited": false,
            }),
        ),
        (
            "settings: reject active mode empty edited draft",
            json!({
                "op": "validateSettings",
                "platform": "linux",
                "mode": "bypass",
                "processes": [],
                "targets": {},
                "xrayTunEnabled": true,
                "edited": true,
            }),
        ),
        (
            "settings: reject empty children rule",
            settings("linux", &["children:"]),
        ),
        (
            "settings: reject children unknown owner",
            settings("linux", &["children:-1"]),
        ),
        (
            "settings: reject linux flatpak rule on macos",
            settings("macos", &["flatpak:org.mozilla.firefox"]),
        ),
        (
            "settings: reject windows service rule on linux",
            settings("linux", &["service:BITS"]),
        ),
        (
            "settings: reject windows path on macos",
            settings("macos", &["C:\\Apps\\Browser.exe"]),
        ),
        (
            "settings: reject mac bundle on linux",
            settings("linux", &["/Applications/Browser.app/"]),
        ),
        (
            "settings: reject unix path on windows",
            settings("windows", &["/usr/bin/curl"]),
        ),
        (
            "settings: reject android non-package rule",
            settings("android", &["com.a.app", "children:com.example.app"]),
        ),
        (
            "settings: android clean deduplicates and drops self package",
            json!({
                "op": "validateSettings",
                "platform": "android",
                "mode": "bypass",
                "processes": ["com.elarni.debug", "org.b.app", "com.elarni.debug", "org.b.app"],
                "targets": {"com.elarni.debug": "direct", "org.b.app": "block"},
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
                "selfPackage": "com.elarni.debug",
                "clean": true,
            }),
        ),
        (
            "settings: android clean of self-only list flips mode off",
            json!({
                "op": "validateSettings",
                "platform": "android",
                "mode": "bypass",
                "processes": ["com.elarni.debug", "com.elarni.debug"],
                "targets": {"com.elarni.debug": "block"},
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
                "selfPackage": "com.elarni.debug",
                "clean": true,
            }),
        ),
        (
            "settings: android strict check refuses self package",
            json!({
                "op": "validateSettings",
                "platform": "android",
                "mode": "off",
                "processes": ["com.a.app", "com.elarni.debug"],
                "targets": {},
                "xrayTunEnabled": true,
                "selfPackage": "com.elarni.debug",
                "clean": false,
            }),
        ),
        (
            "settings: ownPort lists colliding rules in process order",
            json!({
                "op": "validateSettings",
                "platform": "windows",
                "mode": "bypass",
                "processes": ["z.exe", "a.exe", "z.exe"],
                "targets": {
                    "a.exe": "proxy:http://127.0.0.1:10891",
                    "z.exe": "proxy:socks5://127.0.0.1:10890",
                },
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": true,
            }),
        ),
        (
            "settings: invalid target beats ownPort collision",
            json!({
                "op": "validateSettings",
                "platform": "windows",
                "mode": "bypass",
                "processes": ["game.exe", "browser.exe"],
                "targets": {
                    "game.exe": "proxy:socks5://127.0.0.1:10890",
                    "browser.exe": "tor",
                },
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        (
            "settings: ownPort still refused while mode is off",
            json!({
                "op": "validateSettings",
                "platform": "android",
                "mode": "off",
                "processes": ["com.a.app"],
                "targets": {"com.a.app": "proxy:socks5://127.0.0.1:10890"},
                "xrayTunEnabled": true,
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        // --- encodeProfile ---
        (
            "encode: v1 without portable targets strips node target",
            json!({
                "op": "encodeProfile",
                "platform": "windows",
                "mode": "bypass",
                "processes": ["steam.exe", "telegram.exe"],
                "targets": {"telegram.exe": "node:abc"},
            }),
        ),
        (
            "encode: v2 strips node target and keeps block and proxy",
            json!({
                "op": "encodeProfile",
                "platform": "windows",
                "mode": "bypass",
                "processes": ["steam.exe", "game.exe", "telegram.exe"],
                "targets": {
                    "game.exe": "block",
                    "telegram.exe": "node:abc",
                    "steam.exe": "proxy:socks5://127.0.0.1:1080",
                },
            }),
        ),
        (
            "encode: reject ios platform",
            json!({
                "op": "encodeProfile",
                "platform": "ios",
                "mode": "off",
                "processes": [],
                "targets": {},
            }),
        ),
        (
            "encode: reject foreign path on linux",
            json!({
                "op": "encodeProfile",
                "platform": "linux",
                "mode": "bypass",
                "processes": ["C:\\Apps\\Browser.exe"],
                "targets": {},
            }),
        ),
        // --- decodeProfile ---
        (
            "decode: valid v1 macos",
            json!({
                "op": "decodeProfile",
                "text": valid_v1_macos,
                "platform": "macos",
            }),
        ),
        (
            "decode: valid v2 windows",
            json!({
                "op": "decodeProfile",
                "text": valid_v2_windows,
                "platform": "windows",
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
            }),
        ),
        (
            "decode: android self-only profile loads for editor refusal",
            json!({
                "op": "decodeProfile",
                "text": v2_android_self_only,
                "platform": "android",
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
                "selfPackage": "com.elarni.debug",
                "clean": true,
            }),
        ),
        (
            "decode: android profile refused on own socks port",
            json!({
                "op": "decodeProfile",
                "text": v2_android_proxy,
                "platform": "android",
                "socksPort": 10890,
                "httpPort": 10891,
                "httpInboundEnabled": false,
                "selfPackage": "com.elarni.debug",
                "clean": true,
            }),
        ),
        (
            "decode: android profile accepted when socks port moved",
            json!({
                "op": "decodeProfile",
                "text": v2_android_proxy,
                "platform": "android",
                "socksPort": 10950,
                "httpPort": 10891,
                "httpInboundEnabled": false,
                "selfPackage": "com.elarni.debug",
                "clean": true,
            }),
        ),
        (
            "decode: reject v2 node target",
            json!({
                "op": "decodeProfile",
                "text": v2_with_node,
                "platform": "windows",
            }),
        ),
        (
            "decode: reject extra envelope key",
            json!({
                "op": "decodeProfile",
                "text": v1_extra_key,
                "platform": "windows",
            }),
        ),
        (
            "decode: reject non-integer version",
            json!({
                "op": "decodeProfile",
                "text": v1_float_version,
                "platform": "android",
            }),
        ),
        (
            "decode: reject malformed json",
            json!({
                "op": "decodeProfile",
                "text": "{\"format\":",
                "platform": "windows",
            }),
        ),
        (
            "decode: reject platform mismatch",
            json!({
                "op": "decodeProfile",
                "text": v1_android_valid,
                "platform": "macos",
            }),
        ),
        (
            "decode: reject ios target platform",
            json!({
                "op": "decodeProfile",
                "text": v1_android_valid,
                "platform": "ios",
            }),
        ),
        // --- deleteTargets ---
        (
            "deleteTargets: rewrites deleted node targets to routing without dropping keys",
            json!({
                "op": "deleteTargets",
                "targets": {
                    "com.a": "node:s1",
                    "com.b": "node:s2",
                    "com.c": "node:s1",
                    "com.d": "direct",
                    "com.e": "proxy:socks5://127.0.0.1:1080",
                    "com.f": "block",
                },
                "deletedNodeIds": ["s1"],
                "processes": ["com.c", "com.a", "com.b", "com.d", "com.e", "com.f", "com.c"],
            }),
        ),
        (
            "deleteTargets: no matching server leaves changed false",
            json!({
                "op": "deleteTargets",
                "targets": {
                    "com.a": "node:s1",
                    "com.b": "direct",
                },
                "deletedNodeIds": ["s3"],
                "processes": ["com.a", "com.b"],
            }),
        ),
        (
            "deleteTargets: sorted moved order when processes omitted",
            json!({
                "op": "deleteTargets",
                "targets": {
                    "z.exe": "node:drop",
                    "a.exe": "node:drop",
                    "m.exe": "node:keep",
                },
                "deletedNodeIds": ["drop"],
            }),
        ),
        // --- remapTargets ---
        (
            "remapTargets: shown id wins, hidden or missing becomes routing",
            json!({
                "op": "remapTargets",
                "targets": {
                    "com.id": "node:backup-a",
                    "com.both": "node:old-a",
                    "com.same": "node:old-b",
                    "com.hidden": "node:old-h",
                    "com.gone": "node:old-x",
                    "com.direct": "direct",
                    "com.proxy": "proxy:socks5://127.0.0.1:1080",
                },
                "nodeIdMap": {
                    "backup-a": "new-a",
                    "old-a": "new-b",
                    "old-h": "hidden-h",
                },
                "shownNodeIds": ["new-a", "new-b"],
                "processes": ["com.gone", "com.hidden", "com.id", "com.both", "com.same", "com.direct", "com.proxy"],
            }),
        ),
        (
            "remapTargets: without shownNodeIds maps directly and rewrites missing to routing",
            json!({
                "op": "remapTargets",
                "targets": {
                    "/Applications/A.app/": "node:old-1",
                    "/Applications/B.app/": "node:old-2",
                    "/Applications/C.app/": "block",
                },
                "nodeIdMap": {
                    "old-1": "new-1",
                },
                "processes": ["/Applications/A.app/", "/Applications/B.app/", "/Applications/C.app/"],
            }),
        ),
    ]
}

#[test]
fn per_app_routing_fixture() {
    let mut seen_names = HashSet::new();
    let mut seen_requests = HashSet::new();
    let mut expected_cases = Vec::new();

    for (name, payload) in golden_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        let key = serde_json::to_string(&payload).unwrap();
        assert!(
            seen_requests.insert(key),
            "duplicate payload in fixture: {name}"
        );
        let (status, response) = call(payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], json!(1), "{name}: {response}");
        expected_cases.push(json!({
            "name": name,
            "operation": "perAppRouting",
            "payload": payload,
            "response": response,
        }));
    }

    let expected_text = fixture_text(
        &[("about", json!(PER_APP_FIXTURE_ABOUT))],
        &[("cases", &expected_cases)],
        1,
    );
    assert_golden(
        PER_APP_FIXTURE,
        &expected_text,
        "per_app_routing_fixture",
        |case| call(case["payload"].clone()),
    );
}

#[test]
fn compiler_and_per_app_proxy_parity() {
    let profile = json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "socks",
            "settings": {"servers": [{"address": "203.0.113.10", "port": 1080}]}
        }]
    });
    let socks_port = 10890u16;
    let http_port = 10891u16;

    let cases = [
        ("socks5://127.0.0.1:1080", false, true),
        ("socks://localhost:1080", false, true),
        ("SOCKS5://LOCALHOST:1080", false, true),
        ("http://[::1]:8080", true, true),
        ("socks5://127.8.9.10:1080", false, true),
        ("http://127.0.0.1", false, true),
        ("http://127.0.0.1:3128/", false, true),
        ("http://127.0.0.1:10891", false, true),
        ("http://127.0.0.1:10891", true, false),
        ("socks5://127.0.0.1:10890", false, false),
        ("https://127.0.0.1:1080", false, false),
        ("127.0.0.1:1080", false, false),
        ("socks5://192.0.2.1:1080", false, false),
        ("socks5://proxy.example:1080", false, false),
        ("socks5://127.0.0.1", false, false),
        ("socks5://127.0.0.1:0", false, false),
        ("http://127.0.0.1:0", false, false),
        ("socks5://user:pass@127.0.0.1:1080", false, false),
        ("http://127.0.0.1:8080/path", false, false),
        ("http://localhost:8000/abc/..", false, false),
        ("socks5://@localhost:1080", false, false),
        ("http://localhost:65536", false, false),
        ("http://localhost:-1", false, false),
        ("http://localhost:+80", false, false),
        ("http://example.org:999999999999999999999999", false, false),
        ("http://localhost:8080\\abc\\..", false, false),
        ("http://127.0.0.1:8080?x=1", false, false),
        ("http://127.0.0.1:8080#frag", false, false),
        ("socks5://127.0.0.1:\n1080", false, false),
        ("socks5://127.0.0.1:1080 x", false, false),
    ];

    for (proxy_url, http_enabled, expected_ok) in cases {
        let (status, reply) = call(json!({
            "op": "validateProxy",
            "text": proxy_url,
            "socksPort": socks_port,
            "httpPort": http_port,
            "httpInboundEnabled": http_enabled,
        }));
        assert_eq!(status, ELARNI_STATUS_OK, "{proxy_url}");
        assert_eq!(reply["ok"], json!(expected_ok), "{proxy_url}: {reply}");

        let runtime: RuntimeOptions = serde_json::from_value(json!({
            "httpInboundEnabled": http_enabled,
            "httpPort": http_port,
            "perAppMode": "bypass",
            "perAppProcesses": ["curl"],
            "perAppTargets": [{"process": "curl", "target": "proxy", "proxy": proxy_url}],
        }))
        .unwrap();
        let compiled = compile_profile(
            profile.clone(),
            None,
            socks_port,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        );
        assert_eq!(
            compiled.is_ok(),
            expected_ok,
            "compiler disagreed with validateProxy on {proxy_url} (http_enabled={http_enabled})"
        );
        if let Ok(result) = compiled {
            let config: Value = serde_json::from_slice(&result.config).unwrap();
            let outbound = config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| {
                    item["tag"]
                        .as_str()
                        .is_some_and(|tag| tag.contains("-app-"))
                })
                .expect("compiled per-app proxy outbound");
            assert_eq!(outbound["protocol"], reply["protocol"], "{proxy_url}");
            assert_eq!(
                outbound["settings"]["servers"][0]["address"], reply["host"],
                "{proxy_url}"
            );
            assert_eq!(
                outbound["settings"]["servers"][0]["port"], reply["port"],
                "{proxy_url}"
            );
        }
    }
}

#[test]
fn compiler_and_per_app_process_rule_parity() {
    let profile = json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "socks",
            "settings": {"servers": [{"address": "203.0.113.10", "port": 1080}]}
        }]
    });
    let max_rule = "a".repeat(MAX_PER_APP_RULE_BYTES);
    let too_long_rule = "a".repeat(MAX_PER_APP_RULE_BYTES + 1);

    let rules = [
        ("curl", true),
        ("-1", true),
        ("children:/opt/app", true),
        ("exact:/opt/app", true),
        ("children:exact:/opt/app", true),
        (max_rule.as_str(), true),
        ("", false),
        (" curl", false),
        ("curl ", false),
        ("bad\nname", false),
        ("children:", false),
        ("children:-1", false),
        ("children:children:/opt/app", false),
        ("exact:", false),
        ("children:exact:", false),
        (too_long_rule.as_str(), false),
    ];

    for (rule, expected_ok) in rules {
        let (status, reply) = call(json!({
            "op": "validateSettings",
            "platform": "linux",
            "mode": "bypass",
            "processes": [rule],
            "targets": {},
            "xrayTunEnabled": true,
        }));
        assert_eq!(status, ELARNI_STATUS_OK, "{rule:?}");
        assert_eq!(reply["ok"], json!(expected_ok), "{rule:?}: {reply}");

        let runtime: RuntimeOptions = serde_json::from_value(json!({
            "perAppMode": "bypass",
            "perAppProcesses": [rule],
        }))
        .unwrap();
        let compiled = compile_profile(
            profile.clone(),
            None,
            10890,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        );
        assert_eq!(
            compiled.is_ok(),
            expected_ok,
            "compiler disagreed with validateSettings on rule {rule:?}"
        );
    }
}

#[test]
fn boundaries_count_node_id_and_profile_size() {
    let settings = |processes: Value, targets: Value| {
        let (status, reply) = call(json!({
            "op": "validateSettings",
            "platform": "android",
            "mode": "bypass",
            "processes": processes,
            "targets": targets,
            "xrayTunEnabled": true,
        }));
        assert_eq!(status, ELARNI_STATUS_OK);
        reply
    };
    // 256 rules accepted; 257 rules refused with "count"; 257 + bad rule refused with rule error first.
    let valid_256: Vec<String> = (1..=MAX_PER_APP_RULES)
        .map(|i| format!("com.example.app{i}"))
        .collect();
    let valid_257: Vec<String> = (1..=MAX_PER_APP_RULES + 1)
        .map(|i| format!("com.example.app{i}"))
        .collect();
    let ok_256 = settings(json!(valid_256), json!({}));
    assert_eq!(ok_256["ok"], json!(true));

    let too_many = settings(json!(valid_257), json!({}));
    assert_eq!(too_many["ok"], json!(false));
    assert_eq!(too_many["cause"], json!("count"));

    let mut bad_after_257 = valid_257.clone();
    bad_after_257.push("bad name".to_owned());
    let bad_beats_count = settings(json!(bad_after_257), json!({}));
    assert_eq!(bad_beats_count["ok"], json!(false));
    assert_eq!(bad_beats_count["cause"], json!("androidPackages"));
    assert_eq!(bad_beats_count["rule"], json!("bad name"));

    // node:<id> 1..=128 bytes accepted; 129 bytes rejected.
    let node_128 = format!("node:{}", "x".repeat(MAX_PER_APP_NODE_ID_BYTES));
    let node_129 = format!("node:{}", "x".repeat(MAX_PER_APP_NODE_ID_BYTES + 1));
    let ok_node = settings(json!(["com.a.app"]), json!({"com.a.app": node_128}));
    assert_eq!(ok_node["ok"], json!(true));

    let bad_node = settings(json!(["com.a.app"]), json!({"com.a.app": node_129}));
    assert_eq!(bad_node["ok"], json!(false));
    assert_eq!(bad_node["cause"], json!("target"));

    // 2 MiB UTF-8 byte boundary on decodeProfile.
    let base = json!({
        "format": "elarni-per-app",
        "version": 1,
        "platform": "linux",
        "mode": "bypass",
        "processes": ["curl"],
    })
    .to_string();
    let exact_max = format!(
        "{}{}",
        base,
        " ".repeat(MAX_PER_APP_PROFILE_BYTES - base.len())
    );
    assert_eq!(exact_max.len(), MAX_PER_APP_PROFILE_BYTES);
    let (_, ok_max) = call(json!({
        "op": "decodeProfile",
        "text": exact_max,
        "platform": "linux",
    }));
    assert_eq!(ok_max["ok"], json!(true));

    let over_max = format!("{exact_max} ");
    let (_, too_large) = call(json!({
        "op": "decodeProfile",
        "text": over_max,
        "platform": "linux",
    }));
    assert_eq!(too_large["ok"], json!(false));
    assert_eq!(too_large["cause"], json!("tooLarge"));

    // Multibyte UTF-8 counts bytes, not scalar count.
    let multibyte_over = format!(
        "{{\"a\":\"{}\"}}",
        "é".repeat(MAX_PER_APP_PROFILE_BYTES / 2)
    );
    assert!(multibyte_over.len() > MAX_PER_APP_PROFILE_BYTES);
    let (_, utf8_over) = call(json!({
        "op": "decodeProfile",
        "text": multibyte_over,
        "platform": "android",
    }));
    assert_eq!(utf8_over["ok"], json!(false));
    assert_eq!(utf8_over["cause"], json!("tooLarge"));
}

#[test]
fn ffi_rejects_malformed_shapes_with_invalid_argument() {
    let bad_payloads = [
        // Non-object top-level payloads (positional arrays, null, primitives).
        json!([
            "validateProxy",
            "socks5://127.0.0.1:1080",
            10890,
            10891,
            false
        ]),
        json!(["deleteTargets", {}, [], []]),
        json!(null),
        json!(true),
        json!(42),
        json!("validateProxy"),
        // Missing or non-string op discriminant (including externally-tagged object).
        json!({}),
        json!({"op": {"validateProxy": null}}),
        json!({"op": 1}),
        json!({"op": null}),
        json!({"op": []}),
        json!({"op": "unknownOp"}),
        // Externally-tagged enum objects or non-strings for platform / mode.
        json!({"op": "validateSettings", "platform": {"linux": null}, "mode": "off"}),
        json!({"op": "validateSettings", "platform": "linux", "mode": {"bypass": null}}),
        json!({"op": "validateSettings", "platform": null, "mode": "off"}),
        json!({"op": "validateSettings", "platform": "linux", "mode": 7}),
        json!({"op": "decodeProfile", "text": "{}", "platform": {"macos": null}}),
        json!({"op": "encodeProfile", "platform": {"windows": null}, "mode": "off"}),
        json!({"op": "encodeProfile", "platform": "windows", "mode": {"off": null}}),
        // Non-object nested maps (positional empty arrays, pair arrays, null).
        json!({"op": "validateSettings", "platform": "linux", "mode": "off", "targets": []}),
        json!({"op": "validateSettings", "platform": "linux", "mode": "off", "targets": [["curl", "block"]]}),
        json!({"op": "validateSettings", "platform": "linux", "mode": "off", "targets": null}),
        json!({"op": "encodeProfile", "platform": "linux", "mode": "off", "targets": []}),
        json!({"op": "deleteTargets", "targets": [], "deletedNodeIds": ["a"]}),
        json!({"op": "deleteTargets", "targets": [["a", "node:1"]], "deletedNodeIds": ["1"]}),
        json!({"op": "deleteTargets", "targets": null, "deletedNodeIds": ["1"]}),
        json!({"op": "remapTargets", "targets": [], "nodeIdMap": {}}),
        json!({"op": "remapTargets", "targets": {}, "nodeIdMap": []}),
        json!({"op": "remapTargets", "targets": {}, "nodeIdMap": [["a", "b"]]}),
        // Unknown fields (deny_unknown_fields) and cross-op field leaks on every op.
        json!({"op": "validateProxy", "text": "socks5://127.0.0.1:1080", "unknown": 1}),
        json!({"op": "validateProxy", "text": "socks5://127.0.0.1:1080", "deletedNodeIds": []}),
        json!({"op": "validateSettings", "platform": "linux", "mode": "off", "extra": true}),
        json!({"op": "decodeProfile", "text": "{}", "platform": "linux", "extra": true}),
        json!({"op": "encodeProfile", "platform": "linux", "mode": "off", "extra": true}),
        json!({"op": "deleteTargets", "targets": {}, "deletedNodeIds": [], "extra": true}),
        json!({"op": "remapTargets", "targets": {}, "nodeIdMap": {}, "extra": true}),
        // Invalid port types / ranges.
        json!({"op": "validateProxy", "text": "socks5://127.0.0.1:1080", "socksPort": -1}),
        json!({"op": "validateProxy", "text": "socks5://127.0.0.1:1080", "socksPort": 65536}),
        json!({"op": "validateProxy", "text": "socks5://127.0.0.1:1080", "socksPort": "10890"}),
    ];

    for payload in bad_payloads {
        let (status, response) = call(payload.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got status={status} response={response}"
        );
    }
}
