//! The shared subscription cases (stage 0 of the subscription move), run through the FFI the
//! apps call, and the rules they do not cover.
use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::subscription::{RefreshHours, refresh_hours, valid_fallback_host, valid_refresh_hours};

const SCHEDULE: &str = include_str!("../tests/fixtures/subscription_schedule.json");
const MERGE: &str = include_str!("../tests/fixtures/subscription_merge.json");
const FETCH_OPTIONS_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/subscription_fetch_options.json"
);
const FETCH_OPTIONS_ABOUT: &str = "Golden cases for subscriptionFetchOptions, refreshHours, and \
    fallbackHosts. Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain \
    subscription_fetch_options_fixture.";

fn call(operation: &str, payload: Value) -> (ElarniStatus, Value) {
    let request =
        json!({"schemaVersion": 1, "operation": operation, "payload": payload}).to_string();
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    // The test owns the handle, the request bytes and the returned buffer.
    unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        (status, serde_json::from_slice(&reply).unwrap())
    }
}

/// Expected keys only, each present (a null too); numbers within a millisecond.
fn assert_subset(case: &str, path: &str, want: &Value, got: &Value) {
    match (want, got) {
        (Value::Object(want), Value::Object(got)) => {
            for (key, value) in want {
                let got = got
                    .get(key)
                    .unwrap_or_else(|| panic!("{case}: {path}.{key} missing"));
                assert_subset(case, &format!("{path}.{key}"), value, got);
            }
        }
        (Value::Number(want), Value::Number(got)) => {
            let (want, got) = (want.as_f64().unwrap(), got.as_f64().unwrap());
            assert!(
                (want - got).abs() < 0.001,
                "{case}: {path} want {want}, got {got}"
            );
        }
        _ => assert_eq!(want, got, "{case}: {path}"),
    }
}

#[test]
fn schedule_cases() {
    let fixture: Value = serde_json::from_str(SCHEDULE).unwrap();
    let now = &fixture["now"];
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 30);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut payload = json!({"op": case["op"], "now": now, "hours": case["hours"]});
        for key in ["state", "jitter", "code", "manual", "at"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        let (status, reply) = call("subscriptionSchedule", payload);
        if let Some(error) = case["expect"].get("error") {
            assert_eq!(status as u64, case["expect"]["status"], "{name}: {reply}");
            assert_eq!(&reply["error"], error, "{name}");
            continue;
        }
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_subset(name, "", &case["expect"], &reply);
    }
}

/// The schedule only adds to and compares times, so every case answers the same with its times
/// counted from `now` (Apple sends them so: a Date counts from 2001, and converting it to Unix
/// seconds and back can move it by a rounding step).
#[test]
fn schedule_is_the_same_from_any_now() {
    fn shift(value: &mut Value, offset: f64) {
        for key in ["nextRefreshAt", "lastSuccessfulFetch", "at"] {
            if let Some(time) = value.get(key).and_then(Value::as_f64) {
                value[key] = json!(time - offset);
            }
        }
    }
    let fixture: Value = serde_json::from_str(SCHEDULE).unwrap();
    let now = fixture["now"].as_f64().unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["expect"].get("error").is_some() {
            continue;
        }
        let mut payload = json!({"op": case["op"], "now": 0.0, "hours": case["hours"]});
        for key in ["state", "jitter", "code", "manual", "at"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        shift(&mut payload, now);
        if payload.get("state").is_some() {
            shift(&mut payload["state"], now);
        }
        let mut expect = case["expect"].clone();
        shift(&mut expect, now);
        if expect.get("state").is_some() {
            shift(&mut expect["state"], now);
        }
        let (status, reply) = call("subscriptionSchedule", payload);
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_subset(name, "", &expect, &reply);
    }
}

fn resolve_configs(nodes: &Value, configs: &Value) -> Value {
    let mut nodes = nodes.clone();
    for node in nodes.as_array_mut().into_iter().flatten() {
        if let Some(name) = node["config"].as_str() {
            node["config"] = configs[name].clone();
        }
    }
    nodes
}

#[test]
fn merge_cases() {
    let fixture: Value = serde_json::from_str(MERGE).unwrap();
    let configs = &fixture["configs"];
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut payload = json!({
            "previous": resolve_configs(&case["previous"], configs),
            "imported": resolve_configs(&case["imported"], configs),
            "now": fixture["now"],
        });
        for key in ["selected", "automation", "explicitImport", "importSkipped"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        let (status, reply) = call("subscriptionMerge", payload);
        let expect = &case["expect"];
        if let Some(error) = expect.get("error") {
            assert_eq!(status as u64, expect["status"], "{name}: {reply}");
            assert_eq!(&reply["error"], error, "{name}");
            continue;
        }
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        if let Some(nodes) = expect.get("nodes") {
            let nodes = resolve_configs(nodes, configs);
            let got = reply["nodes"].as_array().unwrap();
            assert_eq!(
                got.len(),
                nodes.as_array().unwrap().len(),
                "{name}: {reply}"
            );
            for (want, got) in nodes.as_array().unwrap().iter().zip(got) {
                assert_subset(name, "node", want, got);
                // A config is returned only when it is not the imported one.
                if want.get("config").is_none() {
                    assert!(
                        got.get("config").is_none(),
                        "{name}: unexpected config {got}"
                    );
                }
            }
        }
        if let Some(selection) = expect.get("selection") {
            assert_eq!(
                reply["selection"]["action"], selection["action"],
                "{name}: {reply}"
            );
            assert_eq!(
                reply["selection"].get("candidates"),
                Some(&selection["candidates"]),
                "{name}: candidates"
            );
        }
        if let Some(skipped) = expect.get("skipped") {
            assert_eq!(&reply["skipped"], skipped, "{name}");
        }
    }
}

#[test]
fn refresh_hours_resolve_once() {
    let hours = |user: Value, provider: Option<i64>, setting: Option<i64>| {
        refresh_hours(&RefreshHours {
            user: (!user.is_null()).then_some(user),
            provider,
            setting,
        })
    };
    assert_eq!(hours(json!(" 12 "), Some(2), Some(4)), 12);
    assert_eq!(hours(json!(500), None, None), 168);
    assert_eq!(hours(json!("-3"), Some(2), None), 1);
    assert_eq!(hours(json!(6.0), None, None), 6);
    assert_eq!(hours(json!(6.5), Some(2), None), 2);
    assert_eq!(hours(json!("abc"), None, Some(0)), 1);
    assert_eq!(hours(json!(true), None, Some(400)), 168);
    assert_eq!(hours(Value::Null, Some(169), None), 4);
}

#[test]
fn malformed_requests_are_refused_without_a_panic() {
    for payload in [
        json!({"op": "success", "now": 1.0}),
        json!({"op": "success", "now": 1.0, "jitter": 1.5}),
        json!({"op": "failure", "now": 1.0}),
        json!({"op": "later", "now": 1.0}),
        json!({"op": "next"}),
        json!({"op": "next", "now": 1.0, "extra": 1}),
    ] {
        let (status, reply) = call("subscriptionSchedule", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    let node = json!({"id": "a", "format": "xrayProfile", "config": {}});
    for payload in [
        json!({"imported": [], "now": 1.0, "previous": [node, node]}),
        json!({"imported": [], "now": 1.0, "previous": [{"id": "", "config": {}}]}),
        json!({"now": 1.0}),
        json!({"imported": [{"config": {}}], "now": 1.0}),
        json!({"imported": [{"format": "xrayProfile", "config": null}], "now": 1.0, "explicitImport": true}),
        json!({"imported": [{"format": "xrayOutbound", "config": {}}], "now": 1.0}),
        json!({"imported": [{"format": "xrayProfile", "config": {}, "refused": true}, {"format": "xrayProfile", "config": {}}],
            "importSkipped": {"count": u64::MAX}, "now": 1.0}),
    ] {
        let (status, reply) = call("subscriptionMerge", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
}

/// Apple stored bare outbounds without a format; they keep their IDs and health as Xray profiles.
#[test]
fn a_legacy_bare_outbound_matches_its_wrapped_profile() {
    let outbound = json!({"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "d1.example", "port": 443, "password": "p"}]}});
    for format in ["xrayOutbound", ""] {
        let (status, reply) = call(
            "subscriptionMerge",
            json!({
                "previous": [{"id": "old", "format": format, "config": outbound, "name": "DE"}],
                // Renamed, so only the config can pair them.
                "imported": [{"format": "xrayProfile", "config": {"outbounds": [outbound]}, "name": "DE renamed"}],
                "now": 1.0,
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert_eq!(reply["nodes"][0]["previousId"], "old", "{reply}");
        assert_eq!(reply["nodes"][0]["unchanged"], true, "{reply}");
    }
}

/// A stored server whose config the app can no longer read (a lost Keychain item on Apple) is sent
/// as an empty config: the name stage still continues its ID, and the refresh repairs it.
#[test]
fn a_server_whose_config_is_lost_keeps_its_id_by_name() {
    let outbound = json!({"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "d1.example", "port": 443, "password": "p"}]}});
    let (status, reply) = call(
        "subscriptionMerge",
        json!({
            "previous": [{"id": "old", "format": "xrayProfile", "config": {}, "name": "DE",
                          "lastSuccessAt": 1.0}],
            "imported": [{"format": "xrayProfile", "config": {"outbounds": [outbound]}, "name": "DE"}],
            "selected": "old",
            "now": 2.0,
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["nodes"][0]["previousId"], "old", "{reply}");
    assert_eq!(reply["nodes"][0]["unchanged"], false, "{reply}");
    assert_eq!(reply["selection"]["action"], "keep", "{reply}");
}

/// The merge fixture's Xray configs are ones the compiler accepts, so its cases test real servers.
#[test]
fn merge_fixture_configs_compile() {
    let fixture: Value = serde_json::from_str(MERGE).unwrap();
    for (name, config) in fixture["configs"].as_object().unwrap() {
        if config.get("outbounds").is_none() {
            continue; // a Telegram proxy
        }
        crate::profile::compile_profile(
            config.clone(),
            None,
            1080,
            crate::model::PacketBackend::NativeTun2Proxy,
            1500,
            &crate::model::RuntimeOptions::default(),
            None,
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    // The looping group choice the merge case relies on does not compile.
    let mut looping = fixture["configs"]["group_loop"].clone();
    looping["elarniGroups"][0]["selected"] = json!("b");
    assert!(
        crate::profile::compile_profile(
            looping,
            None,
            1080,
            crate::model::PacketBackend::NativeTun2Proxy,
            1500,
            &crate::model::RuntimeOptions::default(),
            None,
        )
        .is_err()
    );
}

/// A provider that rotates every server's key keeps each ID by name, protocol, network and
/// security; the logical stage stays linear (the desktop test of 1,024 rotated keys moved here).
#[test]
fn rotated_keys_keep_their_ids_quickly() {
    let server = |index: usize, key: &str| {
        json!({"format": "xrayProfile", "name": format!("Server {index}"),
        "config": {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": format!("s{index}.example"), "port": 443,
            "users": [{"id": format!("{key}-{index}"), "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality"}}]}})
    };
    let previous: Vec<Value> = (0..4000)
        .map(|index| {
            let mut node = server(index, "old");
            node["id"] = json!(format!("id{index}"));
            node
        })
        .collect();
    let imported: Vec<Value> = (0..4000).map(|index| server(index, "new")).collect();
    let started = std::time::Instant::now();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    let nodes = reply["nodes"].as_array().unwrap();
    assert!(
        nodes
            .iter()
            .enumerate()
            .all(
                |(index, node)| node["previousId"] == json!(format!("id{index}"))
                    && node["unchanged"] == false
            )
    );
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// Replacing a removed selection stays linear with a long recovery list.
#[test]
fn replacing_a_selection_in_a_large_feed_is_quick() {
    let server = |index: usize| json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": format!("s{index}.example"), "port": 443, "password": "p"}]}}]});
    let previous: Vec<Value> = (0..16_000)
        .map(|index| json!({"id": format!("id{index}"), "format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let imported: Vec<Value> = (1..16_000)
        .map(|index| json!({"format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let ids: Vec<String> = (0..16_000)
        .rev()
        .map(|index| format!("id{index}"))
        .collect();
    let started = std::time::Instant::now();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0, "selected": "id0",
            "automation": {"enabled": true, "nodeIDs": ids}}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["selection"]["action"], "replace");
    let candidates = reply["selection"]["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 15_999);
    assert_eq!(candidates[0], json!({"position": 15_998}));
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// Equal configs pair in one pass, so a large feed costs one identity per server.
#[test]
fn a_large_feed_merges_quickly() {
    let server = |index: usize| json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": format!("s{index}.example"), "port": 443, "password": "p"}]}}]});
    let previous: Vec<Value> = (0..4000)
        .map(|index| json!({"id": format!("id{index}"), "format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let imported: Vec<Value> = (0..4000)
        .rev()
        .map(|index| json!({"format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let started = std::time::Instant::now();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["nodes"][0]["previousId"], "id3999");
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// The apps write times as Unix seconds with every fraction bit (Apple's Date) and read the
/// replies exactly. A stored time read one step off comes back as another time, so a refresh due
/// at that very time waits (seen on macOS: an approval not retried after two hours).
#[test]
fn times_read_back_exactly() {
    // The reply's "at" as a platform reads it: correctly rounded, not through serde_json.
    fn next_at(stored: f64) -> f64 {
        let request = json!({"schemaVersion": 1, "operation": "subscriptionSchedule", "payload": {
            "op": "next", "state": {"status": "needsApproval", "nextRefreshAt": stored},
            "hours": {"setting": 4}, "now": 1_767_225_600.0}})
        .to_string();
        let handle = elarni_handle_new();
        let mut output = ElarniBuffer::default();
        // The test owns the handle, the request bytes and the returned buffer.
        let text = unsafe {
            let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
            assert_eq!(status, ELARNI_STATUS_OK);
            let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
            elarni_buffer_free(output);
            elarni_handle_free(handle);
            String::from_utf8(reply).unwrap()
        };
        let number = text.split("\"at\":").nth(1).unwrap();
        let end = number.find([',', '}']).unwrap();
        number[..end].parse().unwrap()
    }
    let mut missed = Vec::new();
    let mut bits: u64 = 1;
    for _ in 0..2000 {
        // Times in 2026-2038 with every fraction bit used.
        bits = bits
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let stored = f64::from_bits(0x41DA_0000_0000_0000 | (bits >> 12));
        if next_at(stored) != stored {
            missed.push(stored);
        }
    }
    assert!(
        missed.is_empty(),
        "{} of 2000 times read back off, e.g. {:?}",
        missed.len(),
        &missed[..missed.len().min(3)]
    );
}

fn format_fetch_options_fixture(
    about: &str,
    refresh_hours_cases: &[Value],
    fallback_host_cases: &[Value],
    cases: &[Value],
) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!(
        " \"about\": {},\n",
        serde_json::to_string(about).unwrap()
    ));
    for (index, (label, items)) in [
        ("refreshHoursCases", refresh_hours_cases),
        ("fallbackHostCases", fallback_host_cases),
        ("cases", cases),
    ]
    .into_iter()
    .enumerate()
    {
        out.push_str(&format!(" \"{label}\": [\n"));
        for (i, item) in items.iter().enumerate() {
            out.push_str("  ");
            out.push_str(&serde_json::to_string(item).unwrap());
            if i + 1 < items.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(if index < 2 { " ],\n" } else { " ]\n" });
    }
    out.push_str("}\n");
    out
}

#[test]
fn subscription_fetch_options_fixture() {
    let max_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let over_max_host = format!("{max_host}e");
    assert_eq!(max_host.len(), 253);
    assert_eq!(over_max_host.len(), 254);

    let refresh_hours_cases: Vec<Value> = [
        ("1", true),
        ("2", true),
        ("9", true),
        ("10", true),
        ("99", true),
        ("100", true),
        ("159", true),
        ("160", true),
        ("168", true),
        ("", false),
        ("0", false),
        ("00", false),
        ("01", false),
        ("09", false),
        ("012", false),
        ("169", false),
        ("999", false),
        ("-1", false),
        ("+1", false),
        ("1.5", false),
        ("2h", false),
        (" 2", false),
        ("2 ", false),
        ("soon", false),
    ]
    .into_iter()
    .map(|(value, expected)| {
        assert_eq!(
            valid_refresh_hours(value),
            expected,
            "refreshHours {value:?}"
        );
        json!({"value": value, "valid": expected})
    })
    .collect();

    let fallback_host_cases: Vec<Value> = [
        ("mirror.example", true),
        ("Mirror.Example", true),
        ("sub-1.mirror.example", true),
        ("localhost", true),
        ("127.0.0.1", true),
        ("192.0.2.1", true),
        ("[::1]", true),
        ("[2001:db8::1]", true),
        ("[2001:DB8::1]", true),
        ("[::ffff:192.0.2.1]", true),
        ("127.0.0.1.", true),
        ("a..b", true),
        ("-bad.example", true),
        (max_host.as_str(), true),
        ("", false),
        (" ", false),
        (" mirror.example", false),
        ("mirror.example ", false),
        ("mirror.example:443", false),
        ("mirror.example:8443", false),
        ("[::1]:443", false),
        ("[::1]:8443", false),
        ("::1", false),
        ("2001:db8::1", false),
        ("[]", false),
        ("[not-ip]", false),
        ("[::1", false),
        ("::1]", false),
        ("[::1][::2]", false),
        ("https://mirror.example", false),
        ("mirror.example/feed", false),
        ("mirror.example?a=1", false),
        ("mirror.example#frag", false),
        ("user@mirror.example", false),
        ("foo_bar.example", false),
        ("m\u{00fc}nchen.example", false),
        ("foo:bar", false),
        (":443", false),
        (over_max_host.as_str(), false),
    ]
    .into_iter()
    .map(|(host, expected)| {
        assert_eq!(valid_fallback_host(host), expected, "fallbackHost {host:?}");
        json!({"host": host, "valid": expected})
    })
    .collect();

    let eight_hosts: Vec<String> = (1..=8).map(|i| format!("mirror{i}.example")).collect();
    let nine_hosts: Vec<String> = (1..=9).map(|i| format!("mirror{i}.example")).collect();
    let nine_with_dupes = [
        "a.example",
        "b.example",
        "a.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "a.example",
    ];
    let desktop = |options: Value| json!({"options": options, "requireFallbackHosts": false, "deduplicateFallbackHosts": true});
    let apple = |options: Value| json!({"options": options, "requireFallbackHosts": true, "deduplicateFallbackHosts": false});
    let android = |options: Value, hosts: Value| json!({"options": options, "fallbackHosts": hosts, "requireFallbackHosts": false, "deduplicateFallbackHosts": false});

    let raw_cases: Vec<(&str, Value)> = vec![
        (
            "desktop: missing override and omitted fallbackHosts",
            desktop(json!({})),
        ),
        (
            "desktop: explicit null fallbackHosts defaults to empty",
            desktop(json!({"fallbackHosts": null})),
        ),
        (
            "desktop: all fields with refreshHours 1 and dedup order preserved",
            desktop(json!({
                "fallbackHosts": ["b.example", "127.0.0.1", "b.example", "[::1]", "127.0.0.1"],
                "userAgent": "ElarniTest/1.0",
                "connectAddress": "192.0.2.10",
                "httpHost": "cdn.example",
                "fragmentLength": "10-20",
                "fragmentInterval": "5-10",
                "refreshHours": "1"
            })),
        ),
        (
            "desktop: refreshHours upper bound 168",
            desktop(json!({"fallbackHosts": [], "refreshHours": "168"})),
        ),
        (
            "desktop: 8 valid hosts accepted",
            desktop(json!({"fallbackHosts": eight_hosts})),
        ),
        (
            "desktop: 9 hosts rejected before deduplication",
            desktop(json!({"fallbackHosts": nine_with_dupes})),
        ),
        (
            "desktop: leading zero refreshHours 01 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "01"})),
        ),
        (
            "desktop: leading zero refreshHours 012 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "012"})),
        ),
        (
            "desktop: refreshHours 0 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "0"})),
        ),
        (
            "desktop: refreshHours 169 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "169"})),
        ),
        (
            "desktop: whitespace refreshHours rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": " 2"})),
        ),
        (
            "desktop: non-string refreshHours rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": 2})),
        ),
        (
            "desktop: null refreshHours rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": null})),
        ),
        (
            "desktop: non-string transport option rejected",
            desktop(json!({"fallbackHosts": [], "userAgent": 123})),
        ),
        (
            "desktop: unknown option key rejected",
            desktop(json!({"fallbackHosts": [], "unknown": "x"})),
        ),
        (
            "desktop: non-array fallbackHosts rejected",
            desktop(json!({"fallbackHosts": "mirror.example"})),
        ),
        (
            "desktop: non-string fallbackHost entry rejected",
            desktop(json!({"fallbackHosts": ["mirror.example", 42]})),
        ),
        (
            "desktop: fallbackHost with default port 443 rejected",
            desktop(json!({"fallbackHosts": ["mirror.example:443"]})),
        ),
        (
            "desktop: fallbackHost unbracketed IPv6 rejected",
            desktop(json!({"fallbackHosts": ["::1"]})),
        ),
        (
            "apple: missing fallbackHosts rejected when required",
            apple(json!({"refreshHours": "6"})),
        ),
        (
            "apple: null fallbackHosts rejected when required",
            apple(json!({"fallbackHosts": null})),
        ),
        (
            "apple: missing override with empty fallbackHosts accepted",
            apple(json!({"fallbackHosts": []})),
        ),
        (
            "apple: duplicates kept in order when deduplicate is false",
            apple(
                json!({"fallbackHosts": ["b.example", "a.example", "b.example"], "refreshHours": "12"}),
            ),
        ),
        (
            "apple: 9 hosts rejected",
            apple(json!({"fallbackHosts": nine_hosts})),
        ),
        (
            "apple: invalid fallback host rejected",
            apple(json!({"fallbackHosts": ["https://mirror.example"]})),
        ),
        (
            "android: separate fallbackHosts accepted with missing override",
            android(
                json!({"userAgent": "Synthetic/1.0"}),
                json!(["mirror.example", "[2001:db8::1]"]),
            ),
        ),
        (
            "android: separate fallbackHosts with 8 hosts and refreshHours 168",
            android(json!({"refreshHours": "168"}), json!(eight_hosts)),
        ),
        (
            "android: separate fallbackHosts with 9 hosts rejected as tooManyFallbackHosts",
            android(json!({}), json!(nine_hosts)),
        ),
        (
            "android: separate fallbackHosts with invalid host rejected as invalidFallbackHost",
            android(json!({}), json!(["[::1]:443"])),
        ),
        (
            "android: fallbackHosts inside options rejected when separate fallbackHosts sent",
            android(json!({"fallbackHosts": ["a.example"]}), json!([])),
        ),
        (
            "android: invalid refreshHours wins over invalid fallbackHosts",
            android(json!({"refreshHours": "0"}), json!(nine_hosts)),
        ),
        (
            "android: empty refreshHours rejected",
            android(json!({"refreshHours": ""}), json!([])),
        ),
        (
            "android: unknown option key rejected",
            android(json!({"customRefresh": "true"}), json!([])),
        ),
    ];

    let mut expected_cases = Vec::with_capacity(raw_cases.len());
    for (name, payload) in raw_cases {
        let (status, response) = call("subscriptionFetchOptions", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({
            "name": name,
            "payload": payload,
            "response": response,
        }));
    }

    let expected_text = format_fetch_options_fixture(
        FETCH_OPTIONS_ABOUT,
        &refresh_hours_cases,
        &fallback_host_cases,
        &expected_cases,
    );
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(FETCH_OPTIONS_FIXTURE, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(FETCH_OPTIONS_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain subscription_fetch_options_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(
        committed["refreshHoursCases"].as_array().unwrap(),
        &refresh_hours_cases
    );
    assert_eq!(
        committed["fallbackHostCases"].as_array().unwrap(),
        &fallback_host_cases
    );
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(committed_cases.len(), expected_cases.len());
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "stale fixture case '{name}'");
        let (status, actual) = call(
            "subscriptionFetchOptions",
            committed_case["payload"].clone(),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain subscription_fetch_options_fixture"
    );
}

#[test]
fn subscription_fetch_options_malformed_requests_and_boundaries() {
    for hours in 0u16..=1000 {
        let text = hours.to_string();
        assert_eq!(
            valid_refresh_hours(&text),
            (1..=168).contains(&hours),
            "{text}"
        );
    }
    for host in ["mirror.example:", "[::1]:", "bad]host", "bad[host"] {
        assert!(!valid_fallback_host(host), "{host}");
    }
    for payload in [
        // Positional JSON arrays must be rejected rather than deserialized into struct fields.
        json!([{}, null, false, false]),
        json!([]),
        json!(null),
        json!("options"),
        json!(123),
        json!({}),
        json!({"options": []}),
        json!({"options": null}),
        json!({"options": "bad"}),
        json!({"options": {}, "extra": true}),
        json!({"options": {}, "requireFallbackHosts": "true"}),
        json!({"options": {}, "deduplicateFallbackHosts": 1}),
    ] {
        let (status, reply) = call("subscriptionFetchOptions", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    // Explicit `fallbackHosts: null` still counts as supplying the separate field and must not
    // silently bypass duplicate-field rejection when `options.fallbackHosts` is also present.
    for require in [true, false] {
        let (status, reply) = call(
            "subscriptionFetchOptions",
            json!({
                "options": {"fallbackHosts": ["a.example"]},
                "fallbackHosts": null,
                "requireFallbackHosts": require,
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert_eq!(reply["ok"], false, "{reply}");
        assert_eq!(reply["issue"], "unknownField", "{reply}");
    }
    // Standalone separate `fallbackHosts: null` keeps required vs optional behavior.
    let (status, required_null) = call(
        "subscriptionFetchOptions",
        json!({"options": {}, "fallbackHosts": null, "requireFallbackHosts": true}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{required_null}");
    assert_eq!(required_null["ok"], false, "{required_null}");
    assert_eq!(
        required_null["issue"], "missingFallbackHosts",
        "{required_null}"
    );
    let (status, optional_null) = call(
        "subscriptionFetchOptions",
        json!({"options": {}, "fallbackHosts": null, "requireFallbackHosts": false}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{optional_null}");
    assert_eq!(optional_null["ok"], true, "{optional_null}");
    assert_eq!(optional_null["fallbackHosts"], json!([]), "{optional_null}");
}
