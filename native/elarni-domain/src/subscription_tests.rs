//! The shared subscription cases (stage 0 of the subscription move), run through the FFI the
//! apps call, and the rules they do not cover.
use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::subscription::{
    AppleFailureKind, AppleScheduleState, AppleStepAction, ManagedScheduleRequest, RefreshHours,
    SubscriptionError, managed_refresh_schedule, refresh_hours,
};

const SCHEDULE: &str = include_str!("../tests/fixtures/subscription_schedule.json");
const MERGE: &str = include_str!("../tests/fixtures/subscription_merge.json");
const MANAGED_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/managed_refresh_schedule.json"
);
const MANAGED_FIXTURE_ABOUT: &str = "Golden cases for managedRefreshSchedule (v1). Regenerate \
with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain managed_refresh_schedule_fixture.";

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

fn call_raw(request: &str) -> (ElarniStatus, Value) {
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

fn format_managed_fixture(about: &str, cases: &[Value]) -> String {
    let mut out = String::from("{\n \"about\": ");
    out.push_str(&serde_json::to_string(about).unwrap());
    out.push_str(",\n \"cases\": [\n");
    for (index, case) in cases.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&serde_json::to_string(case).unwrap());
        if index + 1 < cases.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(" ]\n}\n");
    out
}

fn managed_fixture_cases() -> Vec<(String, Value)> {
    // Each row is [name, payload]; times are anchored at 2026-01-01T00:00:00Z (1767225600.0).
    const CASES: &str = r#"[
        ["retryDelay cap: failures 0 treated as 1 -> 60 s", {"op":"retryDelay","failures":0,"mode":"cap"}],
        ["retryDelay cap: omitted mode defaults to cap -> 60 s", {"op":"retryDelay","failures":1}],
        ["retryDelay cap: failure 1 -> 60 s", {"op":"retryDelay","failures":1,"mode":"cap"}],
        ["retryDelay cap: failure 2 -> 300 s", {"op":"retryDelay","failures":2,"mode":"cap"}],
        ["retryDelay cap: failure 3 -> 1800 s", {"op":"retryDelay","failures":3,"mode":"cap"}],
        ["retryDelay cap: 4th consecutive failure caps at 1800 s", {"op":"retryDelay","failures":4,"mode":"cap"}],
        ["retryDelay cap: 9th consecutive failure stays capped at 1800 s", {"op":"retryDelay","failures":9,"mode":"cap"}],
        ["retryDelay reset: failure 1 (retryIndex 0 -> 1) -> 60 s", {"op":"retryDelay","failures":1,"mode":"reset"}],
        ["retryDelay reset: failure 2 (retryIndex 1 -> 2) -> 300 s", {"op":"retryDelay","failures":2,"mode":"reset"}],
        ["retryDelay reset: failure 3 (retryIndex 2 -> 3) -> 1800 s", {"op":"retryDelay","failures":3,"mode":"reset"}],
        ["retryDelay reset: 4th consecutive failure resets retryIndex to 0 with null delay", {"op":"retryDelay","failures":4,"mode":"reset"}],
        ["retryDelay reset: 5th consecutive failure also resets", {"op":"retryDelay","failures":5,"mode":"reset"}],
        ["clockCheck: null time is not due", {"op":"clockCheck","at":null,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: past time is due", {"op":"clockCheck","at":1767225599.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: exact now is due", {"op":"clockCheck","at":1767225600.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: within longest interval is not due", {"op":"clockCheck","at":1767312000.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: exact longest plus 3600 s grace is not due", {"op":"clockCheck","at":1767315600.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: 1 s past longest plus 3600 s grace is due and clamped to now", {"op":"clockCheck","at":1767315601.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: clock set back years is due and clamped to now", {"op":"clockCheck","at":1798761600.0,"now":1767225600.0,"longest":604800.0}],
        ["interval: null uses defaultSeconds", {"op":"interval","seconds":null,"defaultSeconds":14400.0}],
        ["interval: below 900 clamps to 900", {"op":"interval","seconds":60.0,"defaultSeconds":14400.0}],
        ["interval: in-range value passes through", {"op":"interval","seconds":86400.0,"defaultSeconds":14400.0}],
        ["interval: above 604800 clamps to 604800", {"op":"interval","seconds":900000.0,"defaultSeconds":14400.0}],
        ["approvalWait: daily interval waits 7200 s when existingAt is null", {"op":"approvalWait","now":1767225600.0,"interval":86400.0,"existingAt":null}],
        ["approvalWait: omitted interval defaults to 86400 s", {"op":"approvalWait","now":1767225600.0}],
        ["approvalWait: short 3600 s interval caps wait at interval", {"op":"approvalWait","now":1767225600.0,"interval":3600.0,"existingAt":null}],
        ["approvalWait: earlier existingAt is raised to now + 7200", {"op":"approvalWait","now":1767225600.0,"interval":86400.0,"existingAt":1767226000.0}],
        ["approvalWait: later existingAt is preserved", {"op":"approvalWait","now":1767225600.0,"interval":86400.0,"existingAt":1767250000.0}],
        ["managedOutcome: failure 1 schedules 60 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":0,"existingNextAt":null,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: failure 2 schedules 300 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":1,"existingNextAt":1767225660.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: failure 3 schedules 1800 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":2,"existingNextAt":1767225900.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: 4th consecutive failure caps at 1800 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":3,"existingNextAt":1767227400.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: success resets failures and schedules interval", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":false,"previousFailures":4,"existingNextAt":1767227400.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: full refresh failure preserves later approval backoff", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":0,"existingNextAt":1767232800.0,"hasApprovalRequired":true,"preserveExistingApproval":false}],
        ["managedOutcome: sibling failure preserves earlier approval deadline when preserveExistingApproval is true", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":1,"existingNextAt":1767225610.0,"hasApprovalRequired":true,"preserveExistingApproval":true}],
        ["managedOutcome: clock-ahead existingNextAt past now + interval is not preserved", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":0,"existingNextAt":1767322000.0,"hasApprovalRequired":true,"preserveExistingApproval":true}],
        ["managedOutcome: full refresh success overrides sooner approval backoff with interval", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":false,"previousFailures":2,"existingNextAt":1767232800.0,"hasApprovalRequired":true,"preserveExistingApproval":false}],
        ["appleStep succeeded: zero jitter clears retries, error and legacy paused", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":2,"retryAt":1767225900.0,"errorCategory":"refresh","paused":true},"now":1767225600.0,"interval":86400.0,"jitter":0.0}],
        ["appleStep succeeded: jitter above 1 clamps to +1 (+10%)", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0,"jitter":2.5}],
        ["appleStep succeeded: jitter below -1 clamps to -1 (-10%)", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0,"jitter":-3.0}],
        ["appleStep succeeded: null jitter defaults to 0", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":3600.0,"jitter":null}],
        ["appleStep failed: failure 1 (retryIndex 0 -> 1, retryAt +60 s)", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: failure 2 (retryIndex 1 -> 2, retryAt +300 s, keeps future nextRefreshAt)", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767312000.0,"retryIndex":1,"retryAt":1767225600.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: failure 3 (retryIndex 2 -> 3, retryAt +1800 s)", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767312000.0,"retryIndex":2,"retryAt":1767225600.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: 4th consecutive failure resets retryIndex to 0 and clears retryAt", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767312000.0,"retryIndex":3,"retryAt":1767225600.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: approval waits 7200 s on daily interval, resets retryIndex and clears legacy paused", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767226200.0,"retryIndex":2,"retryAt":null,"errorCategory":null,"paused":true},"now":1767225600.0,"interval":86400.0,"category":"authorization","failureKind":"approval"}],
        ["appleStep failed: approval caps wait at shorter 3600 s interval", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":3600.0,"category":"authorization","failureKind":"approval"}],
        ["appleStep failed: clock-ahead nextRefreshAt resets to now + interval", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1769817600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":14400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: nextRefreshAt within jittered horizon stays untouched", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767241440.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":14400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep due: prefers retryAt over nextRefreshAt", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1767312000.0,"retryIndex":1,"retryAt":1767225660.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0}],
        ["appleStep due: legacy paused schedule is still due at nextRefreshAt", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1767229200.0,"retryIndex":0,"retryAt":null,"errorCategory":"authorization","paused":true},"now":1767225600.0,"interval":86400.0}],
        ["appleStep due: clock-ahead schedule clamps dueAt to now", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1769817600.0,"retryIndex":0,"retryAt":null,"errorCategory":"authorization","paused":true},"now":1767225600.0,"interval":86400.0}],
        ["appleStep due: max jittered schedule within horizon is not clamped", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1767320640.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0}]
    ]"#;
    serde_json::from_str(CASES).unwrap()
}

#[test]
fn managed_refresh_schedule_fixture_matches_the_library() {
    let mut seen_names = HashSet::new();
    let mut seen_requests = HashSet::new();
    let mut expected_cases = Vec::new();
    for (name, payload) in managed_fixture_cases() {
        assert!(
            seen_names.insert(name.clone()),
            "duplicate fixture case: {name}"
        );
        let key = serde_json::to_string(&payload).unwrap();
        assert!(
            seen_requests.insert(key),
            "duplicate payload in fixture: {name}"
        );
        let (status, response) = call("managedRefreshSchedule", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({"name": name, "payload": payload, "response": response}));
    }

    // Spot-check critical semantics directly so broken math cannot silently pin wrong goldens.
    let by_name = |target: &str| -> &Value {
        &expected_cases
            .iter()
            .find(|case| case["name"] == target)
            .unwrap()["response"]
    };
    assert_eq!(
        by_name("retryDelay cap: 4th consecutive failure caps at 1800 s")["delay"],
        json!(1800.0)
    );
    assert_eq!(
        by_name("retryDelay reset: 4th consecutive failure resets retryIndex to 0 with null delay"),
        &json!({"schemaVersion": 1, "delay": null, "nextFailures": 0, "nextRetryIndex": 0})
    );
    let apple_4th = &by_name(
        "appleStep failed: 4th consecutive failure resets retryIndex to 0 and clears retryAt",
    )["state"];
    assert_eq!(apple_4th["retryIndex"], json!(0));
    assert_eq!(apple_4th["retryAt"], Value::Null);
    let clock_back =
        by_name("clockCheck: 1 s past longest plus 3600 s grace is due and clamped to now");
    assert_eq!(clock_back["due"], json!(true));
    assert_eq!(clock_back["effectiveAt"], json!(1_767_225_600.0));

    let expected_text = format_managed_fixture(MANAGED_FIXTURE_ABOUT, &expected_cases);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(MANAGED_FIXTURE, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(MANAGED_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain managed_refresh_schedule_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(
        committed_cases.len(),
        expected_cases.len(),
        "stale fixture case count: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain managed_refresh_schedule_fixture"
    );
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(
            committed_case, expected_case,
            "stale fixture case '{name}': run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain managed_refresh_schedule_fixture"
        );
        let (status, actual) = call("managedRefreshSchedule", committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain managed_refresh_schedule_fixture"
    );
}

#[test]
fn managed_refresh_schedule_is_shift_invariant() {
    fn shift(value: &mut Value, offset: f64) {
        for key in [
            "now",
            "at",
            "effectiveAt",
            "existingAt",
            "retryAt",
            "existingNextAt",
            "nextRefreshAt",
            "dueAt",
        ] {
            if let Some(time) = value.get(key).and_then(Value::as_f64) {
                value[key] = json!(time - offset);
            }
        }
        if let Some(state) = value.get_mut("state") {
            shift(state, offset);
        }
    }

    let committed: Value =
        serde_json::from_str(&std::fs::read_to_string(MANAGED_FIXTURE).unwrap()).unwrap();
    for case in committed["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let Some(offset) = case["payload"].get("now").and_then(Value::as_f64) else {
            continue;
        };
        let mut payload = case["payload"].clone();
        shift(&mut payload, offset);
        let mut expect = case["response"].clone();
        shift(&mut expect, offset);
        let (status, reply) = call("managedRefreshSchedule", payload);
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_subset(name, "", &expect, &reply);
    }
}

#[test]
fn managed_refresh_schedule_rejects_invalid_positional_and_non_finite_payloads() {
    for payload in [
        // Positional JSON arrays and non-objects (top-level and nested `state` struct).
        json!(["retryDelay", 1, "cap"]),
        json!(["clockCheck", 100.0, 100.0, 86_400.0]),
        json!(null),
        json!(42),
        json!("retryDelay"),
        json!({"op": "appleStep", "action": "due", "state": [1000.0, 0, null, null, false], "now": 1000.0, "interval": 3600.0}),
        json!({"op": "appleStep", "action": "due", "state": null, "now": 1000.0, "interval": 3600.0}),
        // Unknown ops, unknown fields, object-shaped enums, missing required fields, and invalid bounds.
        json!({"op": "unknown"}),
        json!({"op": "retryDelay", "failures": 1, "mode": "bogus"}),
        json!({"op": "retryDelay", "failures": 1, "mode": {"cap": null}}),
        json!({"op": "retryDelay", "failures": 1, "extra": true}),
        json!({"op": "retryDelay"}),
        json!({"op": "clockCheck", "now": 100.0, "longest": -1.0}),
        json!({"op": "clockCheck", "now": "NaN", "longest": 100.0}),
        json!({"op": "interval", "seconds": 100.0}),
        json!({"op": "approvalWait", "now": 100.0, "interval": -1.0}),
        json!({"op": "managedOutcome", "now": 100.0, "interval": -1.0, "failed": true, "previousFailures": 0, "hasApprovalRequired": false, "preserveExistingApproval": false}),
        // Missing required scheduling state fields must never silently default.
        json!({"op": "managedOutcome", "now": 100.0, "interval": 86_400.0, "failed": true, "hasApprovalRequired": false, "preserveExistingApproval": false}),
        json!({"op": "managedOutcome", "now": 100.0, "interval": 86_400.0, "failed": true, "previousFailures": 3, "existingNextAt": 110.0, "preserveExistingApproval": true}),
        json!({"op": "managedOutcome", "now": 100.0, "interval": 86_400.0, "failed": true, "previousFailures": 3, "existingNextAt": 110.0, "hasApprovalRequired": true}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "paused": false}, "now": 100.0, "interval": 3600.0, "category": "refresh", "failureKind": "other"}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 3}, "now": 100.0, "interval": 3600.0, "category": "refresh", "failureKind": "other"}),
        json!({"op": "appleStep", "action": {"due": null}, "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0, "category": "refresh", "failureKind": {"approval": null}}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0, "failureKind": "other"}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0, "category": "refresh"}),
        json!({"op": "appleStep", "action": "due", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false, "extra": 1}, "now": 100.0, "interval": 3600.0}),
        json!({"op": "appleStep", "action": "due", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": -10.0}),
    ] {
        let (status, reply) = call("managedRefreshSchedule", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    for raw in [
        r#"{"schemaVersion":1,"operation":"managedRefreshSchedule","payload":{"op":"clockCheck","now":1e309,"longest":100}}"#,
        r#"{"schemaVersion":1,"operation":"managedRefreshSchedule","payload":{"op":"clockCheck","at":100,"now":1e308,"longest":1e308}}"#,
    ] {
        let (status, reply) = call_raw(raw);
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
    }
    let base = AppleScheduleState {
        next_refresh_at: 1000.0,
        retry_index: 0,
        retry_at: None,
        error_category: None,
        paused: false,
    };
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::ClockCheck {
            at: Some(f64::NAN),
            now: 1000.0,
            longest: 86_400.0
        }),
        Ok(json!({"schemaVersion": 1, "due": false, "effectiveAt": null}))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::ClockCheck {
            at: Some(1000.0),
            now: f64::NAN,
            longest: 86_400.0
        }),
        Err(SubscriptionError::Invalid("now"))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::ClockCheck {
            at: Some(1000.0),
            now: 1000.0,
            longest: f64::INFINITY
        }),
        Err(SubscriptionError::Invalid("longest"))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::Interval {
            seconds: Some(f64::NAN),
            default_seconds: 14_400.0
        }),
        Ok(json!({"schemaVersion": 1, "seconds": 14_400.0}))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::Interval {
            seconds: Some(1000.0),
            default_seconds: f64::INFINITY
        }),
        Err(SubscriptionError::Invalid("defaultSeconds"))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::AppleStep {
            action: AppleStepAction::Succeeded,
            state: base.clone(),
            now: 1000.0,
            interval: 3600.0,
            jitter: Some(f64::NAN),
            category: None,
            failure_kind: None,
        })
        .unwrap()["state"]["nextRefreshAt"],
        json!(4600.0)
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::AppleStep {
            action: AppleStepAction::Failed,
            state: AppleScheduleState {
                next_refresh_at: f64::INFINITY,
                ..base
            },
            now: 1000.0,
            interval: 3600.0,
            jitter: None,
            category: Some("refresh".into()),
            failure_kind: Some(AppleFailureKind::Other),
        }),
        Err(SubscriptionError::Invalid("nextRefreshAt"))
    );
}
