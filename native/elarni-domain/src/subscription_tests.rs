//! The shared subscription cases (stage 0 of the subscription move), run through the FFI the
//! apps call, and the rules they do not cover.
use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::subscription::{RefreshHours, refresh_hours};

const SCHEDULE: &str = include_str!("../tests/fixtures/subscription_schedule.json");
const MERGE: &str = include_str!("../tests/fixtures/subscription_merge.json");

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

const CATALOG_BACKUP_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/catalog_backup.json"
);

fn format_catalog_backup_fixture(about: &str, cases: &[Value]) -> String {
    let mut out = format!(
        "{{\n \"schemaVersion\": 1,\n \"about\": {},\n \"cases\": [\n",
        serde_json::to_string(about).unwrap()
    );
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

#[test]
fn catalog_backup_fixture_matches_the_library() {
    let committed_text = std::fs::read_to_string(CATALOG_BACKUP_FIXTURE)
        .expect("missing catalog_backup.json fixture");
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(committed["schemaVersion"], json!(1));
    let about = committed["about"].as_str().unwrap();
    let cases = committed["cases"].as_array().unwrap();
    assert!(cases.len() >= 30, "expected 30+ cases, got {}", cases.len());

    let mut seen_names = std::collections::HashSet::new();
    let mut saw_hidden_fallback_regression = false;
    let mut regenerated = Vec::with_capacity(cases.len());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        assert_eq!(case["operation"], json!("catalogBackup"), "{name}");
        let payload = case["payload"].clone();
        let (status, actual) = call("catalogBackup", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual["schemaVersion"], json!(1), "{name}: {actual}");
        if name == "restore_per_app_hidden_direct_id_falls_back_to_shown_identity" {
            saw_hidden_fallback_regression = true;
            assert_eq!(actual["ok"], json!(true), "{name}: {actual}");
            assert_eq!(
                actual["restoredTargetNodeIds"],
                json!({"dev-h": "new-shown-h-1"}),
                "{name}: {actual}"
            );
            assert_eq!(
                actual["remappedPerAppTargets"],
                json!({"com.app": "node:new-shown-h-1"}),
                "{name}: {actual}"
            );
            assert_eq!(actual["movedApps"], json!([]), "{name}: {actual}");
        }
        regenerated.push(json!({
            "name": name,
            "operation": "catalogBackup",
            "payload": payload,
            "response": actual,
        }));
    }
    assert!(
        saw_hidden_fallback_regression,
        "missing hidden-direct-ID shown-identity fallback regression case"
    );

    let expected_text = format_catalog_backup_fixture(about, &regenerated);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(CATALOG_BACKUP_FIXTURE, &expected_text).unwrap();
    }
    let final_text = std::fs::read_to_string(CATALOG_BACKUP_FIXTURE).unwrap();
    let final_doc: Value = serde_json::from_str(&final_text).unwrap();
    for (committed_case, expected_case) in final_doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .zip(&regenerated)
    {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "stale fixture case '{name}'");
    }
    assert_eq!(
        final_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting"
    );
}

#[test]
fn catalog_backup_malformed_requests_are_refused() {
    let valid_export = json!({
        "op": "exportPlan",
        "subscriptions": [],
        "routes": [],
        "assignments": {},
        "selectedNodeId": null,
    });
    let valid_restore = json!({
        "op": "restorePlan",
        "subscriptions": [],
        "routes": [],
        "assignments": {},
        "selectedNodeId": null,
        "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []},
        "previousNodes": [],
    });

    for payload in [
        // Non-object top-level payload & positional arrays.
        json!(null),
        json!(true),
        json!(42),
        json!("exportPlan"),
        json!(["exportPlan", [], [], {}, null]),
        json!(["restorePlan", [], [], {}, null, [[], [], []], []]),
        // Missing, non-string, or unknown op.
        json!({}),
        json!({"op": null}),
        json!({"op": 1}),
        json!({"op": "unknownOp"}),
        // Missing required fields (no #[serde(default)]).
        json!({"op": "exportPlan"}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": []}),
        json!({"op": "exportPlan", "subscriptions": [{"id": "s1", "name": "S1"}], "routes": [], "assignments": {}}),
        json!({"op": "restorePlan"}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "nodes": [], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": [], "routeIds": []}, "previousNodes": []}),
        // Positional arrays for nested structs/maps.
        json!({"op": "exportPlan", "subscriptions": [["s1", "S1", true, false, false, []]], "routes": [], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [["r1", null]], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [], "assignments": []}),
        json!({"op": "restorePlan", "subscriptions": [["s1", true, false, [], []]], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": [], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [["n1", "xrayProfile", null]], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [], "hiddenNodes": [["h1", "xrayProfile", null]]}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [["r1", null]], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": ["r"]}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": [[], [], []], "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [["p1", "xrayProfile", null]]}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": [], "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "perAppTargets": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "perAppProcesses": {}}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "perAppServerIds": "n1"}),
        // Unknown fields (deny_unknown_fields at every level).
        json!({"op": "exportPlan", "subscriptions": [], "routes": [], "assignments": {}, "extra": 1}),
        json!({"op": "exportPlan", "subscriptions": [{"id": "s1", "name": "S1", "isLocal": true, "hideUrl": false, "hasHiddenLocalNode": false, "shownNodeIds": [], "extra": 1}], "routes": [], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [{"id": "r1", "extra": 1}], "assignments": {}}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "extra": 1}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": [], "extra": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": "xrayProfile", "extra": 1}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        // Invalid enum / field types (including serde unit-enum object shapes).
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": "xrayOutbound"}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": {"xrayProfile": null}}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": {"telegram": null}}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [], "hiddenNodes": [{"id": "h1", "format": {"xrayProfile": null}}]}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [], "hiddenNodes": [{"id": "h1", "format": {"telegram": null}}]}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [{"id": "p1", "format": "bogus"}]}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [{"id": "p1", "format": {"xrayProfile": null}}]}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [{"id": "p1", "format": {"telegram": null}}]}),
        json!({"op": "exportPlan", "subscriptions": [{"id": "s1", "name": "S1", "isLocal": true, "hideUrl": "yes", "hasHiddenLocalNode": false, "shownNodeIds": []}], "routes": [], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [], "assignments": {}, "selectedNodeId": 123}),
    ] {
        let (status, reply) = call("catalogBackup", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }

    // Sanity check valid baselines succeed.
    assert_eq!(call("catalogBackup", valid_export).0, ELARNI_STATUS_OK);
    assert_eq!(call("catalogBackup", valid_restore).0, ELARNI_STATUS_OK);
}

#[test]
fn catalog_backup_restore_handles_16385_previous_nodes_without_targets() {
    let previous_nodes: Vec<Value> = (0..16_385)
        .map(|i| json!({"id": format!("prev-{i}"), "format": "telegram", "identity": null}))
        .collect();
    let (status, reply) = call(
        "catalogBackup",
        json!({
            "op": "restorePlan",
            "subscriptions": [],
            "routes": [],
            "assignments": {},
            "selectedNodeId": null,
            "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []},
            "previousNodes": previous_nodes,
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["ok"], json!(true), "{reply}");
}

#[test]
fn catalog_backup_cross_writer_profile_compiles_with_select_group() {
    let profile = json!({
        "outbounds": [
            {"tag": "one", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1081}]}},
            {"tag": "two", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1082}]}},
            {"tag": "PROXY", "protocol": "blackhole"}
        ],
        "elarniGroups": [
            {"name": "PROXY", "type": "select", "options": ["one", "two"], "selected": "two"}
        ],
        "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
    });
    let (status, compiled) = call(
        "compileProfile",
        json!({
            "profile": profile,
            "socksPort": 10808
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{compiled}");
    let cfg: Value = serde_json::from_str(compiled["configUtf8"].as_str().unwrap()).unwrap();
    let proxy = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "PROXY")
        .unwrap();
    assert_eq!(proxy["settings"]["servers"][0]["port"], json!(1082));
}
