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

const CATALOG_MUTATIONS_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/catalog_mutations.json"
);

const CATALOG_MUTATIONS_ABOUT: &str = "Golden cases for catalogMutation (refreshPlan, deleteNodes, \
    showNode, reconcileCatalog). Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p \
    elarni-domain --locked catalog_mutation_fixture.";

fn base_feed() -> Value {
    json!({
        "importedCount": 1,
        "notices": [],
        "previousNodes": [
            {
                "id": "n1",
                "format": "xrayProfile",
                "hidden": false,
                "favorite": false,
                "groupOverrides": null,
                "ipPreference": null,
                "manualName": null,
                "providerName": "US 1",
                "lastSuccessAt": null,
                "lastSuccessRevision": null,
                "lastSuccessSession": null
            }
        ],
        "mergedNodes": [
            {
                "position": 0,
                "previousId": "n1",
                "hidden": false,
                "unchanged": true,
                "format": "xrayProfile",
                "name": "US 1"
            }
        ],
        "newNodeIds": [],
        "mergeSelection": { "action": "keep", "candidates": [] },
        "selectionAtMerge": "n1",
        "currentSelected": "n1",
        "explicitImport": false,
        "recovery": { "enabled": false, "nodeIds": [], "eligibleElsewhere": [] },
        "skipped": { "count": 0, "kinds": [] },
        "providerHideURL": false,
        "previousHideURL": false,
        "previousFormatLinks": {},
        "feedFormatLinks": {},
        "migratedUrl": null
    })
}

fn feed_request(feed: Value) -> Value {
    json!({
        "op": "refreshPlan",
        "outcome": "feed",
        "expectedRevision": 1,
        "currentRevision": 1,
        "feed": feed
    })
}

fn format_catalog_mutations_fixture(cases: &[Value]) -> String {
    let mut out = String::from("{\n");
    out.push_str(" \"schemaVersion\": 1,\n");
    out.push_str(&format!(
        " \"about\": {},\n",
        serde_json::to_string(CATALOG_MUTATIONS_ABOUT).unwrap()
    ));
    out.push_str(" \"cases\": [\n");
    for (idx, case) in cases.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&serde_json::to_string(case).unwrap());
        if idx + 1 < cases.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(" ]\n}\n");
    out
}

fn catalog_mutation_cases() -> Vec<(&'static str, Value)> {
    let mut cases: Vec<(&'static str, Value)> = Vec::new();

    // --- 1. User-field preservation & keepRevision ---
    {
        let mut feed = base_feed();
        feed["previousNodes"][0] = json!({
            "id": "n1",
            "format": "xrayProfile",
            "hidden": false,
            "favorite": true,
            "groupOverrides": {"auto": "b", "region": "eu"},
            "ipPreference": "ipv4",
            "manualName": "My Favorite",
            "providerName": "US 1",
            "lastSuccessAt": 1767220000.5,
            "lastSuccessRevision": "rev-1",
            "lastSuccessSession": "sess-1"
        });
        feed["mergedNodes"][0]["name"] = json!("US 1 (10GB)");
        cases.push((
            "refresh: preserves all user fields and keeps revision when unchanged and same format",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["favorite"] = json!(true);
        feed["previousNodes"][0]["ipPreference"] = json!("ipv6");
        feed["previousNodes"][0]["lastSuccessAt"] = json!(1767220000.0);
        feed["previousNodes"][0]["lastSuccessRevision"] = json!("rev-1");
        feed["mergedNodes"][0]["unchanged"] = json!(false);
        cases.push((
            "refresh: config change resets keepRevision while preserving user fields",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["format"] = json!("xrayOutbound");
        feed["mergedNodes"][0]["unchanged"] = json!(true);
        feed["mergedNodes"][0]["format"] = json!("xrayProfile");
        cases.push((
            "refresh: legacy xrayOutbound format upgrade resets keepRevision despite unchanged",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["format"] = json!("");
        feed["mergedNodes"][0]["unchanged"] = json!(true);
        feed["mergedNodes"][0]["format"] = json!("xrayProfile");
        cases.push((
            "refresh: empty legacy format upgrade resets keepRevision",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 1"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE New"}
        ]);
        feed["newNodeIds"] = json!(["new-1"]);
        cases.push((
            "refresh: unmatched node receives host-supplied newNodeId with default user fields",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["mergedNodes"] = json!([
            {"position": 2, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "Third"},
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "First"},
            {"position": 1, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "Second"}
        ]);
        feed["newNodeIds"] = json!(["fresh-0", "fresh-2"]);
        cases.push((
            "refresh: out-of-order mergedNodes normalize into feed order before assigning newNodeIds",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["manualName"] = json!("Custom Name");
        feed["previousNodes"][0]["providerName"] = json!("Old Provider");
        feed["mergedNodes"][0]["name"] = json!("New Provider");
        cases.push((
            "refresh: renamed node preserves manualName and updates providerName",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["hidden"] = json!(true);
        feed["previousNodes"][0]["favorite"] = json!(true);
        feed["mergedNodes"][0]["hidden"] = json!(true);
        cases.push((
            "refresh: hidden matched node stays hidden and preserves user fields",
            feed_request(feed),
        ));
    }

    // --- 2. Sticky hideURL, formatLinks, skipped ---
    {
        let mut feed = base_feed();
        feed["previousHideURL"] = json!(true);
        feed["providerHideURL"] = json!(false);
        cases.push((
            "refresh: sticky hideURL stays true when provider sends false (D-9b)",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousHideURL"] = json!(false);
        feed["providerHideURL"] = json!(true);
        cases.push((
            "refresh: hideURL becomes true when provider sets true",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousHideURL"] = json!(false);
        feed["providerHideURL"] = json!(false);
        cases.push((
            "refresh: hideURL stays false when both previous and provider are false",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousFormatLinks"] = json!({
            "raw": "https://provider.example/raw",
            "json": "https://provider.example/json",
            "other": "https://provider.example/ignored"
        });
        feed["feedFormatLinks"] = json!({});
        cases.push((
            "refresh: formatLinks preserves previous raw/json/clash when feed formatLinks empty (N-1)",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousFormatLinks"] = json!({
            "raw": "https://provider.example/old-raw",
            "json": "https://provider.example/old-json"
        });
        feed["feedFormatLinks"] = json!({
            "clash": "https://provider.example/new-clash"
        });
        cases.push((
            "refresh: formatLinks replaces previous when feed provides non-empty formatLinks (N-1)",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousFormatLinks"] = json!({
            "raw": "https://provider.example/raw",
            "clash": "https://provider.example/clash"
        });
        feed["feedFormatLinks"] = json!({"json": "https://provider.example/json"});
        feed["migratedUrl"] = json!("https://moved.example/sub");
        cases.push((
            "refresh: formatLinks resets to empty when migratedUrl is non-empty",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["skipped"] = json!({
            "count": 12,
            "kinds": ["ssh", "", "naive", "ssh", "mieru", "juicity", "anytls", "snell"]
        });
        cases.push((
            "refresh: skipped deduplicates, drops empty kinds, and caps at 5",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["skipped"] = json!({
            "count": 0,
            "kinds": ["ssh", "naive"]
        });
        cases.push((
            "refresh: skipped count 0 clears skippedServers and skippedKinds",
            feed_request(feed),
        ));
    }

    // --- 3. Selection resolution & D-5 handover ---
    {
        let feed = base_feed();
        cases.push((
            "refresh: selection keep leaves current selected node unchanged",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "NL"}
        ]);
        feed["newNodeIds"] = json!(["new-de", "new-nl"]);
        feed["mergeSelection"] = json!({
            "action": "replace",
            "candidates": [{"id": "elsewhere-1"}, {"position": 0}, {"id": "elsewhere-1"}, {"position": 1}]
        });
        cases.push((
            "refresh: selection replace maps elsewhere ids and feed positions to concrete deduplicated IDs",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"}
        ]);
        feed["newNodeIds"] = json!(["tg-1"]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: selection replace with empty candidates clears selectedNodeId and sets endedSelection",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"] = json!([]);
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE"}
        ]);
        feed["newNodeIds"] = json!(["tg-1", "de-1"]);
        feed["selectionAtMerge"] = Value::Null;
        feed["currentSelected"] = Value::Null;
        feed["explicitImport"] = json!(true);
        feed["mergeSelection"] = json!({"action": "select", "candidates": [{"position": 1}]});
        cases.push((
            "refresh: explicit import selects first tunnel server mapped from position",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n3", "format": "xrayProfile", "hidden": false, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 1"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"},
            {"position": 2, "previousId": "n3", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 3"}
        ]);
        feed["newNodeIds"] = json!(["tg-new"]);
        feed["mergeSelection"] = json!({"action": "keep", "candidates": []});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        feed["recovery"] = json!({
            "enabled": true,
            "nodeIds": ["n2", "other-1", "n3", "tg-new", "other-ineligible", "n3"],
            "eligibleElsewhere": ["other-1"]
        });
        cases.push((
            "refresh: selection changed between merge and publish recomputes D-5 handover with recovery enabled",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "h1", "format": "xrayProfile", "hidden": true, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "h1", "hidden": true, "unchanged": true, "format": "xrayProfile", "name": "Hidden"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"},
            {"position": 2, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 1"}
        ]);
        feed["newNodeIds"] = json!(["tg-1"]);
        feed["mergeSelection"] = json!({"action": "keep", "candidates": []});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        feed["recovery"] = json!({
            "enabled": false,
            "nodeIds": ["other-1"],
            "eligibleElsewhere": ["other-1"]
        });
        cases.push((
            "refresh: selection changed with recovery disabled hands over to shown non-telegram nodes only",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE"}
        ]);
        feed["newNodeIds"] = json!(["de-1"]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": [{"position": 0}]});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("other-sub-node");
        cases.push((
            "refresh: selection switched to another subscription between merge and publish keeps new selection",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n2", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 2"}
        ]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": [{"position": 0}]});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        cases.push((
            "refresh: selection switched to surviving node between merge and publish keeps new selection",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"}
        ]);
        feed["newNodeIds"] = json!(["tg-1"]);
        feed["mergeSelection"] = json!({"action": "keep", "candidates": []});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        cases.push((
            "refresh: selection changed to removed node with no usable replacements ends selection",
            feed_request(feed),
        ));
    }

    // --- 4. Explicit refresh outcomes & revision/cancellation guards ---
    cases.push((
        "refresh: outcome cancelled discards without applying",
        json!({
            "op": "refreshPlan",
            "outcome": "cancelled",
            "expectedRevision": 4,
            "currentRevision": 4
        }),
    ));
    cases.push((
        "refresh: outcome staleRevision discards without applying",
        json!({
            "op": "refreshPlan",
            "outcome": "staleRevision",
            "expectedRevision": 4,
            "currentRevision": 4
        }),
    ));
    {
        let feed = base_feed();
        cases.push((
            "refresh: feed with stale expectedRevision discards without replacing newer catalog",
            json!({
                "op": "refreshPlan",
                "outcome": "feed",
                "expectedRevision": 4,
                "currentRevision": 5,
                "feed": feed
            }),
        ));
    }
    cases.push((
        "refresh: outcome approvalRequired awaits approval without touching nodes",
        json!({
            "op": "refreshPlan",
            "outcome": "approvalRequired",
            "expectedRevision": 2,
            "currentRevision": 2
        }),
    ));
    cases.push((
        "refresh: outcome approvalRequired with stale revision discards stale",
        json!({
            "op": "refreshPlan",
            "outcome": "approvalRequired",
            "expectedRevision": 2,
            "currentRevision": 3
        }),
    ));
    cases.push((
        "refresh: outcome allRefused rejects with unsupported_profile (M-13)",
        json!({
            "op": "refreshPlan",
            "outcome": "allRefused",
            "expectedRevision": 1,
            "currentRevision": 1
        }),
    ));
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["mergedNodes"] = json!([]);
        feed["notices"] = json!([]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: feed with importedCount > 0 and empty mergedNodes/notices rejects allRefused (M-13)",
            feed_request(feed),
        ));
    }
    cases.push((
        "refresh: outcome emptyFeed rejects with unsupported_profile",
        json!({
            "op": "refreshPlan",
            "outcome": "emptyFeed",
            "expectedRevision": 1,
            "currentRevision": 1
        }),
    ));
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(0);
        feed["mergedNodes"] = json!([]);
        feed["notices"] = json!([]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: feed with 0 imported and 0 notices rejects emptyFeed",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(0);
        feed["mergedNodes"] = json!([]);
        feed["notices"] = json!(["Subscription expired"]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: notices-only feed with 0 servers applies cleanly (M-10)",
            feed_request(feed),
        ));
    }

    // --- 5. deleteNodes ---
    cases.push((
        "deleteNodes: remote subscription hides target, remaps perAppTargets, and prunes automation",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2", "n3"], "hiddenNodeIds": ["h0"]}
            ],
            "targetIds": ["n2"],
            "perAppTargets": {"app.a": "node:n2", "app.b": "node:n1", "app.c": "direct"},
            "automation": {"enabled": true, "nodeIds": ["n1", "n2"], "russianEntryNodeIds": ["n2", "n1"]}
        }),
    ));
    cases.push((
        "deleteNodes: local subscription removes target permanently without hiding",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "l1",
            "subscriptions": [
                {"id": "local", "isLocal": true, "nodeIds": ["l1", "l2"], "hiddenNodeIds": []}
            ],
            "targetIds": ["l2"],
            "perAppTargets": {"app.a": "node:l2", "app.b": "proxy:127.0.0.1:1080"},
            "automation": {"enabled": true, "nodeIds": ["l2"], "russianEntryNodeIds": ["l2"]}
        }),
    ));
    cases.push((
        "deleteNodes: cross-subscription batch hides remote and removes local atomically",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "r1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["r1", "r2", "r3"], "hiddenNodeIds": []},
                {"id": "local", "isLocal": true, "nodeIds": ["l1", "l2"], "hiddenNodeIds": []}
            ],
            "targetIds": ["r2", "l2", "r3"],
            "perAppTargets": {"app.r": "node:r3", "app.l": "node:l2", "app.keep": "node:l1"},
            "automation": {"enabled": true, "nodeIds": ["r1", "r2", "l2"], "russianEntryNodeIds": ["r2"]}
        }),
    ));
    cases.push((
        "deleteNodes: duplicate targetIds deduplicate cleanly",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}
            ],
            "targetIds": ["n2", "n2"],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: empty targetIds fails with emptyTargets",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}
            ],
            "targetIds": [],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: batch containing selectedNodeId fails atomically with cannotDeleteSelected",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2", "n3"], "hiddenNodeIds": []}
            ],
            "targetIds": ["n2", "n1"],
            "perAppTargets": {"app.a": "node:n2"},
            "automation": {"enabled": true, "nodeIds": ["n1", "n2"], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: missing or already-hidden target fails atomically with notFound",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": ["h1"]}
            ],
            "targetIds": ["n2", "h1"],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: batch removing last shown node in a subscription fails atomically with cannotDeleteLastNode",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "other",
            "subscriptions": [
                {"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []},
                {"id": "s2", "isLocal": true, "nodeIds": ["other"], "hiddenNodeIds": []}
            ],
            "targetIds": ["n1", "n2"],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));

    // --- 6. showNode ---
    cases.push((
        "showNode: appends hidden node to shown nodeIds and removes from hiddenNodeIds",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"], "hiddenNodeIds": ["h1", "h2"]}
            ],
            "nodeId": "h1"
        }),
    ));
    cases.push((
        "showNode: locates hidden node in second subscription",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"], "hiddenNodeIds": []},
                {"id": "s2", "nodeIds": ["n2"], "hiddenNodeIds": ["h2"]}
            ],
            "nodeId": "h2"
        }),
    ));
    cases.push((
        "showNode: unknown or already-shown node returns notFound",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"], "hiddenNodeIds": ["h1"]}
            ],
            "nodeId": "n1"
        }),
    ));

    // --- 7. reconcileCatalog ---
    cases.push((
        "reconcileCatalog: preserves valid selection, automation, perAppTargets, and assignments",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1", "n2"]}
            ],
            "removedSourceId": null,
            "assignments": {"s1": "r1"},
            "perAppTargets": {"app.a": "node:n2", "app.b": "direct"},
            "automation": {"enabled": true, "nodeIds": ["n1", "n2"], "russianEntryNodeIds": ["n2"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: clears missing selection and prunes automation and russianEntryNodeIds",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "gone",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"]}
            ],
            "removedSourceId": null,
            "assignments": {"s1": "r1"},
            "perAppTargets": {"app.a": "node:n1"},
            "automation": {"enabled": true, "nodeIds": ["gone", "n1"], "russianEntryNodeIds": ["gone", "n1"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: disables automation when no listed node survives",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"]}
            ],
            "removedSourceId": null,
            "assignments": {},
            "perAppTargets": {},
            "automation": {"enabled": true, "nodeIds": ["gone1", "gone2"], "russianEntryNodeIds": ["gone1"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: removedSourceId excludes source nodes, drops assignment, rewrites perAppTargets, clears selection",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "s2-n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["s1-n1"]},
                {"id": "s2", "nodeIds": ["s2-n1", "s2-n2"]}
            ],
            "removedSourceId": "s2",
            "assignments": {"s1": "r1", "s2": "r2"},
            "perAppTargets": {"app.gone": "node:s2-n2", "app.keep": "node:s1-n1", "app.proxy": "proxy:127.0.0.1:8080"},
            "automation": {"enabled": true, "nodeIds": ["s2-n1", "s1-n1"], "russianEntryNodeIds": ["s2-n1"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: removedSourceId scopes perAppTargets remapping to removed source and keeps unrelated missing targets",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "s1-n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["s1-n1"]},
                {"id": "s2", "nodeIds": ["s2-n1"]}
            ],
            "removedSourceId": "s2",
            "assignments": {"s1": "r1", "s2": "r2"},
            "perAppTargets": {
                "app.missing": "node:gone",
                "app.removed": "node:s2-n1",
                "app.kept": "node:s1-n1"
            },
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "reconcileCatalog: rewrites dangling node targets to routing while keeping non-node targets",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": null,
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"]}
            ],
            "removedSourceId": null,
            "assignments": {},
            "perAppTargets": {
                "app.dangling": "node:missing",
                "app.live": "node:n1",
                "app.direct": "direct",
                "app.routing": "routing",
                "app.proxy": "proxy:socks5://127.0.0.1:1080"
            },
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));

    cases
}

#[test]
fn catalog_mutation_fixture() {
    let cases = catalog_mutation_cases();
    assert!(
        cases.len() >= 40,
        "expected >= 40 cases, got {}",
        cases.len()
    );
    let mut expected_cases = Vec::with_capacity(cases.len());
    for (name, payload) in cases {
        let (status, response) = call("catalogMutation", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({
            "name": name,
            "payload": payload,
            "response": response,
        }));
    }

    let expected_text = format_catalog_mutations_fixture(&expected_cases);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(CATALOG_MUTATIONS_FIXTURE, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(CATALOG_MUTATIONS_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain --locked catalog_mutation_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(committed["schemaVersion"], 1);
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(
        committed_cases.len(),
        expected_cases.len(),
        "stale fixture case count: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain --locked catalog_mutation_fixture"
    );
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(
            committed_case, expected_case,
            "stale fixture case '{name}': run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain --locked catalog_mutation_fixture"
        );
        let (status, actual) = call("catalogMutation", committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain --locked catalog_mutation_fixture"
    );
}

#[test]
fn catalog_mutation_rejects_malformed_and_positional_payloads() {
    let valid_feed = base_feed();
    let valid_delete = json!({
        "op": "deleteNodes",
        "selectedNodeId": "n1",
        "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}],
        "targetIds": ["n2"],
        "perAppTargets": {},
        "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
    });
    let valid_reconcile = json!({
        "op": "reconcileCatalog",
        "selectedNodeId": "n1",
        "subscriptions": [{"id": "s1", "nodeIds": ["n1"]}],
        "removedSourceId": null,
        "assignments": {},
        "perAppTargets": {},
        "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
    });

    let mut bad_payloads = vec![
        // Non-object top-level payload & missing/non-string/unknown op
        json!(null),
        json!([]),
        json!(["refreshPlan", "cancelled", 1, 1]),
        json!("refreshPlan"),
        json!(42),
        json!({}),
        json!({"op": null}),
        json!({"op": 0}),
        json!({"op": ["refreshPlan"]}),
        json!({"op": {"refreshPlan": null}}),
        json!({"op": "unknownOp"}),
        // refreshPlan: non-string outcome, missing required fields, unknown fields, positional feed/nested arrays
        json!({"op": "refreshPlan", "outcome": 0, "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": {"cancelled": null}, "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "unknown", "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "expectedRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "expectedRevision": 1, "currentRevision": 1, "extra": true}),
        json!({"op": "refreshPlan", "outcome": "feed", "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "feed", "expectedRevision": 1, "currentRevision": 1, "feed": null}),
        json!({"op": "refreshPlan", "outcome": "feed", "expectedRevision": 1, "currentRevision": 1, "feed": []}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "expectedRevision": 1, "currentRevision": 1, "feed": "bad"}),
        // deleteNodes: positional arrays, missing required fields, unknown fields, duplicate subs/nodes
        json!({"op": "deleteNodes", "subscriptions": [["s1", false, ["n1"], []]], "targetIds": ["n1"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [], "targetIds": ["n1"], "perAppTargets": [], "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [], "targetIds": ["n1"], "perAppTargets": {}, "automation": [false, [], []]}),
        json!({"op": "deleteNodes", "subscriptions": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [], "targetIds": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "extra": 1}),
        json!({"op": "deleteNodes", "selectedNodeId": "n1", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}], "targetIds": ["n2"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "allowDeleteSelected": true}),
        json!({"op": "deleteNodes", "selectedNodeId": "n1", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}], "targetIds": ["n2"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "allowDeleteLastNode": true}),
        json!({"op": "deleteNodes", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1"], "hiddenNodeIds": []}, {"id": "s1", "isLocal": false, "nodeIds": ["n2"], "hiddenNodeIds": []}], "targetIds": ["n2"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1"], "hiddenNodeIds": []}, {"id": "s2", "isLocal": false, "nodeIds": ["n1"], "hiddenNodeIds": []}], "targetIds": ["n1"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        // showNode: positional arrays, missing required fields, unknown fields
        json!({"op": "showNode", "subscriptions": [["s1", [], ["h1"]]], "nodeId": "h1"}),
        json!({"op": "showNode", "subscriptions": []}),
        json!({"op": "showNode", "nodeId": "h1"}),
        json!({"op": "showNode", "subscriptions": [], "nodeId": "h1", "extra": 1}),
        // reconcileCatalog: positional arrays, missing required fields, unknown fields
        json!({"op": "reconcileCatalog", "subscriptions": [["s1", ["n1"]]], "assignments": {}, "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": {}, "perAppTargets": [], "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": {}, "perAppTargets": {}, "automation": [false, [], []]}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": {}, "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "extra": 1}),
    ];

    // Nested feed mutations: positional arrays, non-string action, unknown keys, missing required fields, bad refs
    {
        let mut feed = valid_feed.clone();
        feed["previousNodes"] = json!([["n1", "xrayProfile", false, false]]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["previousNodes"][0]["groupOverrides"] = json!([]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergedNodes"] = json!([[0, "n1", false, true, "xrayProfile", "US 1"]]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergeSelection"] = json!(["keep", []]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergeSelection"] = json!({"action": 0, "candidates": []});
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergeSelection"] =
            json!({"action": "replace", "candidates": [{"id": "a", "position": 0}]});
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergeSelection"] = json!({"action": "replace", "candidates": [{"position": 5}]});
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["recovery"] = json!([false, [], []]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["skipped"] = json!([0, []]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["previousFormatLinks"] = json!([]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["feedFormatLinks"] = json!([]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed.as_object_mut().unwrap().remove("importedCount");
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed.as_object_mut().unwrap().remove("providerHideURL");
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["extra"] = json!(1);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergedNodes"][0]["previousId"] = json!("missing-prev");
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["mergedNodes"][0]["previousId"] = Value::Null;
        feed["newNodeIds"] = json!([]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut feed = valid_feed.clone();
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "A"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "B"}
        ]);
        feed["newNodeIds"] = json!(["n1"]);
        bad_payloads.push(feed_request(feed));
    }
    {
        let mut req = valid_delete.clone();
        req["automation"].as_object_mut().unwrap().remove("enabled");
        bad_payloads.push(req);
    }
    {
        let mut req = valid_reconcile.clone();
        req["automation"]
            .as_object_mut()
            .unwrap()
            .remove("russianEntryNodeIds");
        bad_payloads.push(req);
    }

    for payload in bad_payloads {
        let (status, reply) = call("catalogMutation", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
}

#[test]
fn catalog_mutation_handles_multi_subscription_catalog_above_per_subscription_cap() {
    let sub_a: Vec<String> = (0..9000).map(|i| format!("a-{i}")).collect();
    let sub_b: Vec<String> = (0..9000).map(|i| format!("b-{i}")).collect();

    let (status, del_reply) = call(
        "catalogMutation",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "a-0",
            "subscriptions": [
                {"id": "sub-a", "isLocal": false, "nodeIds": sub_a, "hiddenNodeIds": []},
                {"id": "sub-b", "isLocal": true, "nodeIds": sub_b, "hiddenNodeIds": []}
            ],
            "targetIds": ["b-8999"],
            "perAppTargets": {"app.b": "node:b-8999"},
            "automation": {"enabled": true, "nodeIds": ["a-0", "b-8999"], "russianEntryNodeIds": []}
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{del_reply}");
    assert_eq!(del_reply["ok"], true);
    assert_eq!(del_reply["remappedPerAppTargets"]["app.b"], "routing");

    let (status, show_reply) = call(
        "catalogMutation",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "sub-a", "nodeIds": sub_a, "hiddenNodeIds": ["a-hidden"]},
                {"id": "sub-b", "nodeIds": sub_b, "hiddenNodeIds": []}
            ],
            "nodeId": "a-hidden"
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{show_reply}");
    assert_eq!(show_reply["ok"], true);
    assert_eq!(show_reply["subscriptionId"], "sub-a");

    let (status, rec_reply) = call(
        "catalogMutation",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "a-0",
            "subscriptions": [
                {"id": "sub-a", "nodeIds": sub_a},
                {"id": "sub-b", "nodeIds": sub_b}
            ],
            "removedSourceId": "sub-b",
            "assignments": {"sub-a": "r1", "sub-b": "r2"},
            "perAppTargets": {"app.b": "node:b-0", "app.missing": "node:gone"},
            "automation": {"enabled": true, "nodeIds": ["a-0", "b-0"], "russianEntryNodeIds": []}
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{rec_reply}");
    assert_eq!(rec_reply["knownNodeIds"].as_array().unwrap().len(), 9000);
    assert_eq!(rec_reply["perAppTargets"]["app.b"], "routing");
    assert_eq!(rec_reply["perAppTargets"]["app.missing"], "node:gone");
}
