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

fn reserve_server(index: usize) -> Value {
    json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": format!("r{index}.example"), "port": 443, "password": "p"}]}}]})
}

fn reserve_imported(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| json!({"format": "xrayProfile", "config": reserve_server(index), "name": format!("S{index}")}))
        .collect()
}

fn reserve_previous(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| json!({"id": format!("id{index}"), "format": "xrayProfile", "config": reserve_server(index), "name": format!("S{index}")}))
        .collect()
}

/// A provider's reserve policy names feed positions; the merge answers them as positions of the
/// servers the app kept, and drops the whole group when one of them is refused or hidden.
#[test]
fn a_reserve_policy_follows_the_kept_servers() {
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"imported": reserve_imported(5), "now": 1.0,
            "reserve": {"primary": [1, 3], "reserve": [4]}}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["reserve"], json!({"primary": [1, 3], "reserve": [4]}));
    // A refused server before the group moves its positions.
    let mut imported = reserve_imported(5);
    imported[0]["refused"] = json!(true);
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"imported": imported, "now": 1.0, "reserve": {"primary": [1, 3], "reserve": [4]}}),
    );
    assert_eq!(reply["reserve"], json!({"primary": [0, 2], "reserve": [3]}));
    // A refused member ends the group, and a feed without a policy leaves none.
    let mut imported = reserve_imported(5);
    imported[4]["refused"] = json!(true);
    for payload in [
        json!({"imported": imported, "now": 1.0, "reserve": {"primary": [1], "reserve": [4]}}),
        json!({"imported": reserve_imported(5), "now": 1.0}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [1], "reserve": [9]}}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [1], "reserve": [1]}}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [], "reserve": [1]}}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [0, 1, 2, 3], "reserve": [4]}}),
    ] {
        let (status, reply) = call("subscriptionMerge", payload);
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert!(reply.get("reserve").is_none(), "{reply}");
    }
    // A server the user hid cannot be part of the group.
    let mut previous = reserve_previous(5);
    previous[4]["hidden"] = json!(true);
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": reserve_imported(5), "now": 1.0,
            "reserve": {"primary": [1], "reserve": [4]}}),
    );
    assert!(reply.get("reserve").is_none(), "{reply}");
    // A Telegram proxy cannot carry the tunnel.
    let mut imported = reserve_imported(5);
    imported[4] = json!({"format": "telegram", "config": {"url": "tg://proxy?server=t.example"}, "name": "T"});
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"imported": imported, "now": 1.0, "reserve": {"primary": [1], "reserve": [4]}}),
    );
    assert!(reply.get("reserve").is_none(), "{reply}");
}

#[test]
fn an_empty_import_selects_the_automatic_entry_even_when_a_reserve_is_first() {
    let mut imported = reserve_imported(5);
    imported[1]["refused"] = json!(true);
    let mut request = json!({
        "imported": imported, "now": 1.0, "explicitImport": true,
        "reserve": {"primary": [4, 2], "reserve": [0]}
    });
    let selection = |request: &Value| {
        let (status, reply) = call("subscriptionMerge", request.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        reply["selection"].clone()
    };
    // The automatic entry is fourth among the servers actually kept.
    assert_eq!(
        selection(&request),
        json!({"action": "select", "candidates": [{"position": 3}]})
    );
    request["explicitImport"] = json!(false);
    assert_eq!(selection(&request)["action"], "keep");
    request["explicitImport"] = json!(true);
    request["selected"] = json!("another-subscription");
    assert_eq!(selection(&request)["action"], "keep");
    request["selected"] = Value::Null;
    request["automation"] = json!({"enabled": true, "nodeIDs": ["mine"]});
    let ordinary = json!({"action": "select", "candidates": [{"position": 0}]});
    assert_eq!(selection(&request), ordinary);
    request["automation"]["enabled"] = json!(false);
    request["reserve"]["primary"] = json!([1]);
    assert_eq!(selection(&request), ordinary);
}

/// A selected automatic entry follows the provider's new entry; any other selection stays.
#[test]
fn a_selected_anchor_follows_the_new_anchor() {
    let payload = |selected: &str, enabled: bool, reserve: Value| {
        json!({"previous": reserve_previous(5), "imported": reserve_imported(5), "now": 1.0,
            "selected": selected, "previousAnchor": "id0", "reserve": reserve,
            "automation": {"enabled": enabled, "nodeIDs": ["id0", "id2"]}})
    };
    let moved = json!({"primary": [2, 0], "reserve": [4]});
    let (status, reply) = call("subscriptionMerge", payload("id0", false, moved.clone()));
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(
        reply["selection"],
        json!({"action": "anchor", "candidates": [{"position": 2}]})
    );
    // The same anchor, a manual selection, the user's own recovery or a policy that is gone keep it.
    for (selected, enabled, reserve) in [
        ("id0", false, json!({"primary": [0, 2], "reserve": [4]})),
        ("id1", false, moved.clone()),
        ("id0", true, moved.clone()),
        ("id0", false, Value::Null),
    ] {
        let (_, reply) = call("subscriptionMerge", payload(selected, enabled, reserve));
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
    }
    // The old anchor is gone: the group's new anchor comes first in the usual handover.
    let mut imported = reserve_imported(5);
    imported.remove(0);
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"previous": reserve_previous(5), "imported": imported, "now": 1.0,
            "selected": "id0", "previousAnchor": "id0", "reserve": {"primary": [2], "reserve": [3]}}),
    );
    assert_eq!(reply["selection"]["action"], "replace", "{reply}");
    assert_eq!(reply["selection"]["candidates"][0], json!({"position": 2}));
}

/// A member whose own profile cannot stand in a failover group (its rules choose among its
/// servers, or it dials through another outbound) refuses the policy before any selection
/// follows it; the servers stay, and a selected old anchor stays selected.
#[test]
fn a_reserve_member_that_cannot_join_failover_refuses_the_policy() {
    let chooser = json!({"outbounds": [
        {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": "c1.example", "port": 443, "password": "p"}]}},
        {"tag": "other", "protocol": "trojan", "settings": {"servers": [{"address": "c2.example", "port": 443, "password": "p"}]}}],
        "routing": {"rules": [{"type": "field", "domain": ["full:x.example"], "outboundTag": "other"}]}});
    let chained = json!({"outbounds": [
        {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": "d1.example", "port": 443, "password": "p"}]},
            "streamSettings": {"sockopt": {"dialerProxy": "hop"}}},
        {"tag": "hop", "protocol": "trojan", "settings": {"servers": [{"address": "d2.example", "port": 443, "password": "p"}]}}]});
    let mut implicit = chooser.clone();
    for outbound in implicit["outbounds"].as_array_mut().unwrap() {
        outbound.as_object_mut().unwrap().remove("tag");
    }
    implicit["routing"]["rules"][0]["outboundTag"] = json!("provider-1");
    for (place, config) in [(2, chooser), (2, implicit), (4, chained)] {
        let mut imported = reserve_imported(5);
        imported[place]["config"] = config;
        let (status, reply) = call(
            "subscriptionMerge",
            json!({"previous": reserve_previous(5), "imported": imported, "now": 1.0,
                "selected": "id0", "previousAnchor": "id0",
                "reserve": {"primary": [2, 0], "reserve": [4]}}),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert!(reply.get("reserve").is_none(), "{reply}");
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
        assert_eq!(reply["nodes"].as_array().unwrap().len(), 5, "{reply}");
    }
}
