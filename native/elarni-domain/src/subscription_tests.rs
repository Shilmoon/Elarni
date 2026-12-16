//! The shared subscription cases (stage 0 of the subscription move), run through the FFI the
//! apps call, and the rules they do not cover.
use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::subscription::{
    ApprovalEligibilityRequest, RefreshHours, SubscriptionError, approval_eligibility,
    refresh_hours,
};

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

const APPROVAL_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/approval_eligibility.json"
);

const APPROVAL_FIXTURE_ABOUT: &str = "Golden cases for approvalEligibility (v1). Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain approval_eligibility_fixture.";

fn approval_eligibility_fixture_cases() -> Vec<(&'static str, Value, Value)> {
    // Columns: name | hasEntry,token,subject,format,revision,strict,clear | now | expiresAt | allowed | consume | reason
    const TABLE: &str = "\
valid: desktop/android before expiry | TTTTTFT | 1000 | 1300 | T | T |
valid: desktop/android at exact expiry boundary | TTTTTFT | 1300 | 1300 | T | T |
valid: apple before expiry | TTTTTTF | 1000 | 1300 | T | T |
valid: apple just before expiry | TTTTTTF | 1299.999 | 1300 | T | T |
replay: desktop missing entry with null expiresAt | FTFTTFT | 1000 | null | F | F | missing
replay: desktop missing entry with format specified | FTFFTFT | 1000 | null | F | F | missing
replay: missing entry beats token/subject/format/revision mismatches | FFFFFTT | 1400 | 1300 | F | F | missing
wrong token: android clears on mismatch | TFTTTFT | 1000 | 1300 | F | T | tokenMismatch
wrong token: keeps entry when clearOnMismatch is false | TFTTTTF | 1000 | 1300 | F | F | tokenMismatch
wrong subscription: desktop/android clears on mismatch | TTFTTFT | 1000 | 1300 | F | T | subjectMismatch
wrong subscription: apple preserves entry when clearOnMismatch is false | TTFTTTF | 1000 | 1300 | F | F | subjectMismatch
wrong subscription: apple subject check runs before expiry | TTFTTTF | 1300 | 1300 | F | F | subjectMismatch
format mismatch: desktop clears on mismatch | TTTFTFT | 1000 | 1300 | F | T | formatMismatch
format mismatch: keeps entry when clearOnMismatch is false | TTTFTFF | 1000 | 1300 | F | F | formatMismatch
revision changed: android edit during confirmation clears | TTTTFFT | 1000 | 1300 | F | T | revisionChanged
revision changed: keeps entry when clearOnMismatch is false | TTTTFFF | 1000 | 1300 | F | F | revisionChanged
expired: apple strict boundary at now == expiresAt consumes | TTTTTTF | 1300 | 1300 | F | T | expired
expired: apple past expiry always consumes even with clearOnMismatch false | TTTTTTF | 1301 | 1300 | F | T | expired
expired: desktop/android past expiry consumes | TTTTTFT | 1301 | 1300 | F | T | expired
precedence: tokenMismatch beats subject, format, revision and expiry | TFFFFFT | 1400 | 1300 | F | T | tokenMismatch
precedence: subjectMismatch beats format, revision and expiry | TTFFFFT | 1400 | 1300 | F | T | subjectMismatch
precedence: formatMismatch beats revision and expiry | TTTFFFT | 1400 | 1300 | F | T | formatMismatch
precedence: revisionChanged beats expiry | TTTTFFT | 1400 | 1300 | F | T | revisionChanged";

    let mut cases: Vec<(&'static str, Value, Value)> = TABLE
        .lines()
        .map(|line| {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            let b: Vec<bool> = cols[1].bytes().map(|c| c == b'T').collect();
            assert_eq!((cols.len(), b.len()), (7, 7), "{line}");
            let exp: Option<f64> = (cols[3] != "null").then(|| cols[3].parse().unwrap());
            let reason = (!cols[6].is_empty()).then_some(cols[6]);
            (
                cols[0],
                json!({
                    "hasEntry": b[0], "tokenMatches": b[1], "subjectMatches": b[2],
                    "formatMatches": b[3], "revisionMatches": b[4],
                    "now": cols[2].parse::<f64>().unwrap(), "expiresAt": exp,
                    "strictExpiry": b[5], "clearOnMismatch": b[6],
                }),
                json!({"allowed": cols[4] == "T", "consume": cols[5] == "T", "reason": reason}),
            )
        })
        .collect();
    cases.push((
        "valid: defaults apply when optional flags are omitted",
        json!({"hasEntry": true, "subjectMatches": true, "now": 1300.0, "expiresAt": 1300.0}),
        json!({"allowed": true, "consume": true, "reason": Value::Null}),
    ));
    cases.push((
        "replay: apple missing entry without expiresAt",
        json!({
            "hasEntry": false, "tokenMatches": true, "subjectMatches": false,
            "formatMatches": true, "revisionMatches": true,
            "now": 1000.0, "strictExpiry": true, "clearOnMismatch": false,
        }),
        json!({"allowed": false, "consume": false, "reason": "missing"}),
    ));
    cases
}

#[test]
fn approval_eligibility_fixture_matches_the_library() {
    let (mut seen_names, mut seen_payloads, mut expected_cases) =
        (HashSet::new(), HashSet::new(), Vec::new());
    for (name, payload, want) in approval_eligibility_fixture_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        assert!(
            seen_payloads.insert(serde_json::to_string(&payload).unwrap()),
            "duplicate payload in fixture: {name}"
        );
        let (status, reply) = call("approvalEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_eq!(reply, want, "{name}");
        expected_cases.push(json!({"name": name, "payload": payload, "response": reply}));
    }

    let body = expected_cases
        .iter()
        .map(|case| format!("  {}", serde_json::to_string(case).unwrap()))
        .collect::<Vec<_>>()
        .join(",\n");
    let expected_text = format!(
        "{{\n \"about\": {},\n \"operation\": \"approvalEligibility\",\n \"cases\": [\n{body}\n ]\n}}\n",
        serde_json::to_string(APPROVAL_FIXTURE_ABOUT).unwrap()
    );
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(APPROVAL_FIXTURE, &expected_text).unwrap();
    }

    let hint =
        "run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain approval_eligibility_fixture";
    let committed_text = std::fs::read_to_string(APPROVAL_FIXTURE)
        .unwrap_or_else(|_| panic!("missing fixture: {hint}"));
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(committed["operation"], "approvalEligibility");
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(
        committed_cases.len(),
        expected_cases.len(),
        "stale count: {hint}"
    );
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "stale case '{name}': {hint}");
        let (status, actual) = call("approvalEligibility", committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale format: {hint}"
    );
}

#[test]
fn approval_eligibility_rejects_malformed_requests() {
    let valid =
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0});
    for payload in [
        // Positional JSON array and non-objects must be rejected rather than mapped onto fields.
        json!([true, true, true, true, true, 1000.0, 1300.0, false, true]),
        json!(null),
        json!(true),
        json!(42),
        json!("approval"),
        // Secret fields and unknown keys must never be accepted.
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0, "token": "secret"}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0, "chain": ["a"]}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0, "url": "http://127.0.0.1"}),
        // Missing required fields, missing/null expiresAt when hasEntry is true, and wrong types.
        json!({"subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0}),
        json!({"hasEntry": true, "now": 1000.0, "expiresAt": 1300.0}),
        json!({"hasEntry": true, "subjectMatches": true, "expiresAt": 1300.0}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": null}),
        json!({"hasEntry": true, "tokenMatches": false, "subjectMatches": true, "now": 1000.0}),
        json!({"hasEntry": true, "subjectMatches": true, "now": "1000", "expiresAt": 1300.0}),
        json!({"hasEntry": 1, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0}),
    ] {
        let (status, reply) = call("approvalEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    let raw = r#"{"schemaVersion":1,"operation":"approvalEligibility","payload":{"hasEntry":true,"subjectMatches":true,"now":1e309,"expiresAt":1300.0}}"#;
    let (handle, mut output) = (elarni_handle_new(), ElarniBuffer::default());
    let status = unsafe {
        let s = elarni_request(handle, raw.as_ptr(), raw.len(), &mut output);
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        s
    };
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    let base: ApprovalEligibilityRequest = serde_json::from_value(valid).unwrap();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut r = base.clone();
        r.now = bad;
        assert_eq!(
            approval_eligibility(r),
            Err(SubscriptionError::Invalid("now"))
        );
        for has_entry in [true, false] {
            let mut r = base.clone();
            r.has_entry = has_entry;
            r.expires_at = Some(bad);
            assert_eq!(
                approval_eligibility(r),
                Err(SubscriptionError::Invalid("expiresAt"))
            );
        }
    }
}
