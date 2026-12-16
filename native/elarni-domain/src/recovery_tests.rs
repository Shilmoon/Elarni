//! Golden fixture pinning (`recovery_decisions.json`) against live `elarni_request`,
//! strict FFI shape rejection tests, and failover backup isolation + per-backup
//! routing rules parity tests.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};

const RECOVERY_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/recovery_decisions.json"
);

const RECOVERY_FIXTURE_ABOUT: &str = "Golden cases for recoveryDecision (round, observe, \
    recoveryOrder, recoveryCandidates, choose, tcp443, planEditor). Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain recovery_decisions_fixture.";

fn call_raw(request: &str) -> (ElarniStatus, Option<Value>) {
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let reply = if output.data.is_null() {
            None
        } else {
            let bytes = std::slice::from_raw_parts(output.data, output.len).to_vec();
            elarni_buffer_free(output);
            Some(serde_json::from_slice(&bytes).unwrap())
        };
        elarni_handle_free(handle);
        (status, reply)
    }
}

fn call(operation: &str, payload: Value) -> (ElarniStatus, Value) {
    let request =
        json!({"schemaVersion": 1, "operation": operation, "payload": payload}).to_string();
    let (status, reply) = call_raw(&request);
    (status, reply.unwrap())
}

fn format_fixture(about: &str, cases: &[Value]) -> String {
    let mut out = String::from("{\n");
    out.push_str("  \"schemaVersion\": 1,\n");
    out.push_str("  \"about\": ");
    out.push_str(&serde_json::to_string(about).unwrap());
    out.push_str(",\n  \"cases\": [\n");
    for (index, case) in cases.iter().enumerate() {
        out.push_str("    ");
        out.push_str(&serde_json::to_string(case).unwrap());
        if index + 1 < cases.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

fn target(id: &str, url: &str, status: i64, body: &str) -> Value {
    json!({
        "id": id,
        "url": url,
        "expectedStatus": status,
        "expectedBody": body,
    })
}

fn server_profile(protocol: &str, port: Value, network: &str, alpn: Option<Vec<&str>>) -> Value {
    let mut stream = json!({"network": network, "security": "tls"});
    if let Some(alpn) = alpn {
        stream["tlsSettings"] = json!({"alpn": alpn});
    }
    let endpoint = json!({"address": "server.test", "port": port});
    let settings = if protocol == "vless" {
        json!({"vnext": [endpoint]})
    } else {
        json!({"servers": [endpoint]})
    };
    json!({
        "outbounds": [{
            "protocol": protocol,
            "settings": settings,
            "streamSettings": stream,
        }]
    })
}

fn bare_outbound(protocol: &str, port: Value, network: &str, alpn: Option<Vec<&str>>) -> Value {
    server_profile(protocol, port, network, alpn)["outbounds"][0].clone()
}

fn fixture_cases() -> Vec<(&'static str, Value)> {
    let nodes12: Vec<String> = (0..12).map(|i| format!("n{i}")).collect();
    let nodes20: Vec<String> = (0..20).map(|i| format!("{i}")).collect();
    let p1 = target("target1", "https://www.gstatic.com/generate_204", 204, "");
    let p2 = target("target2", "https://cp.cloudflare.com/generate_204", 204, "");
    let android_p1 = target("gstatic", "https://www.gstatic.com/generate_204", 204, "");
    let android_p2 = target(
        "cloudflare",
        "https://cp.cloudflare.com/generate_204",
        204,
        "",
    );
    let ios_p1 = target("primary", "https://www.gstatic.com/generate_204", 204, "");
    let ios_p2 = target(
        "secondary",
        "https://cp.cloudflare.com/generate_204",
        204,
        "",
    );
    let custom = target("target1", "https://fixture.example/check", 200, "ok");
    let saved2 = target("legacy", "https://two.example/health", 201, "alive");
    let cf_own = target("target1", "https://CP.CLOUDFLARE.COM./ping", 204, "");
    let same_host = target("target1", "https://TWO.EXAMPLE./other", 204, "");

    vec![
        // --- round ---
        (
            "round: first bounded slice of 12 nodes with current",
            json!({
                "op": "round",
                "nodes": nodes12,
                "current": "n0",
                "now": 0.0,
                "cooldown": {},
                "rotation": 0,
            }),
        ),
        (
            "round: resume after deadline cut skips to first unmeasured",
            json!({
                "op": "round",
                "nodes": nodes12,
                "current": "n0",
                "now": 0.0,
                "cooldown": {},
                "rotation": 9,
                "resumeAt": "n4",
            }),
        ),
        (
            "round: full round after resume advances rotation past wrapped slice",
            json!({
                "op": "round",
                "nodes": nodes12,
                "current": "n0",
                "now": 0.0,
                "cooldown": {},
                "rotation": 1,
            }),
        ),
        (
            "round: second rotation on 20 nodes advances window",
            json!({
                "op": "round",
                "nodes": nodes20,
                "current": "0",
                "now": 0.0,
                "cooldown": {},
                "rotation": 9,
            }),
        ),
        (
            "round: filters active cooldowns and includes expired cooldown at exact boundary",
            json!({
                "op": "round",
                "nodes": ["current", "s1", "s2", "s3"],
                "current": "current",
                "now": 60.0,
                "cooldown": {"s1": 60.0, "s2": 60.5},
                "rotation": 0,
            }),
        ),
        (
            "round: filters invalid nodes and cooled-down current",
            json!({
                "op": "round",
                "nodes": ["a", "b", "c", "d"],
                "current": "a",
                "now": 10.0,
                "cooldown": {"a": 20.0},
                "invalid": ["b"],
                "rotation": 0,
            }),
        ),
        (
            "round: null current selects up to 10 nodes",
            json!({
                "op": "round",
                "nodes": ["a", "b", "c"],
                "current": null,
                "now": 5.0,
                "cooldown": {},
                "rotation": 1,
            }),
        ),
        (
            "round: empty eligible list preserves rotation",
            json!({
                "op": "round",
                "nodes": ["a", "b"],
                "current": "a",
                "now": 5.0,
                "cooldown": {"a": 10.0, "b": 10.0},
                "rotation": 3,
            }),
        ),
        // --- observe ---
        (
            "observe: first foreign failure records node without activating whitelist",
            json!({
                "op": "observe",
                "nodeId": "a",
                "passed": false,
                "russianEntry": false,
                "whitelist": false,
                "foreignFailures": [],
            }),
        ),
        (
            "observe: russian pass after one foreign failure does not activate whitelist",
            json!({
                "op": "observe",
                "nodeId": "d",
                "passed": true,
                "russianEntry": true,
                "whitelist": false,
                "foreignFailures": ["a"],
            }),
        ),
        (
            "observe: duplicate foreign failure stays a single distinct failure",
            json!({
                "op": "observe",
                "nodeId": "a",
                "passed": false,
                "russianEntry": false,
                "whitelist": false,
                "foreignFailures": ["a"],
            }),
        ),
        (
            "observe: second distinct foreign failure accumulates for whitelist detection",
            json!({
                "op": "observe",
                "nodeId": "b",
                "passed": false,
                "russianEntry": false,
                "whitelist": false,
                "foreignFailures": ["a"],
            }),
        ),
        (
            "observe: russian pass after two foreign failures activates whitelist",
            json!({
                "op": "observe",
                "nodeId": "d",
                "passed": true,
                "russianEntry": true,
                "whitelist": false,
                "foreignFailures": ["b", "a"],
            }),
        ),
        (
            "observe: foreign pass clears whitelist and prior foreign failures",
            json!({
                "op": "observe",
                "nodeId": "c",
                "passed": true,
                "russianEntry": false,
                "whitelist": true,
                "foreignFailures": ["a", "b"],
            }),
        ),
        // --- recoveryOrder ---
        (
            "recoveryOrder: promotes TCP 443 after non-TCP-443 failure",
            json!({
                "op": "recoveryOrder",
                "order": ["a", "b", "c", "d", "e"],
                "current": "a",
                "whitelist": false,
                "tcp443": ["c", "e"],
                "russianEntry": ["d"],
            }),
        ),
        (
            "recoveryOrder: preserves user order when failing server is already TCP 443",
            json!({
                "op": "recoveryOrder",
                "order": ["a", "b", "c", "d", "e"],
                "current": "c",
                "whitelist": false,
                "tcp443": ["c", "e"],
                "russianEntry": ["d"],
            }),
        ),
        (
            "recoveryOrder: promotes Russian entries first in whitelist mode when current is TCP 443",
            json!({
                "op": "recoveryOrder",
                "order": ["a", "b", "c", "d", "e"],
                "current": "c",
                "whitelist": true,
                "tcp443": ["c", "e"],
                "russianEntry": ["d"],
            }),
        ),
        (
            "recoveryOrder: combines whitelist and TCP 443 into stable 0..3 rank buckets",
            json!({
                "op": "recoveryOrder",
                "order": ["a", "b", "c", "d", "e", "f"],
                "current": "a",
                "whitelist": true,
                "tcp443": ["c", "e", "f"],
                "russianEntry": ["d", "f"],
            }),
        ),
        // --- recoveryCandidates ---
        (
            "recoveryCandidates: fixed policy returns no backup candidates",
            json!({
                "op": "recoveryCandidates",
                "policy": "fixed",
                "order": ["a", "b", "c"],
                "current": "a",
                "now": 0.0,
                "cooldown": {},
            }),
        ),
        (
            "recoveryCandidates: orderedFallback filters current, cooldown, and invalid",
            json!({
                "op": "recoveryCandidates",
                "policy": "orderedFallback",
                "order": ["a", "b", "c", "d", "e"],
                "current": "a",
                "now": 302.0,
                "cooldown": {"b": 361.0, "d": 302.0},
                "invalid": ["c"],
            }),
        ),
        (
            "recoveryCandidates: lowestLatency caps candidates at 10",
            json!({
                "op": "recoveryCandidates",
                "policy": "lowestLatency",
                "order": nodes12,
                "current": "n0",
                "now": 0.0,
                "cooldown": {},
            }),
        ),
        // --- choose ---
        (
            "choose: fixed keeps scored current when healthy",
            json!({
                "op": "choose",
                "policy": "fixed",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 50.0, "b": 10.0},
                "healthy": true,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: fixed returns none when unhealthy and current excluded",
            json!({
                "op": "choose",
                "policy": "fixed",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 50.0, "b": 1.0},
                "healthy": false,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: fixed returns none when current lacks a score",
            json!({
                "op": "choose",
                "policy": "fixed",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"b": 20.0},
                "healthy": false,
                "now": 100.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: orderedFallback keeps healthy unscored current when requireHealthyCurrentScore is false (Desktop)",
            json!({
                "op": "choose",
                "policy": "orderedFallback",
                "order": ["0", "1"],
                "current": "0",
                "scores": {"1": 20.0},
                "healthy": true,
                "now": 0.0,
                "requireHealthyCurrentScore": false,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: orderedFallback falls back when healthy current is unscored and requireHealthyCurrentScore is true (Android/Apple)",
            json!({
                "op": "choose",
                "policy": "orderedFallback",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"b": 20.0},
                "healthy": true,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: orderedFallback keeps healthy scored current even when earlier node has lower score",
            json!({
                "op": "choose",
                "policy": "orderedFallback",
                "order": ["a", "b"],
                "current": "b",
                "scores": {"a": 100.0, "b": 81.0},
                "healthy": true,
                "now": 100.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: orderedFallback unhealthy excludes current when excludeUnhealthyCurrent is true (Desktop/Android)",
            json!({
                "op": "choose",
                "policy": "orderedFallback",
                "order": ["a", "b", "c"],
                "current": "a",
                "scores": {"a": 50.0, "b": 10.0, "c": 5.0},
                "healthy": false,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: orderedFallback unhealthy picks earliest scored order entry (Apple)",
            json!({
                "op": "choose",
                "policy": "orderedFallback",
                "order": ["a", "b"],
                "current": "b",
                "scores": {"a": 100.0, "b": 81.0},
                "healthy": false,
                "now": 100.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency keeps healthy current when improvement is under 20 ms",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 100.0, "b": 81.0},
                "healthy": true,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency keeps healthy current when improvement is under 20 percent",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["current", "other"],
                "current": "current",
                "scores": {"current": 1000.0, "other": 850.0},
                "healthy": true,
                "now": 1000.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: lowestLatency switches at exact 20 ms and 20 percent threshold",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 100.0, "b": 80.0},
                "healthy": true,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency respects 60 s switch cooldown",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 100.0, "b": 20.0},
                "healthy": true,
                "now": 59.0,
                "lastSwitch": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency switches once 60 s cooldown reaches boundary",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 100.0, "b": 20.0},
                "healthy": true,
                "now": 60.0,
                "lastSwitch": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency Android flags switch past 60 s cooldown",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b"],
                "current": "a",
                "scores": {"a": 100.0, "b": 20.0},
                "healthy": true,
                "now": 60.0,
                "lastSwitch": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: lowestLatency tie favors current over earlier node in order",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["other", "current"],
                "current": "current",
                "scores": {"other": 100.0, "current": 100.0},
                "healthy": true,
                "now": 1000.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: lowestLatency keeps healthy current when baseline score is missing",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["current", "other"],
                "current": "current",
                "scores": {"other": 5.0},
                "healthy": true,
                "now": 1000.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: lowestLatency ignores negative scores and keeps healthy current without valid baseline",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b", "c"],
                "current": "a",
                "scores": {"a": -1.0, "b": -5.0, "c": 40.0},
                "healthy": true,
                "now": 100.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency unhealthy excludes current when excludeUnhealthyCurrent is true (Android/Desktop)",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["current", "slow"],
                "current": "current",
                "scores": {"current": 10.0, "slow": 900.0},
                "healthy": false,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        (
            "choose: lowestLatency unhealthy allows fastest current when excludeUnhealthyCurrent is false (Apple pre-connect)",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["current", "slow"],
                "current": "current",
                "scores": {"current": 10.0, "slow": 900.0},
                "healthy": false,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": false,
            }),
        ),
        (
            "choose: lowestLatency returns none when no eligible scores exist",
            json!({
                "op": "choose",
                "policy": "lowestLatency",
                "order": ["a", "b"],
                "current": "a",
                "scores": {},
                "healthy": false,
                "now": 0.0,
                "requireHealthyCurrentScore": true,
                "excludeUnhealthyCurrent": true,
            }),
        ),
        // --- tcp443 ---
        (
            "tcp443: vless tcp 443 profile",
            json!({"op": "tcp443", "config": server_profile("vless", json!(443), "tcp", None)}),
        ),
        (
            "tcp443: vless ws string port 443 bare outbound",
            json!({"op": "tcp443", "config": bare_outbound("vless", json!("443"), "ws", None)}),
        ),
        (
            "tcp443: trojan xhttp 443 profile",
            json!({"op": "tcp443", "config": server_profile("trojan", json!(443), "xhttp", None)}),
        ),
        (
            "tcp443: shadowsocks servers 443",
            json!({
                "op": "tcp443",
                "config": {
                    "outbounds": [{
                        "protocol": "shadowsocks",
                        "settings": {"servers": [{"port": 443}]},
                    }]
                }
            }),
        ),
        (
            "tcp443: rejects non-443 port",
            json!({"op": "tcp443", "config": server_profile("vless", json!(8443), "tcp", None)}),
        ),
        (
            "tcp443: rejects hysteria protocol",
            json!({"op": "tcp443", "config": server_profile("hysteria", json!(443), "hysteria", None)}),
        ),
        (
            "tcp443: rejects shadowquic with settings port 443",
            json!({
                "op": "tcp443",
                "config": {
                    "protocol": "shadowquic",
                    "settings": {"address": "server.test", "port": 443},
                }
            }),
        ),
        (
            "tcp443: rejects kcp transport",
            json!({"op": "tcp443", "config": server_profile("vless", json!(443), "kcp", None)}),
        ),
        (
            "tcp443: rejects h3-only alpn",
            json!({"op": "tcp443", "config": server_profile("vless", json!(443), "xhttp", Some(vec!["h3"]))}),
        ),
        (
            "tcp443: accepts multi-alpn including h2 and h3",
            json!({"op": "tcp443", "config": server_profile("vless", json!(443), "xhttp", Some(vec!["h2", "h3"]))}),
        ),
        (
            "tcp443: empty outbounds returns false",
            json!({"op": "tcp443", "config": {"outbounds": []}}),
        ),
        (
            "tcp443: empty config object returns false",
            json!({"op": "tcp443", "config": {}}),
        ),
        // --- planEditor ---
        (
            "planEditor: desktop automatic without backups selects fixed and target1",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []},
                "enabled": true,
                "planEdited": false,
                "fastest": false,
                "ownAddress": false,
                "draftNodes": [],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": null,
                "savedTargets": [],
            }),
        ),
        (
            "planEditor: desktop automatic with backups selects orderedFallback and both defaults",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": false, "policy": "fixed", "nodeIds": ["a"], "targets": [p1]},
                "enabled": true,
                "planEdited": true,
                "fastest": false,
                "ownAddress": false,
                "draftNodes": ["b", "c"],
                "selectedId": "a",
                "availableIds": ["a", "b", "c"],
                "typedTarget": null,
                "savedTargets": [p1],
            }),
        ),
        (
            "planEditor: desktop own address with backups adds cloudflare second target",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["a", "b"], "targets": [p1, p2]},
                "enabled": true,
                "planEdited": true,
                "fastest": true,
                "ownAddress": true,
                "draftNodes": ["b"],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": custom,
                "savedTargets": [p1, p2],
            }),
        ),
        (
            "planEditor: desktop own address on cloudflare adds gstatic second target",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["a", "b"], "targets": []},
                "enabled": true,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": ["b"],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": cf_own,
                "savedTargets": [],
            }),
        ),
        (
            "planEditor: desktop keeps saved custom second target even without backups",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": true, "policy": "fixed", "nodeIds": ["a"], "targets": [custom, saved2]},
                "enabled": true,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": [],
                "selectedId": "a",
                "availableIds": ["a"],
                "typedTarget": custom,
                "savedTargets": [custom, saved2],
            }),
        ),
        (
            "planEditor: desktop drops colliding saved second target and adds cloudflare when backups exist",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["a", "b"], "targets": [custom, saved2]},
                "enabled": true,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": ["b"],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": same_host,
                "savedTargets": [custom, saved2],
            }),
        ),
        (
            "planEditor: desktop disabled without edits preserves saved plan and filters removed node",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["a", "removed", "b"], "targets": [custom, saved2]},
                "enabled": false,
                "planEdited": false,
                "fastest": false,
                "ownAddress": false,
                "draftNodes": ["b"],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": null,
                "savedTargets": [custom, saved2],
            }),
        ),
        (
            "planEditor: desktop disabled with invalid custom target keeps saved targets",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "target1",
                "defaultSecondaryId": "target2",
                "saved": {"enabled": true, "policy": "fixed", "nodeIds": ["a"], "targets": [custom]},
                "enabled": false,
                "planEdited": true,
                "fastest": true,
                "ownAddress": true,
                "draftNodes": ["b"],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": null,
                "savedTargets": [custom],
            }),
        ),
        (
            "planEditor: android preserveTargetIds keeps custom ID and assigns fallback on collision",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "gstatic",
                "defaultSecondaryId": "cloudflare",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["a", "b"], "targets": [android_p1, android_p2]},
                "enabled": true,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": ["b"],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": target("cloudflare", "https://check.example.org/204", 204, ""),
                "savedTargets": [android_p1, android_p2],
                "preserveTargetIds": true,
                "fallbackPrimaryId": "fresh-id",
            }),
        ),
        (
            "planEditor: android disabled with invalid own target falls back to saved targets while enabled passes through",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "gstatic",
                "defaultSecondaryId": "cloudflare",
                "saved": {"enabled": true, "policy": "fixed", "nodeIds": ["a"], "targets": [target("own-1", "https://saved.example/204", 204, "")]},
                "enabled": false,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": [],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": target("own-1", "", 204, ""),
                "savedTargets": [target("own-1", "https://saved.example/204", 204, "")],
                "preserveTargetIds": true,
                "fallbackPrimaryId": "fresh-id",
            }),
        ),
        (
            "planEditor: disabled save with single-slash URL keeps saved targets",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "gstatic",
                "defaultSecondaryId": "cloudflare",
                "saved": {"enabled": true, "policy": "fixed", "nodeIds": ["a"], "targets": [target("own-1", "https://saved.example/204", 204, "")]},
                "enabled": false,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": [],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": target("own-1", "https:/example.com/", 204, ""),
                "savedTargets": [target("own-1", "https://saved.example/204", 204, "")],
                "preserveTargetIds": true,
                "fallbackPrimaryId": "fresh-id",
            }),
        ),
        (
            "planEditor: disabled save with malformed Unicode single-slash URL keeps saved targets",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "gstatic",
                "defaultSecondaryId": "cloudflare",
                "saved": {"enabled": true, "policy": "fixed", "nodeIds": ["a"], "targets": [target("own-1", "https://saved.example/204", 204, "")]},
                "enabled": false,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": [],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": target("own-1", "https:/éxample.com/", 204, ""),
                "savedTargets": [target("own-1", "https://saved.example/204", 204, "")],
                "preserveTargetIds": true,
                "fallbackPrimaryId": "fresh-id",
            }),
        ),
        (
            "planEditor: disabled save with short malformed Unicode URL keeps saved targets",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "gstatic",
                "defaultSecondaryId": "cloudflare",
                "saved": {"enabled": true, "policy": "fixed", "nodeIds": ["a"], "targets": [target("own-1", "https://saved.example/204", 204, "")]},
                "enabled": false,
                "planEdited": true,
                "fastest": false,
                "ownAddress": true,
                "draftNodes": [],
                "selectedId": "a",
                "availableIds": ["a", "b"],
                "typedTarget": target("own-1", "https:é", 204, ""),
                "savedTargets": [target("own-1", "https://saved.example/204", 204, "")],
                "preserveTargetIds": true,
                "fallbackPrimaryId": "fresh-id",
            }),
        ),
        (
            "planEditor: ios keepUnavailableSavedNodes preserves removed node when only switch changes",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "primary",
                "defaultSecondaryId": "secondary",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["A", "removed"], "targets": [ios_p1, ios_p2]},
                "enabled": false,
                "planEdited": false,
                "fastest": false,
                "ownAddress": false,
                "draftNodes": ["A", "removed"],
                "selectedId": "A",
                "availableIds": ["A"],
                "typedTarget": ios_p1,
                "savedTargets": [ios_p1, ios_p2],
                "keepUnavailableSavedNodes": true,
            }),
        ),
        (
            "planEditor: ios reordered backups and selection move preserve backup order",
            json!({
                "op": "planEditor",
                "defaultPrimaryId": "primary",
                "defaultSecondaryId": "secondary",
                "saved": {"enabled": true, "policy": "orderedFallback", "nodeIds": ["A", "B", "C"], "targets": [ios_p1, ios_p2]},
                "enabled": true,
                "planEdited": true,
                "fastest": false,
                "ownAddress": false,
                "draftNodes": ["C", "A", "B", "removed"],
                "selectedId": "B",
                "availableIds": ["A", "B", "C"],
                "typedTarget": ios_p1,
                "savedTargets": [ios_p1, ios_p2],
                "keepUnavailableSavedNodes": true,
            }),
        ),
    ]
}

#[test]
fn recovery_decisions_fixture_matches_the_library() {
    let mut seen_names = HashSet::new();
    let mut seen_payloads = HashSet::new();
    let mut expected_cases = Vec::new();
    let mut op_counts = std::collections::BTreeMap::<String, usize>::new();

    for (name, payload) in fixture_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        let key = serde_json::to_string(&payload).unwrap();
        assert!(
            seen_payloads.insert(key),
            "duplicate payload in fixture: {name}"
        );
        let op = payload["op"].as_str().unwrap().to_owned();
        *op_counts.entry(op).or_default() += 1;
        let (status, response) = call("recoveryDecision", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({
            "name": name,
            "operation": "recoveryDecision",
            "payload": payload,
            "response": response,
        }));
    }

    for op in [
        "round",
        "observe",
        "recoveryOrder",
        "recoveryCandidates",
        "choose",
        "tcp443",
        "planEditor",
    ] {
        assert!(
            op_counts.get(op).copied().unwrap_or(0) >= 3,
            "expected at least 3 fixture cases for {op}"
        );
    }

    let expected_text = format_fixture(RECOVERY_FIXTURE_ABOUT, &expected_cases);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(RECOVERY_FIXTURE, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(RECOVERY_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain recovery_decisions_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(committed["schemaVersion"], 1);
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(
        committed_cases.len(),
        expected_cases.len(),
        "stale fixture case count: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain recovery_decisions_fixture"
    );
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "stale fixture case '{name}'");
        let (status, actual) = call("recoveryDecision", committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain recovery_decisions_fixture"
    );
}

#[test]
fn strict_ffi_rejects_malformed_shapes_missing_required_fields_unknown_fields_and_non_finite() {
    let invalid_payloads = vec![
        // Non-object payload
        json!(null),
        json!([]),
        json!("round"),
        // Non-string / unknown op
        json!({}),
        json!({"op": 1}),
        json!({"op": "unknownOp"}),
        // round: missing required rotation/now/cooldown, non-object cooldown, unknown field
        json!({"op": "round", "nodes": ["a"], "now": 0.0, "cooldown": {}}),
        json!({"op": "round", "nodes": ["a"], "cooldown": {}, "rotation": 0}),
        json!({"op": "round", "nodes": ["a"], "now": 0.0, "cooldown": [], "rotation": 0}),
        json!({"op": "round", "nodes": ["a"], "now": 0.0, "cooldown": {}, "rotation": 0, "extra": 1}),
        // observe: missing required whitelist / passed / russianEntry / foreignFailures / unknown field
        json!({"op": "observe", "nodeId": "a", "passed": false, "russianEntry": false, "foreignFailures": []}),
        json!({"op": "observe", "nodeId": "a", "passed": false, "russianEntry": false, "whitelist": false, "foreignFailures": [], "extra": true}),
        // recoveryOrder: missing whitelist / unknown field
        json!({"op": "recoveryOrder", "order": ["a"], "current": "a", "tcp443": [], "russianEntry": []}),
        json!({"op": "recoveryOrder", "order": ["a"], "current": "a", "whitelist": false, "tcp443": [], "russianEntry": [], "extra": 1}),
        // recoveryCandidates: non-string policy, unknown policy, non-object cooldown, unknown field
        json!({"op": "recoveryCandidates", "policy": 1, "order": ["a"], "current": "a", "now": 0.0, "cooldown": {}}),
        json!({"op": "recoveryCandidates", "policy": "bogus", "order": ["a"], "current": "a", "now": 0.0, "cooldown": {}}),
        json!({"op": "recoveryCandidates", "policy": "fixed", "order": ["a"], "current": "a", "now": 0.0, "cooldown": []}),
        json!({"op": "recoveryCandidates", "policy": "fixed", "order": ["a"], "current": "a", "now": 0.0, "cooldown": {}, "extra": 1}),
        // choose: non-string policy, non-object scores, missing healthy/now, unknown field
        json!({"op": "choose", "policy": 1, "order": ["a"], "scores": {}, "healthy": true, "now": 0.0}),
        json!({"op": "choose", "policy": "fixed", "order": ["a"], "scores": [], "healthy": true, "now": 0.0}),
        json!({"op": "choose", "policy": "fixed", "order": ["a"], "scores": {}, "now": 0.0}),
        json!({"op": "choose", "policy": "fixed", "order": ["a"], "scores": {}, "healthy": true}),
        json!({"op": "choose", "policy": "fixed", "order": ["a"], "scores": {}, "healthy": true, "now": 0.0, "extra": 1}),
        // tcp443: non-object config, unknown field
        json!({"op": "tcp443", "config": []}),
        json!({"op": "tcp443", "config": {}, "extra": 1}),
        // planEditor: non-object saved, non-string saved.policy, non-object typedTarget, missing required flags, unknown field
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": [], "enabled": true, "planEdited": false, "fastest": false, "ownAddress": false, "draftNodes": [], "availableIds": []}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": 1, "nodeIds": [], "targets": []}, "enabled": true, "planEdited": false, "fastest": false, "ownAddress": false, "draftNodes": [], "availableIds": []}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []}, "enabled": true, "planEdited": false, "fastest": false, "ownAddress": false, "draftNodes": [], "availableIds": [], "typedTarget": "not-an-object"}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []}, "planEdited": false, "fastest": false, "ownAddress": false, "draftNodes": [], "availableIds": []}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []}, "enabled": true, "fastest": false, "ownAddress": false, "draftNodes": [], "availableIds": []}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []}, "enabled": true, "planEdited": false, "ownAddress": false, "draftNodes": [], "availableIds": []}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []}, "enabled": true, "planEdited": false, "fastest": false, "draftNodes": [], "availableIds": []}),
        json!({"op": "planEditor", "defaultPrimaryId": "target1", "defaultSecondaryId": "target2", "saved": {"enabled": false, "policy": "fixed", "nodeIds": [], "targets": []}, "enabled": true, "planEdited": false, "fastest": false, "ownAddress": false, "draftNodes": [], "availableIds": [], "extra": 1}),
    ];

    for payload in invalid_payloads {
        let (status, reply) = call("recoveryDecision", payload.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got {reply}"
        );
    }

    // Raw JSON with non-finite floats (overflow to inf / bare NaN / Infinity) must be rejected cleanly.
    for raw in [
        r#"{"schemaVersion":1,"operation":"recoveryDecision","payload":{"op":"round","nodes":["a"],"now":1e309,"cooldown":{},"rotation":0}}"#,
        r#"{"schemaVersion":1,"operation":"recoveryDecision","payload":{"op":"round","nodes":["a"],"now":0,"cooldown":{"a":1e309},"rotation":0}}"#,
        r#"{"schemaVersion":1,"operation":"recoveryDecision","payload":{"op":"choose","policy":"lowestLatency","order":["a"],"scores":{"a":1e309},"healthy":true,"now":0}}"#,
        r#"{"schemaVersion":1,"operation":"recoveryDecision","payload":{"op":"choose","policy":"lowestLatency","order":["a"],"scores":{"a":10},"healthy":true,"now":0,"lastSwitch":1e309}}"#,
        r#"{"schemaVersion":1,"operation":"recoveryDecision","payload":{"op":"choose","policy":"lowestLatency","order":["a"],"scores":{"a":NaN},"healthy":true,"now":0}}"#,
    ] {
        let (status, _) = call_raw(raw);
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for raw {raw}"
        );
    }
}

#[test]
fn failover_compilation_isolates_failed_backups_and_preserves_per_backup_routing_rules() {
    fn vless_profile(host: &str) -> Value {
        json!({
            "outbounds": [{
                "protocol": "vless",
                "tag": "proxy",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": 443,
                        "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]
                    }]
                },
                "streamSettings": {"network": "tcp", "security": "tls"}
            }]
        })
    }

    let primary_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:primary-only.example"], "ips": []}],
        "dnsServers": ["1.1.1.1"],
    });
    let backup_routes = json!({
        "rules": [{"action": "block", "domains": ["full:backup-blocked.example"], "ips": []}],
        "dnsServers": ["8.8.8.8"],
    });
    let broken_candidate = json!({"outbounds": [{"protocol": "unsupported-proto"}]});

    let (status, compiled) = call(
        "compileProfile",
        json!({
            "profile": vless_profile("primary.example"),
            "routes": primary_routes,
            "socksPort": 10808,
            "runtime": {
                "failoverCandidates": [
                    {"server": vless_profile("backup-ruled.example"), "routes": backup_routes, "sameGeofiles": true},
                    {"server": broken_candidate, "sameGeofiles": true},
                    {"server": vless_profile("backup-offline.example"), "routes": primary_routes, "sameGeofiles": true},
                ]
            }
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{compiled}");
    // Candidate 1 (broken) is isolated in failoverLeftOut without failing the primary compile.
    let left_out = compiled["failoverLeftOut"].as_array().unwrap();
    assert_eq!(left_out.len(), 1, "{compiled}");
    assert_eq!(left_out[0]["candidate"], 1);

    let config: Value = serde_json::from_str(compiled["configUtf8"].as_str().unwrap()).unwrap();
    let members = compiled["failover"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 3, "primary + 2 valid backups: {compiled}");

    // Backup 0 (with distinct routing rules) retains its own rule set under elarniRuleSets.
    let ruled_tag = members[1]["tag"].as_str().unwrap();
    let rule_sets = config["elarniRuleSets"]["sets"].as_array().unwrap();
    let backup_set = rule_sets
        .iter()
        .find(|set| {
            set["members"]
                .as_array()
                .is_some_and(|m| m.iter().any(|t| t.as_str() == Some(ruled_tag)))
        })
        .expect("backup with distinct routing rules must retain its own elarniRuleSets entry");
    let rules_json = serde_json::to_string(&backup_set["routing"]["rules"]).unwrap();
    assert!(
        rules_json.contains("full:backup-blocked.example"),
        "per-backup routing rule lost: {backup_set}"
    );

    // Mark backup 2 (backup-offline.example) unavailable during prepareConfig: primary and backup 0 stay open.
    let (ep_status, ep_reply) = call("profileEndpoints", json!({"config": config}));
    assert_eq!(ep_status, ELARNI_STATUS_OK, "{ep_reply}");
    let endpoints = ep_reply["endpoints"].as_array().unwrap();
    let mut resolved = serde_json::Map::new();
    let mut unavailable = Vec::new();
    for ep in endpoints {
        let host = ep["host"].as_str().unwrap();
        let path = ep["addressPath"].as_str().unwrap();
        if host == "backup-offline.example" {
            unavailable.push(json!(path));
        } else if host == "primary.example" {
            resolved.insert(path.to_owned(), json!("192.0.2.1"));
        } else if host == "backup-ruled.example" {
            resolved.insert(path.to_owned(), json!("192.0.2.2"));
        }
    }
    assert_eq!(unavailable.len(), 1, "{ep_reply}");

    let (prep_status, prep_reply) = call(
        "prepareConfig",
        json!({
            "config": config,
            "resolved": resolved,
            "unavailable": unavailable,
            "pin": true,
        }),
    );
    assert_eq!(prep_status, ELARNI_STATUS_OK, "{prep_reply}");
    let prepared = &prep_reply["config"];
    let outbounds = prepared["outbounds"].as_array().unwrap();
    let proto_of = |tag: &str| {
        outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some(tag))
            .and_then(|o| o["protocol"].as_str())
            .unwrap()
    };
    let primary_tag = members[0]["tag"].as_str().unwrap();
    let offline_tag = members[2]["tag"].as_str().unwrap();
    assert_eq!(proto_of(primary_tag), "vless", "primary must stay open");
    assert_eq!(
        proto_of(ruled_tag),
        "vless",
        "healthy ruled backup must stay open"
    );
    assert_eq!(
        proto_of(offline_tag),
        "blackhole",
        "failed backup must be isolated as blackhole"
    );
    // Per-backup rule set survives prepareConfig intact.
    assert!(
        serde_json::to_string(&prepared["elarniRuleSets"])
            .unwrap()
            .contains("full:backup-blocked.example")
    );
}
