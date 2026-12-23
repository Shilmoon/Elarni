//! Golden fixture pinning (`recovery_decisions.json`) against live `elarni_request`,
//! strict FFI shape rejection tests, and failover backup isolation + per-backup
//! routing rules parity tests.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK};
use crate::test_support::{assert_golden, ffi as call, ffi_json, fixture_text};

const RECOVERY_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/recovery_decisions.json"
);

const RECOVERY_FIXTURE_ABOUT: &str = "Golden cases for recoveryDecision (round, observe, \
    recoveryOrder, recoveryCandidates, choose, tcp443, planEditor). Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain recovery_decisions_fixture.";

const LIFECYCLE_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/recovery_lifecycle.json"
);

const LIFECYCLE_FIXTURE_ABOUT: &str = "Golden cases for recoveryLifecycle (scheduleRetry, \
    beginRetry, classifyHealth, transition). Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain recovery_lifecycle_fixture.";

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

/// A `failoverPlan` request for a tunnel through `a` with the backups `b`, `c` and `d`, of which
/// the compiler took `b` and `d`; [change] sets what a case is about.
fn failover_plan(change: Value) -> Value {
    let mut payload = json!({
        "op": "failoverPlan",
        "compiled": {"balancer": "elarni-failover", "members": [
            {"tag": "proxy"}, {"tag": "f-b", "candidate": 0}, {"tag": "f-d", "candidate": 2},
        ]},
        "balancers": ["elarni-failover"],
        "outbounds": failover_outbounds(&[]),
        "selected": "a",
        "candidates": ["b", "c", "d"],
        "targets": [
            {"id": "one", "url": "https://one.test/204", "expectedStatus": 204},
            {"id": "two", "url": "https://two.test/200", "expectedStatus": 200},
        ],
        "transfers": [{"id": "big", "url": "https://big.test/file"}],
    });
    for (key, value) in change.as_object().unwrap() {
        payload[key] = value.clone();
    }
    payload
}

/// The resolved outbounds of that tunnel, those in [closed] without an address.
fn failover_outbounds(closed: &[&str]) -> Value {
    let outbound = |tag: &&str| {
        let protocol = if closed.contains(tag) {
            "blackhole"
        } else {
            "vless"
        };
        json!({"tag": tag, "protocol": protocol})
    };
    ["proxy", "f-b", "f-d", "direct"]
        .iter()
        .map(outbound)
        .collect()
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
        // --- failoverPlan ---
        (
            "failoverPlan: ordinary backups the compiler took, in its order",
            failover_plan(json!({})),
        ),
        (
            "failoverPlan: a backup without an address is left out",
            failover_plan(json!({"outbounds": failover_outbounds(&["f-b"])})),
        ),
        (
            "failoverPlan: no plan when the selected server has no address",
            failover_plan(json!({"outbounds": failover_outbounds(&["proxy"])})),
        ),
        (
            "failoverPlan: the backup promoted while the selected server has no address comes first",
            failover_plan(
                json!({"outbounds": failover_outbounds(&["proxy"]), "order": ["b", "d"], "promoted": "f-d"}),
            ),
        ),
        (
            "failoverPlan: a promoted backup without an address starts nothing",
            failover_plan(
                json!({"outbounds": failover_outbounds(&["proxy", "f-d"]), "promoted": "f-d"}),
            ),
        ),
        (
            "failoverPlan: no plan with one server left",
            failover_plan(json!({"outbounds": failover_outbounds(&["f-b", "f-d"])})),
        ),
        (
            "failoverPlan: no plan when the config lost its balancer",
            failover_plan(json!({"balancers": []})),
        ),
        (
            "failoverPlan: no plan when the compiler made no failover",
            failover_plan(json!({"compiled": null})),
        ),
        (
            "failoverPlan: no plan without a page",
            failover_plan(json!({"targets": []})),
        ),
        (
            "failoverPlan: a member outside the lists and a repeated outbound are ignored",
            failover_plan(
                json!({"compiled": {"balancer": "elarni-failover", "members": [
                    {"tag": "proxy"}, {"tag": "f-b", "candidate": 0}, {"tag": "f-b", "candidate": 1},
                    {"tag": "f-c", "candidate": 3}, {"tag": "f-d", "candidate": 2},
                ]}}),
            ),
        ),
        (
            "failoverPlan: no plan for a member without an outbound",
            failover_plan(
                json!({"compiled": {"balancer": "elarni-failover", "members": [
                    {"tag": "proxy"}, {"candidate": 0}, {"tag": "f-d", "candidate": 2},
                ]}}),
            ),
        ),
        (
            "failoverPlan: at most eight pages",
            failover_plan(json!({"targets": (0..9)
                .map(|page| json!({"url": format!("https://{page}.test/")}))
                .collect::<Vec<_>>()})),
        ),
        (
            "failoverPlan: a whole group names its reserve and checks the pages strictly",
            failover_plan(json!({"group": ["b"], "reserve": ["d"]})),
        ),
        (
            "failoverPlan: a whole group keeps members without an address as missing",
            failover_plan(json!({
                "group": ["b"],
                "reserve": ["d"],
                "outbounds": failover_outbounds(&["proxy", "f-d"]),
            })),
        ),
        (
            "failoverPlan: no plan for a whole group without any address",
            failover_plan(json!({
                "group": ["b"],
                "reserve": ["d"],
                "outbounds": failover_outbounds(&["proxy", "f-b", "f-d"]),
            })),
        ),
        (
            "failoverPlan: a group the compiler cut leaves its reserve out",
            failover_plan(json!({"group": ["b", "c"], "reserve": ["d"]})),
        ),
        (
            "failoverPlan: no plan when only the reserve is left of a cut group",
            failover_plan(json!({"group": ["b"], "reserve": ["d"], "whole": false,
                "outbounds": failover_outbounds(&["f-b"])})),
        ),
        (
            "failoverPlan: apple's order across both lists, and the app's own pages for a group",
            failover_plan(json!({
                "compiled": {"balancer": "elarni-failover", "members": [
                    {"tag": "proxy"}, {"tag": "f-d", "server": 0}, {"tag": "f-b", "candidate": 0},
                ]},
                "candidates": ["b"],
                "backups": ["d"],
                "order": ["a", "b", "d"],
                "group": ["a", "b", "d"],
                "reserve": ["d"],
                "groupTargets": [{"url": "https://own.test/204", "expectedStatus": 204}],
            })),
        ),
        (
            "failoverPlan: apple keeps the edited pages without a whole group",
            failover_plan(json!({
                "order": ["d", "b"],
                "groupTargets": [{"url": "https://own.test/204", "expectedStatus": 204}],
            })),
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
        "failoverPlan",
    ] {
        assert!(
            op_counts.get(op).copied().unwrap_or(0) >= 3,
            "expected at least 3 fixture cases for {op}"
        );
    }

    let header = [
        ("schemaVersion", json!(1)),
        ("about", json!(RECOVERY_FIXTURE_ABOUT)),
    ];
    let expected_text = fixture_text(&header, &[("cases", &expected_cases)], 2);
    assert_golden(
        RECOVERY_FIXTURE,
        &expected_text,
        "recovery_decisions_fixture",
        |case| call("recoveryDecision", case["payload"].clone()),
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
        let (status, reply) = ffi_json(raw.as_bytes());
        assert!(reply.is_some(), "no response for raw {raw}");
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

#[allow(clippy::too_many_arguments)]
fn lifecycle_state(
    epoch: u64,
    intent: bool,
    online: bool,
    sleeping: bool,
    attempts: u32,
    failures: u32,
    exhausted: bool,
    exhaustions: u32,
    interrupted: bool,
    episode_started: Option<f64>,
    retry_at: Option<f64>,
    health_at: Option<f64>,
    status: &str,
) -> Value {
    json!({
        "epoch": epoch, "intent": intent, "online": online, "sleeping": sleeping,
        "attempts": attempts, "failures": failures, "exhausted": exhausted,
        "exhaustions": exhaustions, "interrupted": interrupted,
        "episodeStarted": episode_started, "retryAt": retry_at,
        "healthAt": health_at, "status": status,
    })
}

fn sched_req(
    state: &Value,
    now: f64,
    jitter: f64,
    mode: &str,
    apply_jitter: bool,
    allow_offline: bool,
) -> Value {
    json!({
        "op": "scheduleRetry", "state": state, "now": now, "jitter": jitter,
        "exhaustionMode": mode, "applyJitter": apply_jitter, "allowOffline": allow_offline,
    })
}

fn begin_req(state: &Value, now: f64, mode: &str, allow_offline: bool) -> Value {
    json!({
        "op": "beginRetry", "state": state, "now": now,
        "exhaustionMode": mode, "allowOffline": allow_offline,
    })
}

fn health_req(
    state: &Value,
    kind: &str,
    now: f64,
    interval: f64,
    jitter: f64,
    threshold: u32,
) -> Value {
    json!({
        "op": "classifyHealth", "state": state, "failureKind": kind, "now": now,
        "healthInterval": interval, "jitter": jitter, "failureThreshold": threshold,
    })
}

fn trans_req(
    state: &Value,
    event: &str,
    completion_epoch: Option<u64>,
    now: f64,
    switches: u32,
) -> Value {
    json!({
        "op": "transition", "state": state, "event": event,
        "completionEpoch": completion_epoch, "now": now, "switchCountInEvent": switches,
    })
}

fn lifecycle_fixture_cases() -> Vec<(&'static str, Value)> {
    let base_online = lifecycle_state(
        1,
        true,
        true,
        false,
        0,
        0,
        false,
        0,
        false,
        None,
        None,
        Some(30.0),
        "healthy",
    );
    let mid_episode = lifecycle_state(
        3,
        true,
        true,
        false,
        2,
        1,
        false,
        0,
        true,
        Some(0.0),
        None,
        Some(10.0),
        "endpointFailure",
    );
    let attempt5 = lifecycle_state(
        2,
        true,
        true,
        false,
        5,
        0,
        false,
        0,
        true,
        Some(0.0),
        None,
        None,
        "retrying",
    );
    let attempt6 = lifecycle_state(
        2,
        true,
        true,
        false,
        6,
        0,
        false,
        0,
        true,
        Some(0.0),
        None,
        None,
        "retrying",
    );
    let exhausted_desktop = lifecycle_state(
        2,
        true,
        true,
        false,
        7,
        0,
        true,
        0,
        true,
        Some(0.0),
        None,
        None,
        "exhausted",
    );
    let offline_state = lifecycle_state(
        1, true, false, false, 0, 0, false, 0, false, None, None, None, "offline",
    );
    let sleeping_state = lifecycle_state(
        2,
        true,
        true,
        true,
        1,
        0,
        false,
        0,
        true,
        Some(0.0),
        None,
        None,
        "sleeping",
    );
    let no_intent = lifecycle_state(
        2, false, true, false, 0, 0, false, 0, false, None, None, None, "stopped",
    );
    let pending_retry = lifecycle_state(
        4,
        true,
        true,
        false,
        0,
        0,
        false,
        0,
        true,
        Some(0.0),
        Some(1.0),
        None,
        "retrying",
    );
    let pending_attempt6 = lifecycle_state(
        4,
        true,
        true,
        false,
        6,
        0,
        true,
        0,
        true,
        Some(0.0),
        Some(121.0),
        None,
        "exhausted",
    );
    let pending_offline = lifecycle_state(
        4,
        true,
        false,
        false,
        0,
        0,
        false,
        0,
        true,
        Some(0.0),
        Some(1.0),
        None,
        "retrying",
    );
    let two_failures = lifecycle_state(
        1,
        true,
        true,
        false,
        0,
        2,
        false,
        0,
        false,
        None,
        None,
        Some(20.0),
        "healthFailure",
    );
    let exhausted_offline = lifecycle_state(
        5,
        true,
        false,
        false,
        6,
        0,
        true,
        1,
        true,
        Some(0.0),
        None,
        None,
        "exhausted",
    );
    let relaunched_exhausted = lifecycle_state(
        0, true, false, false, 6, 0, true, 0, true, None, None, None, "disabled",
    );
    let pending_with_failures = lifecycle_state(
        3,
        true,
        true,
        false,
        1,
        3,
        false,
        0,
        true,
        Some(0.0),
        Some(12.0),
        None,
        "retrying",
    );

    let mut initial_online = trans_req(&relaunched_exhausted, "online", None, 10.0, 0);
    initial_online["initial"] = json!(true);
    let mut clear_retry_net = trans_req(&pending_with_failures, "networkChange", None, 11.0, 0);
    clear_retry_net["clearRetry"] = json!(true);
    let mut apple_sleep = trans_req(&pending_retry, "sleep", None, 2.0, 0);
    apple_sleep["preservePendingRetry"] = json!(true);
    let time_exhausted_attempt1 = lifecycle_state(
        3,
        true,
        true,
        false,
        1,
        0,
        true,
        0,
        true,
        Some(0.0),
        None,
        None,
        "exhausted",
    );
    let pending_with_health = lifecycle_state(
        4,
        true,
        true,
        false,
        0,
        0,
        false,
        0,
        true,
        Some(0.0),
        Some(1.0),
        Some(10.0),
        "retrying",
    );
    let sleeping_with_pending = lifecycle_state(
        5,
        true,
        true,
        true,
        1,
        0,
        false,
        0,
        true,
        Some(0.0),
        Some(5.0),
        None,
        "retrying",
    );
    let mut wake_preserve = trans_req(&sleeping_with_pending, "wake", None, 30.0, 0);
    wake_preserve["preservePendingRetry"] = json!(true);

    vec![
        // --- scheduleRetry ---
        (
            "scheduleRetry: continueSelected attempt 0 uses exact 1 s delay and keeps status",
            sched_req(&base_online, 0.0, 0.0, "continueSelected", false, false),
        ),
        (
            "scheduleRetry: continueSelected attempt 2 uses exact 4 s delay and keeps error status",
            sched_req(&mid_episode, 10.0, 0.0, "continueSelected", false, false),
        ),
        (
            "scheduleRetry: continueSelected past 6 attempts exhausts backup budget but schedules +60 s",
            sched_req(&attempt6, 61.0, 0.0, "continueSelected", false, false),
        ),
        (
            "scheduleRetry: continueSelected already exhausted keeps retrying selected server at +60 s",
            sched_req(
                &exhausted_desktop,
                121.0,
                0.0,
                "continueSelected",
                false,
                false,
            ),
        ),
        (
            "scheduleRetry: continueSelected past 120 s window exhausts backup budget and switches to +60 s",
            sched_req(&mid_episode, 117.0, 0.0, "continueSelected", false, false),
        ),
        (
            "scheduleRetry: continueSelected exhausted by 120 s window before 6 attempts schedules +60 s",
            sched_req(
                &time_exhausted_attempt1,
                126.0,
                0.0,
                "continueSelected",
                false,
                false,
            ),
        ),
        (
            "scheduleRetry: stopAtExhaustion attempt 0 without jitter sets retrying at +1 s",
            sched_req(&base_online, 0.0, 0.0, "stopAtExhaustion", false, false),
        ),
        (
            "scheduleRetry: stopAtExhaustion with negative jitter clamps to -1.0 (-20%)",
            sched_req(&base_online, 0.0, -100.0, "stopAtExhaustion", true, false),
        ),
        (
            "scheduleRetry: stopAtExhaustion with positive jitter clamps to +1.0 (+20%)",
            sched_req(&base_online, 0.0, 100.0, "stopAtExhaustion", true, false),
        ),
        (
            "scheduleRetry: stopAtExhaustion caps jittered 30 s delay at 30 s",
            sched_req(&attempt5, 31.0, 1.0, "stopAtExhaustion", true, false),
        ),
        (
            "scheduleRetry: stopAtExhaustion stops cleanly at 6th attempt",
            sched_req(&attempt6, 61.0, 0.0, "stopAtExhaustion", true, false),
        ),
        (
            "scheduleRetry: stopAtExhaustion stops cleanly past 120 s episode window",
            sched_req(&mid_episode, 118.0, 0.0, "stopAtExhaustion", false, false),
        ),
        (
            "scheduleRetry: stopAtExhaustion already exhausted does not schedule",
            sched_req(
                &exhausted_desktop,
                125.0,
                0.0,
                "stopAtExhaustion",
                false,
                false,
            ),
        ),
        (
            "scheduleRetry: allowOffline permits scheduling while offline",
            sched_req(&offline_state, 5.0, 0.0, "stopAtExhaustion", true, true),
        ),
        (
            "scheduleRetry: refuses while offline without allowOffline",
            sched_req(&offline_state, 5.0, 0.0, "stopAtExhaustion", false, false),
        ),
        (
            "scheduleRetry: refuses without intent",
            sched_req(&no_intent, 5.0, 0.0, "continueSelected", false, false),
        ),
        (
            "scheduleRetry: preserves existing retryAt without rescheduling",
            sched_req(&pending_retry, 0.5, 0.0, "stopAtExhaustion", true, false),
        ),
        // --- beginRetry ---
        (
            "beginRetry: refuses before due time",
            begin_req(&pending_retry, 0.999, "stopAtExhaustion", false),
        ),
        (
            "beginRetry: proceeds at exact due time and increments attempts",
            begin_req(&pending_retry, 1.0, "stopAtExhaustion", false),
        ),
        (
            "beginRetry: stopAtExhaustion exhausts at 120 s episode deadline without incrementing attempts",
            begin_req(&pending_retry, 120.0, "stopAtExhaustion", false),
        ),
        (
            "beginRetry: stopAtExhaustion expiring at 120 s clears lingering healthAt as well as retryAt",
            begin_req(&pending_with_health, 120.0, "stopAtExhaustion", false),
        ),
        (
            "beginRetry: continueSelected proceeds past 6 attempts with backupBudgetAvailable false",
            begin_req(&pending_attempt6, 121.0, "continueSelected", false),
        ),
        (
            "beginRetry: continueSelected proceeds past 120 s window with backupBudgetAvailable false",
            begin_req(&pending_retry, 125.0, "continueSelected", false),
        ),
        (
            "beginRetry: allowOffline proceeds while offline",
            begin_req(&pending_offline, 1.0, "stopAtExhaustion", true),
        ),
        (
            "beginRetry: refuses while sleeping",
            begin_req(&sleeping_state, 50.0, "continueSelected", false),
        ),
        // --- classifyHealth ---
        (
            "classifyHealth: none resets exhausted episode and schedules exact healthAt without jitter",
            health_req(&exhausted_desktop, "none", 200.0, 30.0, 0.0, 3),
        ),
        (
            "classifyHealth: none applies clamped negative 10% health jitter",
            health_req(&mid_episode, "none", 100.0, 30.0, -1.0, 3),
        ),
        (
            "classifyHealth: none applies clamped positive 10% health jitter",
            health_req(&mid_episode, "none", 100.0, 30.0, 1.0, 3),
        ),
        (
            "classifyHealth: none leaves healthAt null while offline",
            health_req(&exhausted_offline, "none", 100.0, 30.0, 0.0, 3),
        ),
        (
            "classifyHealth: first endpointFailure schedules recheck without triggering recovery",
            health_req(&base_online, "endpointFailure", 40.0, 10.0, 0.0, 3),
        ),
        (
            "classifyHealth: third consecutive endpointFailure triggers recovery",
            health_req(&two_failures, "endpointFailure", 60.0, 10.0, 0.0, 3),
        ),
        (
            "classifyHealth: retry endpointFailure with threshold 1 triggers immediately",
            health_req(&base_online, "endpointFailure", 40.0, 10.0, 0.0, 1),
        ),
        (
            "classifyHealth: third consecutive stall triggers recovery",
            health_req(&two_failures, "stall", 65.0, 0.0, 0.0, 3),
        ),
        (
            "classifyHealth: stall ignored while sleeping",
            health_req(&sleeping_state, "stall", 65.0, 10.0, 0.0, 1),
        ),
        (
            "classifyHealth: otherFailure resets consecutive failure count",
            health_req(&two_failures, "otherFailure", 60.0, 0.0, 0.0, 3),
        ),
        // --- transition ---
        (
            "transition: manualStop during reconnect invalidates epoch and clears intent and retry",
            trans_req(&pending_with_failures, "manualStop", None, 11.0, 0),
        ),
        (
            "transition: manualConnect arms intent, bumps epoch, and schedules immediate health check",
            trans_req(&no_intent, "manualConnect", None, 50.0, 0),
        ),
        (
            "transition: staleCompletion rejects outdated epoch without mutating state",
            trans_req(&pending_retry, "staleCompletion", Some(3), 1.0, 0),
        ),
        (
            "transition: staleCompletion accepts current epoch with intent and allows first switch",
            trans_req(&pending_retry, "staleCompletion", Some(4), 1.0, 0),
        ),
        (
            "transition: staleCompletion enforces at-most-one-switch when switchCountInEvent >= 1",
            trans_req(&pending_retry, "staleCompletion", Some(4), 1.0, 1),
        ),
        (
            "transition: staleCompletion rejects completion after manualStop cleared intent",
            trans_req(&no_intent, "staleCompletion", Some(2), 15.0, 0),
        ),
        (
            "transition: offline pauses retries, clears healthAt, and bumps epoch",
            trans_req(&pending_with_failures, "offline", None, 200.0, 0),
        ),
        (
            "transition: online recovery resets exhausted episode and allows one switch",
            trans_req(&exhausted_offline, "online", None, 900.0, 0),
        ),
        (
            "transition: online recovery blocks second switch in the same event",
            trans_req(&exhausted_offline, "online", None, 900.0, 1),
        ),
        (
            "transition: initial online reconciliation preserves relaunched exhausted budget",
            initial_online,
        ),
        (
            "transition: networkChange keeps running episode budget and bumps epoch",
            trans_req(&pending_with_failures, "networkChange", None, 11.0, 0),
        ),
        (
            "transition: networkChange with clearRetry drops old-path retry while keeping budget",
            clear_retry_net,
        ),
        (
            "transition: sleep pauses retries and bumps epoch",
            trans_req(&pending_retry, "sleep", None, 2.0, 0),
        ),
        (
            "transition: sleep with preservePendingRetry keeps Apple pending retry timestamp",
            apple_sleep,
        ),
        (
            "transition: wake clears sleeping, bumps epoch, restores healthAt without renewing spent budget, and allows one switch",
            trans_req(&sleeping_state, "wake", None, 45.0, 0),
        ),
        (
            "transition: wake with preservePendingRetry keeps pending retryAt across sleep without renewing budget",
            wake_preserve,
        ),
        (
            "transition: coreSwitch invalidates epoch, clears waiting retry, and enforces single switch",
            trans_req(&pending_with_failures, "coreSwitch", None, 15.0, 0),
        ),
        (
            "transition: coreSwitch disallows second switch in same event",
            trans_req(&pending_with_failures, "coreSwitch", None, 15.0, 1),
        ),
        (
            "transition: expireEpisode marks episode exhausted and clears timers",
            trans_req(&pending_retry, "expireEpisode", None, 120.0, 0),
        ),
    ]
}

#[test]
fn recovery_lifecycle_fixture() {
    let cases = lifecycle_fixture_cases();
    assert!(
        cases.len() >= 45,
        "expected >= 45 golden lifecycle cases, got {}",
        cases.len()
    );
    let mut seen_names = HashSet::new();
    let mut rendered_cases = Vec::with_capacity(cases.len());

    for (name, payload) in &cases {
        assert!(seen_names.insert(*name), "duplicate fixture case: {name}");
        let (status, response) = call("recoveryLifecycle", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "case '{name}' failed: {response}");
        assert_eq!(
            response["schemaVersion"], 1,
            "case '{name}' missing schemaVersion 1"
        );
        rendered_cases.push(json!({
            "name": name, "operation": "recoveryLifecycle", "payload": payload, "response": response,
        }));
    }

    let header = [
        ("schemaVersion", json!(1)),
        ("about", json!(LIFECYCLE_FIXTURE_ABOUT)),
    ];
    let expected_text = fixture_text(&header, &[("cases", &rendered_cases)], 2);
    assert_golden(
        LIFECYCLE_FIXTURE,
        &expected_text,
        "recovery_lifecycle_fixture",
        |case| call("recoveryLifecycle", case["payload"].clone()),
    );
}

#[test]
fn recovery_lifecycle_replays_platform_exhaustion_stop_stale_core_sleep_and_offline() {
    let mut desktop = lifecycle_state(
        0, true, true, false, 0, 0, false, 0, false, None, None, None, "disabled",
    );
    let mut now = 0.0;
    let (mut delays, mut budgets) = (Vec::new(), Vec::new());
    for _ in 0..9 {
        let (st, sched) = call(
            "recoveryLifecycle",
            sched_req(&desktop, now, 0.0, "continueSelected", false, false),
        );
        assert_eq!(
            (st, sched["scheduled"].as_bool()),
            (ELARNI_STATUS_OK, Some(true))
        );
        let due = sched["retryAt"].as_f64().unwrap();
        delays.push(due - now);
        desktop = sched["state"].clone();
        now = due;
        let (st, begun) = call(
            "recoveryLifecycle",
            begin_req(&desktop, now, "continueSelected", false),
        );
        assert_eq!(
            (st, begun["proceed"].as_bool()),
            (ELARNI_STATUS_OK, Some(true))
        );
        budgets.push(begun["backupBudgetAvailable"].as_bool().unwrap());
        desktop = begun["state"].clone();
    }
    assert_eq!(
        delays,
        vec![1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 60.0, 60.0, 60.0]
    );
    assert_eq!(
        budgets,
        vec![true, true, true, true, true, true, false, false, false]
    );
    assert_eq!(
        (desktop["exhausted"].as_bool(), desktop["attempts"].as_u64()),
        (Some(true), Some(9))
    );

    // Desktop time-budget exhaustion before 6 attempts must switch to 60 s retries immediately.
    let mut slow_desktop = lifecycle_state(
        0, true, true, false, 0, 0, false, 0, false, None, None, None, "disabled",
    );
    let (st, s0) = call(
        "recoveryLifecycle",
        sched_req(&slow_desktop, 0.0, 0.0, "continueSelected", false, false),
    );
    assert_eq!((st, s0["retryAt"].as_f64()), (ELARNI_STATUS_OK, Some(1.0)));
    slow_desktop = s0["state"].clone();
    let (st, b0) = call(
        "recoveryLifecycle",
        begin_req(&slow_desktop, 125.0, "continueSelected", false),
    );
    assert_eq!(
        (
            st,
            b0["proceed"].as_bool(),
            b0["backupBudgetAvailable"].as_bool()
        ),
        (ELARNI_STATUS_OK, Some(true), Some(false))
    );
    slow_desktop = b0["state"].clone();
    let (st, s1) = call(
        "recoveryLifecycle",
        sched_req(&slow_desktop, 126.0, 0.0, "continueSelected", false, false),
    );
    assert_eq!(
        (st, s1["retryAt"].as_f64()),
        (ELARNI_STATUS_OK, Some(186.0))
    );

    // Desktop sleep/wake with 1 consumed attempt and pending retry preserves retryAt.
    let mut sleeper = lifecycle_state(
        1,
        true,
        true,
        false,
        1,
        0,
        false,
        0,
        true,
        Some(0.0),
        Some(5.0),
        None,
        "retrying",
    );
    let mut sleep_req = trans_req(&sleeper, "sleep", None, 4.0, 0);
    sleep_req["preservePendingRetry"] = json!(true);
    let (st, slept) = call("recoveryLifecycle", sleep_req);
    assert_eq!(
        (st, slept["state"]["retryAt"].as_f64()),
        (ELARNI_STATUS_OK, Some(5.0))
    );
    sleeper = slept["state"].clone();
    let mut wake_req = trans_req(&sleeper, "wake", None, 30.0, 0);
    wake_req["preservePendingRetry"] = json!(true);
    let (st, woke) = call("recoveryLifecycle", wake_req);
    assert_eq!(
        (st, woke["state"]["retryAt"].as_f64()),
        (ELARNI_STATUS_OK, Some(5.0))
    );
    sleeper = woke["state"].clone();
    let (st, resumed) = call(
        "recoveryLifecycle",
        begin_req(&sleeper, 31.0, "continueSelected", false),
    );
    assert_eq!(
        (
            st,
            resumed["proceed"].as_bool(),
            resumed["state"]["attempts"].as_u64()
        ),
        (ELARNI_STATUS_OK, Some(true), Some(2))
    );

    for (jitter, expected_first) in [(-1.0, 0.8), (0.0, 1.0), (1.0, 1.2)] {
        let mut mobile = lifecycle_state(
            0, true, true, false, 0, 0, false, 0, false, None, None, None, "healthy",
        );
        let (mut t, mut scheduled_delays) = (0.0, Vec::new());
        for _ in 0..8 {
            let (st, sched) = call(
                "recoveryLifecycle",
                sched_req(&mobile, t, jitter, "stopAtExhaustion", true, false),
            );
            assert_eq!(st, ELARNI_STATUS_OK);
            mobile = sched["state"].clone();
            if !sched["scheduled"].as_bool().unwrap() {
                break;
            }
            let due = sched["retryAt"].as_f64().unwrap();
            scheduled_delays.push(due - t);
            t = due;
            let (st, begun) = call(
                "recoveryLifecycle",
                begin_req(&mobile, t, "stopAtExhaustion", false),
            );
            assert_eq!(
                (st, begun["proceed"].as_bool()),
                (ELARNI_STATUS_OK, Some(true))
            );
            mobile = begun["state"].clone();
        }
        assert_eq!(scheduled_delays.len(), 6);
        assert!((scheduled_delays[0] - expected_first).abs() < 1e-9);
        assert_eq!(
            (
                mobile["exhausted"].as_bool(),
                &mobile["retryAt"],
                &mobile["healthAt"]
            ),
            (Some(true), &Value::Null, &Value::Null)
        );
    }

    // Stop during reconnect immediately invalidates in-flight completion with older epoch.
    let in_flight = lifecycle_state(
        7,
        true,
        true,
        false,
        2,
        1,
        false,
        0,
        true,
        Some(10.0),
        Some(18.0),
        None,
        "retrying",
    );
    let (_, stopped) = call(
        "recoveryLifecycle",
        trans_req(&in_flight, "manualStop", None, 14.0, 0),
    );
    assert_eq!(
        (
            stopped["allowSwitch"].as_bool(),
            stopped["state"]["intent"].as_bool(),
            stopped["state"]["epoch"].as_u64()
        ),
        (Some(false), Some(false), Some(8))
    );
    let (_, late) = call(
        "recoveryLifecycle",
        trans_req(&stopped["state"], "staleCompletion", Some(7), 15.0, 0),
    );
    assert_eq!(
        (
            late["accepted"].as_bool(),
            late["allowSwitch"].as_bool(),
            &late["state"]
        ),
        (Some(false), Some(false), &stopped["state"])
    );

    // Sleep -> wake -> offline -> online -> coreSwitch & at-most-one-switch.
    let (_, slept) = call(
        "recoveryLifecycle",
        trans_req(&desktop, "sleep", None, 300.0, 0),
    );
    assert_eq!(
        (
            slept["state"]["sleeping"].as_bool(),
            &slept["state"]["retryAt"]
        ),
        (Some(true), &Value::Null)
    );
    let (_, woke) = call(
        "recoveryLifecycle",
        trans_req(&slept["state"], "wake", None, 310.0, 0),
    );
    assert_eq!(
        (
            woke["state"]["sleeping"].as_bool(),
            woke["allowSwitch"].as_bool()
        ),
        (Some(false), Some(true))
    );
    let (_, off) = call(
        "recoveryLifecycle",
        trans_req(&woke["state"], "offline", None, 320.0, 0),
    );
    assert_eq!(off["state"]["online"], false);
    let (_, on) = call(
        "recoveryLifecycle",
        trans_req(&off["state"], "online", None, 400.0, 0),
    );
    assert_eq!(
        (
            on["state"]["online"].as_bool(),
            on["state"]["exhausted"].as_bool(),
            on["state"]["attempts"].as_u64(),
            on["allowSwitch"].as_bool()
        ),
        (Some(true), Some(false), Some(0), Some(true))
    );
    let (_, sw1) = call(
        "recoveryLifecycle",
        trans_req(&on["state"], "coreSwitch", None, 405.0, 0),
    );
    let (_, sw2) = call(
        "recoveryLifecycle",
        trans_req(&on["state"], "coreSwitch", None, 405.0, 1),
    );
    assert_eq!(
        (sw1["allowSwitch"].as_bool(), sw2["allowSwitch"].as_bool()),
        (Some(true), Some(false))
    );
}

#[test]
fn strict_ffi_rejects_malformed_recovery_lifecycle_payloads() {
    let valid_state = lifecycle_state(
        1,
        true,
        true,
        false,
        0,
        0,
        false,
        0,
        false,
        None,
        None,
        Some(30.0),
        "healthy",
    );
    let mut invalid_payloads = vec![
        json!(null),
        json!([]),
        json!("scheduleRetry"),
        json!({}),
        json!({"op": 1}),
        json!({"op": "unknownOp"}),
        json!({"op": "scheduleRetry", "state": [], "now": 0.0, "jitter": 0.0, "exhaustionMode": "continueSelected", "applyJitter": false, "allowOffline": false}),
        json!({"op": "beginRetry", "state": null, "now": 0.0, "exhaustionMode": "continueSelected", "allowOffline": false}),
        json!({"op": "classifyHealth", "state": "bad", "failureKind": "none", "now": 0.0, "healthInterval": 30.0, "jitter": 0.0, "failureThreshold": 3}),
        json!({"op": "transition", "state": 42, "event": "manualStop", "now": 0.0, "switchCountInEvent": 0}),
        json!({"op": "scheduleRetry", "state": valid_state, "now": 0.0, "jitter": 0.0, "exhaustionMode": 1, "applyJitter": false, "allowOffline": false}),
        json!({"op": "beginRetry", "state": valid_state, "now": 0.0, "exhaustionMode": true, "allowOffline": false}),
        json!({"op": "classifyHealth", "state": valid_state, "failureKind": 0, "now": 0.0, "healthInterval": 30.0, "jitter": 0.0, "failureThreshold": 3}),
        json!({"op": "transition", "state": valid_state, "event": [], "now": 0.0, "switchCountInEvent": 0}),
        json!({"op": "scheduleRetry", "state": valid_state, "now": 0.0, "jitter": 0.0, "exhaustionMode": "bogus", "applyJitter": false, "allowOffline": false}),
        json!({"op": "classifyHealth", "state": valid_state, "failureKind": "bogus", "now": 0.0, "healthInterval": 30.0, "jitter": 0.0, "failureThreshold": 3}),
        json!({"op": "transition", "state": valid_state, "event": "bogus", "now": 0.0, "switchCountInEvent": 0}),
        json!({"op": "scheduleRetry", "state": valid_state, "now": 0.0, "jitter": 0.0, "exhaustionMode": "continueSelected", "applyJitter": false, "allowOffline": false, "extra": 1}),
        json!({"op": "beginRetry", "state": valid_state, "now": 0.0, "exhaustionMode": "continueSelected", "allowOffline": false, "extra": 1}),
        json!({"op": "classifyHealth", "state": valid_state, "failureKind": "none", "now": 0.0, "healthInterval": 30.0, "jitter": 0.0, "failureThreshold": 3, "extra": 1}),
        json!({"op": "transition", "state": valid_state, "event": "manualStop", "now": 0.0, "switchCountInEvent": 0, "extra": 1}),
        json!({"op": "classifyHealth", "state": valid_state, "failureKind": "endpointFailure", "now": 0.0, "healthInterval": -1.0, "jitter": 0.0, "failureThreshold": 3}),
        json!({"op": "classifyHealth", "state": valid_state, "failureKind": "endpointFailure", "now": 0.0, "healthInterval": 10.0, "jitter": 0.0, "failureThreshold": 0}),
        json!({"op": "scheduleRetry", "state": valid_state, "now": 0.0, "exhaustionMode": "continueSelected", "applyJitter": false, "allowOffline": false}),
        json!({"op": "beginRetry", "state": valid_state, "now": 0.0, "exhaustionMode": "continueSelected"}),
        json!({"op": "transition", "state": valid_state, "event": "manualStop", "now": 0.0}),
    ];

    for key in [
        "epoch",
        "intent",
        "online",
        "sleeping",
        "attempts",
        "failures",
        "exhausted",
        "exhaustions",
        "interrupted",
        "episodeStarted",
        "retryAt",
        "healthAt",
        "status",
    ] {
        let mut partial = valid_state.clone();
        partial.as_object_mut().unwrap().remove(key);
        invalid_payloads.push(trans_req(&partial, "manualStop", None, 0.0, 0));
    }
    let mut state_with_extra = valid_state.clone();
    state_with_extra
        .as_object_mut()
        .unwrap()
        .insert("extra".to_owned(), json!(true));
    invalid_payloads.push(trans_req(&state_with_extra, "manualStop", None, 0.0, 0));

    for payload in invalid_payloads {
        let (status, reply) = call("recoveryLifecycle", payload.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got {reply}"
        );
    }

    let sj = valid_state.to_string();
    for raw in [
        format!(r#"{{"schemaVersion":1,"operation":"recoveryLifecycle","payload":{{"op":"scheduleRetry","state":{sj},"now":1e309,"jitter":0,"exhaustionMode":"continueSelected","applyJitter":false,"allowOffline":false}}}}"#),
        format!(r#"{{"schemaVersion":1,"operation":"recoveryLifecycle","payload":{{"op":"scheduleRetry","state":{sj},"now":0,"jitter":NaN,"exhaustionMode":"continueSelected","applyJitter":true,"allowOffline":false}}}}"#),
        format!(r#"{{"schemaVersion":1,"operation":"recoveryLifecycle","payload":{{"op":"classifyHealth","state":{sj},"failureKind":"none","now":0,"healthInterval":1e309,"jitter":0,"failureThreshold":3}}}}"#),
        format!(r#"{{"schemaVersion":1,"operation":"recoveryLifecycle","payload":{{"op":"transition","state":{sj},"event":"manualStop","now":1e309,"switchCountInEvent":0}}}}"#),
        r#"{"schemaVersion":1,"operation":"recoveryLifecycle","payload":{"op":"transition","state":{"epoch":1,"intent":true,"online":true,"sleeping":false,"attempts":0,"failures":0,"exhausted":false,"exhaustions":0,"interrupted":false,"episodeStarted":1e309,"retryAt":null,"healthAt":null,"status":"healthy"},"event":"manualStop","now":0,"switchCountInEvent":0}}"#.to_owned(),
    ] {
        let (status, reply) = ffi_json(raw.as_bytes());
        assert!(reply.is_some(), "no response for raw {raw}");
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "expected INVALID_ARGUMENT for raw {raw}");
    }
}
