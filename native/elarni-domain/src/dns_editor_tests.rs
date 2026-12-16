//! End-to-end FFI contract tests for `dnsDraft` and `dnsCompose`: replays all 51 cases of
//! `tests/fixtures/dns_editor.json`, checks Custom DNS & FFI error boundaries, and pins the
//! golden FFI replay fixture `tests/fixtures/dns_domain_ops.json`.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Value, json};

use crate::compiler::{CUSTOM_DNS_FIELDS, validate_custom_dns};
use crate::dns_editor::ISSUE_CODES;
use crate::dns_lookups_tests::compile_editor_dns;
use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_UNSUPPORTED_VERSION,
    ElarniBuffer, elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::routing::MAX_ROUTING_TARGETS;
use crate::routing_explain_tests::Handle;

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn vec_mut(v: &mut Value) -> &mut Vec<Value> {
    v.as_array_mut().unwrap()
}

fn issue_codes(reply: &Value) -> HashSet<&str> {
    let mut out = HashSet::new();
    if let Some(a) = reply.get("issues").and_then(Value::as_array) {
        out.extend(a.iter().filter_map(|i| i["code"].as_str()));
    }
    out
}

struct Driver<'a> {
    h: &'a Handle,
    mode: &'a str,
    orig: Value,
    draft: Value,
    sources: Option<Value>,
    saved_sources: Option<Value>,
    next_id: usize,
}

impl<'a> Driver<'a> {
    fn load(&mut self, profile: &Value, keep_imported: bool) {
        let (st, mut next) = self.h.call("dnsDraft", json!({"profile": profile}));
        assert_eq!((st, &next["schemaVersion"]), (ELARNI_STATUS_OK, &json!(1)));
        if keep_imported {
            for k in ["hosts", "importedHosts"] {
                next[k] = self.draft[k].clone();
            }
        } else {
            self.next_id = next["rows"].as_array().unwrap().len();
        }
        self.draft = next;
    }

    fn compose(&self, custom_dns: bool) -> Value {
        let mut obj = self.draft.as_object().unwrap().clone();
        obj.remove("schemaVersion");
        obj.remove("placedRows");
        if self.mode != "editor" {
            for k in ["hosts", "importedHosts", "fakeDns"] {
                obj.remove(k);
            }
        } else if let Some(list) = &self.sources {
            let mut ids = Vec::new();
            for s in list.as_array().unwrap() {
                if s["destination"] == "dns" && s["id"].is_string() {
                    ids.push(s["id"].clone());
                }
            }
            obj.insert("managedListIds".into(), Value::Array(ids));
        }
        obj.insert("original".into(), self.orig.clone());
        obj.insert("customDns".into(), json!(custom_dns));
        let (st, reply) = self.h.call("dnsCompose", Value::Object(obj));
        assert_eq!((st, &reply["schemaVersion"]), (ELARNI_STATUS_OK, &json!(1)));
        reply
    }

    fn patched(&self, reply: &Value) -> Value {
        let mut out = self.orig.as_object().unwrap().clone();
        for k in reply["remove"].as_array().unwrap() {
            out.remove(k.as_str().unwrap());
        }
        out.extend(reply["set"].as_object().unwrap().clone());
        if let Some(src) = &self.sources {
            out.insert("ManagedSources".into(), src.clone());
        }
        Value::Object(out)
    }

    fn apply(&mut self, e: &Value) {
        let op = e["op"].as_str().unwrap();
        let bake = matches!(op, "addRow" | "setScope" | "setSites" | "moveList")
            || (self.mode == "editor" && matches!(op, "removeRow" | "moveRow"));
        if bake {
            self.draft["rows"] = self.compose(false)["placedRows"].clone();
        }
        let at = |k| e[k].as_u64().unwrap() as usize;
        match op {
            "addRow" => {
                let d = e.get("domains").cloned().unwrap_or(Value::Null);
                if !d.is_null() {
                    self.draft["domesticDomainsAbsent"] = json!(false);
                }
                let s = |k| e[k].as_str().unwrap_or("");
                let id = format!("r{}", self.next_id);
                let row = json!({"id": id, "type": e["type"], "url": s("url"), "ip": s("ip"), "domains": d, "lists": []});
                vec_mut(&mut self.draft["rows"]).push(row);
                self.next_id += 1;
            }
            "removeRow" => {
                vec_mut(&mut self.draft["rows"]).remove(at("index"));
            }
            "moveRow" => {
                let (i, step) = (at("index"), e["step"].as_i64().unwrap() as isize);
                let rows = vec_mut(&mut self.draft["rows"]);
                let row = rows.remove(i);
                rows.insert((i as isize + step) as usize, row);
            }
            "setRow" => {
                let row = &mut self.draft["rows"][at("index")];
                for k in ["type", "url", "ip"] {
                    if let Some(v) = e.get(k) {
                        row[k] = v.clone();
                    }
                }
            }
            "setScope" => {
                let row = &mut self.draft["rows"][at("index")];
                if e["scoped"] != true {
                    (row["domains"], row["lists"]) = (Value::Null, json!([]));
                } else if row["domains"].is_null() {
                    row["domains"] = json!([]);
                }
                self.draft["domesticDomainsAbsent"] = json!(false);
            }
            "setSites" => self.draft["rows"][at("index")]["domains"] = e["domains"].clone(),
            "moveList" => {
                let id = e["id"].as_str().unwrap();
                let rows = vec_mut(&mut self.draft["rows"]);
                for r in rows.iter_mut() {
                    vec_mut(&mut r["lists"]).retain(|v| v.as_str() != Some(id));
                }
                vec_mut(&mut rows[at("to")]["lists"]).push(json!(id));
            }
            "setSystem" => self.draft["system"] = e["names"].clone(),
            "setSources" => self.sources = Some(e["sources"].clone()),
            "addDnsSource" => {
                let src = self.sources.as_ref().or(self.orig.get("ManagedSources"));
                let mut list = src.and_then(Value::as_array).cloned().unwrap_or_default();
                let s = json!({"id": e["id"], "url": e["url"], "destination": "dns", "matchMode": "subdomains"});
                list.push(s);
                self.sources = Some(Value::Array(list));
            }
            "setHosts" => {
                let hs = e["hosts"].as_array().unwrap().iter();
                let mapped = hs.map(|p| json!({"host": p[0], "address": p[1]})).collect();
                self.draft["hosts"] = Value::Array(mapped);
            }
            "checkpoint" | "reload" => {
                let r = self.compose(false);
                if op == "checkpoint" {
                    assert_eq!(r["ok"], true);
                }
                if r["ok"] == true {
                    let next = self.patched(&r);
                    if op == "checkpoint" {
                        self.saved_sources = next.get("ManagedSources").cloned();
                        (self.orig, self.sources) = (next.clone(), None);
                    }
                    self.load(&next, op == "reload");
                }
            }
            "undoRemovedSource" => self.sources = self.saved_sources.clone(),
            other => panic!("unsupported op {other}"),
        }
    }
}

fn has_key(v: &Value, target: &str) -> bool {
    match v {
        Value::Object(m) => m.contains_key(target) || m.values().any(|x| has_key(x, target)),
        Value::Array(a) => a.iter().any(|x| has_key(x, target)),
        _ => false,
    }
}

fn expected_issue(name: &str, outcome: &Value) -> Option<&'static str> {
    match name {
        "helper-unknown-version-v2" | "editor-unknown-version-v2" => Some("unsupportedDnsLookups"),
        "helper-implicit-lists-remove-owner" => Some("missingListOwner"),
        "editor-reject-non-ip-host-address" => Some("invalidHostAddress"),
        "editor-reject-non-https-doh-url" => Some("invalidResolverUrl"),
        _ if outcome["ok"] == true => None,
        _ => Some(match outcome["issue"].as_str().unwrap() {
            "noGeneral" => "noGeneralResolver",
            "emptySystem" => "emptySystemNames",
            "invalidSystemName" => "invalidSystemName",
            "duplicateSystemName" => "duplicateSystemName",
            "blankDohUrl" => "invalidResolverUrl",
            "blankDouIp" => "invalidResolverIp",
            "invalidHost" => "invalidHostName",
            "duplicateHost" => "duplicateHostName",
            "emptyHostAddress" => "invalidHostAddress",
            other => panic!("unexpected {other}"),
        }),
    }
}

#[test]
fn all_51_dns_editor_fixture_cases_replay_through_ffi_and_compile() {
    let raw = std::fs::read_to_string(fixture_path("dns_editor.json")).unwrap();
    let fixture: Value = serde_json::from_str(&raw).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 51);
    let h = Handle::new();
    let dart_saved = "editor-implicit-lists-reorder-to-first helper-implicit-lists-direct-reorder editor-reassign-only-list-to-third-row editor-hosts-omitted-vs-empty-map editor-undo-keeps-list-owner-and-explicit-empty-scope";

    for case in cases {
        let (name, initial) = (case["name"].as_str().unwrap(), case["initial"].clone());
        let raw_lists = case.get("managedLists").cloned().unwrap_or(json!({}));
        let lists: BTreeMap<String, Vec<String>> = serde_json::from_value(raw_lists).unwrap();
        let mut drv = Driver {
            h: &h,
            mode: case["mode"].as_str().unwrap(),
            orig: initial.clone(),
            draft: Value::Null,
            sources: None,
            saved_sources: None,
            next_id: 0,
        };
        drv.load(&initial, false);
        for edit in case["edits"].as_array().unwrap() {
            drv.apply(edit);
        }
        let reply = drv.compose(false);

        assert!(!has_key(&reply["set"], "id"), "{name}: id leaked");
        let set = reply["set"].as_object().unwrap();
        assert!(set.keys().all(|k| CUSTOM_DNS_FIELDS.contains(&k.as_str())));
        let dart = &case["divergences"]["dart"];
        let dart_div = name == "helper-implicit-lists-direct-reorder";
        let src = if dart_div { dart } else { case };
        if let Some(exp) = src.get("expectedDraft") {
            let mut stripped = reply["placedRows"].clone();
            for r in stripped.as_array_mut().unwrap() {
                r.as_object_mut().unwrap().remove("id");
            }
            assert_eq!(stripped, exp["rows"], "{name}: placedRows");
            assert_eq!(drv.draft["system"], exp["system"], "{name}");
            let k = "domesticDomainsAbsent";
            assert_eq!(drv.draft[k], exp[k], "{name}");
        }

        if let Some(code) = expected_issue(name, &case["outcome"]) {
            assert_eq!(reply["ok"], false, "{name}");
            assert_eq!(reply["set"], json!({}), "{name}");
            assert_eq!(reply["remove"], json!([]), "{name}");
            assert!(
                issue_codes(&reply).contains(code),
                "{name}: {code} not in {reply}"
            );
            assert_eq!(drv.orig, initial, "{name}");
            continue;
        }

        assert_eq!(reply["ok"], true, "{name}: {reply}");
        assert_eq!(reply["issues"], json!([]), "{name}");
        let composed = drv.patched(&reply);
        let use_dart = dart_saved.split_whitespace().any(|n| n == name);
        let exp_saved = &(if use_dart { dart } else { case })["outcome"]["saved"];
        assert_eq!(&composed, exp_saved, "{name}: saved");

        let compiled = compile_editor_dns(&composed, &lists).expect(name);
        assert_eq!(&compiled, &src["compiledDns"], "{name}: compiledDns");
        if case.get("unchangedLegacy") == Some(&json!(true)) {
            let base = compile_editor_dns(&initial, &lists).expect(name);
            assert_eq!(base, compiled, "{name}");
        }
        if case.get("projectCustomDns") == Some(&json!(true)) {
            let custom = drv.compose(true);
            assert_eq!(custom["ok"], true, "{name}");
            assert_eq!(custom["set"], case["expectedCustomDns"], "{name}");
            validate_custom_dns(&custom["set"]).expect(name);
        }
    }
}

#[test]
fn ffi_error_boundaries_and_extra_validation_cases() {
    let handle = Handle::new();
    let check_raw = |body: &str, want| {
        let (h, mut out) = (elarni_handle_new(), ElarniBuffer::default());
        let st = unsafe {
            let s = elarni_request(h, body.as_ptr(), body.len(), &mut out);
            elarni_buffer_free(out);
            elarni_handle_free(h);
            s
        };
        assert_eq!(st, want);
    };
    let v2 = r#"{"schemaVersion":2,"operation":"dnsDraft","payload":{"profile":{}}}"#;
    let unk = r#"{"schemaVersion":1,"operation":"dnsDraft","payload":{"profile":{}},"x":1}"#;
    check_raw(v2, ELARNI_STATUS_UNSUPPORTED_VERSION);
    check_raw(unk, ELARNI_STATUS_INVALID_ARGUMENT);
    check_raw("{bad", ELARNI_STATUS_INVALID_ARGUMENT);
    let err = |op, p| assert_eq!(handle.call(op, p).0, ELARNI_STATUS_INVALID_ARGUMENT);
    err("dnsDraft", json!({"profile": []}));
    err("dnsDraft", json!({"profile": {}, "extra": true}));
    err("dnsCompose", json!({"original": "bad", "rows": []}));
    err("dnsCompose", json!({"original": {}}));
    let bad = json!({"original": {}, "rows": [{"type": "DoU", "ip": "1.1.1.1", "pending": "x"}]});
    err("dnsCompose", bad);
    // Reject serde positional-array struct deserialization at every object boundary.
    err("dnsDraft", json!([{}]));
    err(
        "dnsCompose",
        json!([{}, [{"type": "DoU", "ip": "1.1.1.1"}]]),
    );
    err(
        "dnsCompose",
        json!({"original": {}, "rows": [["r0", "DoU", "", "192.0.2.1"]]}),
    );
    err(
        "dnsCompose",
        json!({"original": {}, "rows": [{"type": "DoU", "ip": "1.1.1.1"}], "hosts": [["a.lan", "192.0.2.1"]]}),
    );

    let hosts: Vec<Value> = (0..4097)
        .map(|i| json!({"host": format!("h{i}.lan"), "address": "192.0.2.1"}))
        .collect();
    let req = json!({"original": {}, "rows": [{"type": "DoU", "ip": "1.1.1.1"}], "hosts": hosts});
    let (st, r) = handle.call("dnsCompose", req);
    assert_eq!(st, ELARNI_STATUS_OK);
    assert_eq!(r["issues"][0]["code"], "tooManyHosts");

    let p: Value = serde_json::from_str(r#"{"original":{"DnsHosts":{"full:*.lan":"192.0.2.1","a..lan.":"192.0.2.2"}},"rows":[{"type":"DoH","url":"https://dns.example/dns-query#frag","ip":"bad"}],"hosts":[{"host":"*.lan","address":"192.0.2.0/24"},{"host":"full:*.lan","address":"192.0.2.1"},{"host":"a..lan.","address":"192.0.2.2"}]}"#).unwrap();
    let (st, r) = handle.call("dnsCompose", p);
    assert_eq!(st, ELARNI_STATUS_OK);
    let got = issue_codes(&r);
    let want =
        "invalidResolverUrl invalidResolverIp invalidHostAddress duplicateHostName invalidHostName";
    for c in want.split_whitespace() {
        assert!(got.contains(c), "missing {c} in {got:?}");
    }
}

#[test]
fn compiler_invariants_reject_invalid_and_accept_boundaries() {
    let h = Handle::new();
    let reject = |req: Value, code: &str| {
        let (st, r) = h.call("dnsCompose", req);
        assert_eq!(st, ELARNI_STATUS_OK);
        assert_eq!(
            (&r["ok"], &r["set"], &r["remove"]),
            (&json!(false), &json!({}), &json!([]))
        );
        assert!(issue_codes(&r).contains(code), "missing {code} in {r}");
        r
    };
    let accept_all = |req: Value| {
        let orig = req["original"].as_object().unwrap().clone();
        let (st, r) = h.call("dnsCompose", req.clone());
        assert_eq!(
            (st, &r["ok"], &r["issues"]),
            (ELARNI_STATUS_OK, &json!(true), &json!([]))
        );
        let mut patched = orig;
        for k in r["remove"].as_array().unwrap() {
            patched.remove(k.as_str().unwrap());
        }
        patched.extend(r["set"].as_object().unwrap().clone());
        let content = serde_json::to_string(&Value::Object(patched)).unwrap();
        let (dst, dr) = h.call(
            "decodeRouting",
            json!({"content": content, "keepSystemDns": true}),
        );
        assert_eq!(dst, ELARNI_STATUS_OK, "decodeRouting rejected: {dr}");

        let mut custom_req = req;
        custom_req["customDns"] = json!(true);
        let (cst, cr) = h.call("dnsCompose", custom_req);
        assert_eq!(
            (cst, &cr["ok"], &cr["issues"]),
            (ELARNI_STATUS_OK, &json!(true), &json!([]))
        );
        let (vst, vr) = h.call("customDns", json!({"customDns": cr["set"]}));
        assert_eq!(vst, ELARNI_STATUS_OK, "customDns rejected: {vr}");
    };
    let make_domains = |prefix: &str, count: usize| -> Vec<String> {
        (0..count).map(|i| format!("{prefix}{i}.x")).collect()
    };
    let wildcard = |total: usize| -> String {
        let host = format!(
            "*.{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(total - 194)
        );
        assert_eq!(host.len(), total);
        host
    };

    // 1. DoH bootstrap conflicting with fixed DnsHosts (explicit and inherited) vs matching IP.
    let r = reject(
        json!({
            "original": {},
            "rows": [{"type": "DoH", "url": "https://dns.example/dns-query", "ip": "192.0.2.2"}],
            "hosts": [{"host": "dns.example", "address": "192.0.2.1"}]
        }),
        "conflictingBootstrapHost",
    );
    assert_eq!(r["issues"][0]["rowIndex"], 0);
    assert_eq!(r["issues"][0]["value"], "dns.example");
    reject(
        json!({
            "original": {"DnsHosts": {"dns.example": "192.0.2.1"}},
            "rows": [{"type": "DoH", "url": "https://dns.example/dns-query", "ip": "192.0.2.2"}]
        }),
        "conflictingBootstrapHost",
    );
    accept_all(json!({
        "original": {},
        "rows": [{"type": "DoH", "url": "https://dns.example/dns-query", "ip": "192.0.2.1"}],
        "hosts": [{"host": "DNS.EXAMPLE.", "address": "192.0.2.1"}]
    }));

    // 2. Two DoH resolvers sharing a hostname with different vs matching bootstrap IPs.
    let r = reject(
        json!({
            "original": {},
            "rows": [
                {"type": "DoH", "url": "https://dns.example/a", "ip": "192.0.2.1"},
                {"type": "DoH", "url": "https://DNS.EXAMPLE/b", "ip": "192.0.2.2"}
            ]
        }),
        "conflictingBootstrapHost",
    );
    assert_eq!(r["issues"][0]["rowIndex"], 1);
    assert_eq!(r["issues"][0]["value"], "dns.example");
    accept_all(json!({
        "original": {},
        "rows": [
            {"type": "DoH", "url": "https://dns.example/a", "ip": "192.0.2.1"},
            {"type": "DoH", "url": "https://DNS.EXAMPLE/b", "ip": "192.0.2.1"}
        ]
    }));

    // 3. Aggregate resolver domains across scoped resolvers exceeding vs matching MAX_ROUTING_TARGETS.
    // Generated in Rust rather than committed verbatim in `dns_domain_ops.json` (>1 MiB payload).
    let half = MAX_ROUTING_TARGETS / 2;
    reject(
        json!({
            "original": {},
            "rows": [
                {"type": "DoU", "ip": "1.1.1.1"},
                {"type": "DoU", "ip": "8.8.8.8", "domains": make_domains("a", half)},
                {"type": "DoU", "ip": "9.9.9.9", "domains": make_domains("b", half + 1)}
            ]
        }),
        "tooManyDnsTargets",
    );
    accept_all(json!({
        "original": {},
        "rows": [
            {"type": "DoU", "ip": "1.1.1.1"},
            {"type": "DoU", "ip": "8.8.8.8", "domains": make_domains("a", half)},
            {"type": "DoU", "ip": "9.9.9.9", "domains": make_domains("b", half)}
        ]
    }));

    // 4. Combined resolver domains + System DNS names exceeding vs matching MAX_ROUTING_TARGETS.
    reject(
        json!({
            "original": {},
            "rows": [
                {"type": "DoU", "ip": "1.1.1.1"},
                {"type": "DoU", "ip": "8.8.8.8", "domains": make_domains("c", MAX_ROUTING_TARGETS)}
            ],
            "system": ["s.lan"]
        }),
        "tooManyDnsTargets",
    );
    accept_all(json!({
        "original": {},
        "rows": [
            {"type": "DoU", "ip": "1.1.1.1"},
            {"type": "DoU", "ip": "8.8.8.8", "domains": make_domains("c", MAX_ROUTING_TARGETS - 1)}
        ],
        "system": ["s.lan"]
    }));
    // Canonicalized duplicate IDN/punycode pairs at MAX_ROUTING_TARGETS raw domains + 1 System DNS name.
    let mut canonical_boundary = make_domains("d", MAX_ROUTING_TARGETS - 2);
    canonical_boundary.push("b\u{fc}cher.example".to_owned());
    canonical_boundary.push("xn--bcher-kva.example".to_owned());
    accept_all(json!({
        "original": {},
        "rows": [
            {"type": "DoU", "ip": "1.1.1.1"},
            {"type": "DoU", "ip": "8.8.8.8", "domains": canonical_boundary}
        ],
        "system": ["s.lan"]
    }));

    // 5. Wildcard fixed host >253-byte canonical key (fresh & imported) vs 253-byte boundary.
    let too_long = wildcard(254);
    reject(
        json!({
            "original": {},
            "rows": [{"type": "DoU", "ip": "1.1.1.1"}],
            "hosts": [{"host": &too_long, "address": "192.0.2.1"}]
        }),
        "invalidHostName",
    );
    reject(
        json!({
            "original": {"DnsHosts": {&too_long: "192.0.2.1"}},
            "rows": [{"type": "DoU", "ip": "1.1.1.1"}],
            "hosts": [{"host": &too_long, "address": "192.0.2.1"}]
        }),
        "invalidHostName",
    );
    accept_all(json!({
        "original": {},
        "rows": [{"type": "DoU", "ip": "1.1.1.1"}],
        "hosts": [{"host": wildcard(253), "address": "192.0.2.1"}]
    }));
}

#[test]
fn dns_draft_preserves_raw_rows_for_restore_and_custom_dns() {
    let h = Handle::new();
    let profile = json!({
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "8.8.8.8", "Domains": ["domain:a.example"]},
                {"Type": "DoU", "IP": "9.9.9.9", "Domains": ["domain:b.example"], "Lists": ["corp"]}
            ]
        },
        "ManagedSources": [
            {"id": "corp", "url": "https://lists.example/corp.txt", "destination": "dns", "matchMode": "subdomains"}
        ]
    });

    // Removing managed lists leaves stored ownership intact on `rows` while settling `placedRows`.
    let (st, draft) = h.call(
        "dnsDraft",
        json!({"profile": &profile, "managedListIds": []}),
    );
    assert_eq!(st, ELARNI_STATUS_OK);
    assert_eq!(draft["rows"][2]["lists"], json!(["corp"]));
    assert_eq!(draft["placedRows"][2]["lists"], json!([]));

    // Restoring `corp` and composing `rows` keeps ownership on r2 instead of moving it to r1.
    let (st, composed) = h.call(
        "dnsCompose",
        json!({"original": &profile, "rows": draft["rows"], "managedListIds": ["corp"]}),
    );
    assert_eq!((st, &composed["ok"]), (ELARNI_STATUS_OK, &json!(true)));
    assert_eq!(composed["placedRows"][1]["lists"], json!([]));
    assert_eq!(composed["placedRows"][2]["lists"], json!(["corp"]));
    assert_eq!(
        composed["set"]["DnsLookups"]["Resolvers"][2]["Lists"],
        json!(["corp"])
    );

    // Raw stored lists survive `dnsDraft` so Custom DNS validation still reports `customDnsListsForbidden`.
    let stored_only = json!({
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "8.8.8.8", "Domains": [], "Lists": ["corp"]}
            ]
        }
    });
    let (st, draft) = h.call(
        "dnsDraft",
        json!({"profile": &stored_only, "managedListIds": []}),
    );
    assert_eq!(st, ELARNI_STATUS_OK);
    assert_eq!(draft["rows"][1]["lists"], json!(["corp"]));
    let (st, custom) = h.call(
        "dnsCompose",
        json!({"original": &stored_only, "rows": draft["rows"], "managedListIds": [], "customDns": true}),
    );
    assert_eq!((st, &custom["ok"]), (ELARNI_STATUS_OK, &json!(false)));
    assert_eq!(
        (&custom["set"], &custom["remove"]),
        (&json!({}), &json!([]))
    );
    assert!(issue_codes(&custom).contains("customDnsListsForbidden"));
}

#[test]
fn dns_domain_ops_fixture_matches_the_library() {
    let path = fixture_path("dns_domain_ops.json");
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let handle = Handle::new();
    let (mut seen, mut ops, mut codes, mut lines) =
        (HashSet::new(), HashSet::new(), HashSet::new(), Vec::new());
    for case in committed["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let op = case["operation"].as_str().unwrap();
        assert!(seen.insert(name.to_owned()), "duplicate case: {name}");
        ops.insert(op.to_owned());
        let (st, actual) = handle.call(op, case["payload"].clone());
        assert_eq!(st, ELARNI_STATUS_OK, "{name}: {actual}");
        codes.extend(issue_codes(&actual).into_iter().map(str::to_owned));
        let rec =
            json!({"name": name, "operation": op, "payload": case["payload"], "response": actual});
        lines.push(format!("  {}", serde_json::to_string(&rec).unwrap()));
    }
    assert!(ops.contains("dnsDraft") && ops.contains("dnsCompose"));
    // `tooManyDnsTargets` requires >100,000 targets (>1 MiB JSON), so it is generated and pinned
    // in `compiler_invariants_reject_invalid_and_accept_boundaries` instead of committed verbatim
    // in `dns_domain_ops.json`. Every other code emitted by `dns_editor` must appear here.
    const RUST_ONLY_CODE: &str = "tooManyDnsTargets";
    for &req in ISSUE_CODES {
        if req != RUST_ONLY_CODE {
            assert!(codes.contains(req), "fixture missing issue {req}");
        }
    }
    for got in &codes {
        assert!(
            ISSUE_CODES.contains(&got.as_str()),
            "fixture has unlisted issue {got}"
        );
    }
    let about = json!(committed["about"]);
    let body = lines.join(",\n");
    let expected = format!("{{\n \"about\": {about},\n \"cases\": [\n{body}\n ]\n}}\n");
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &expected).unwrap();
    }
    let latest = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(latest, expected);
}

fn verify_replay_fixture(file_name: &str) {
    let path = fixture_path(file_name);
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let handle = Handle::new();
    let (mut seen, mut ops, mut lines) = (HashSet::new(), HashSet::new(), Vec::new());
    for case in committed["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let op = case["operation"].as_str().unwrap();
        assert!(seen.insert(name.to_owned()), "duplicate case: {name}");
        assert!(
            matches!(op, "dnsDraft" | "dnsCompose"),
            "unexpected op: {op}"
        );
        ops.insert(op.to_owned());
        let (st, actual) = handle.call(op, case["payload"].clone());
        assert_eq!(st, ELARNI_STATUS_OK, "{name}: {actual}");
        let rec =
            json!({"name": name, "operation": op, "payload": case["payload"], "response": actual});
        lines.push(format!("  {}", serde_json::to_string(&rec).unwrap()));
    }
    assert!(ops.contains("dnsDraft") && ops.contains("dnsCompose"));
    let about = json!(committed["about"]);
    let body = lines.join(",\n");
    let expected = format!("{{\n \"about\": {about},\n \"cases\": [\n{body}\n ]\n}}\n");
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &expected).unwrap();
    }
    let latest = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(latest, expected);
}

#[test]
fn dns_flutter_replay_fixture_matches_the_library() {
    verify_replay_fixture("dns_flutter_replay.json");
}

#[test]
fn dns_android_replay_fixture_matches_the_library() {
    verify_replay_fixture("dns_android_replay.json");
}

#[test]
fn preview_patch_and_deduplicate_system_opt_in_extensions() {
    let h = Handle::new();
    let call = |req| {
        let (st, r) = h.call("dnsCompose", req);
        assert_eq!(st, ELARNI_STATUS_OK);
        r
    };
    let one = json!([{"id": "r0", "type": "DoU", "ip": "1.1.1.1"}]);

    // 1. previewPatch on ok == true omits previewSet / previewRemove.
    let r = call(json!({"original": {}, "rows": one, "previewPatch": true}));
    assert_eq!(r["ok"], true);
    assert!(
        r.get("previewSet").is_none()
            && r.get("previewRemove").is_none()
            && r.get("normalizedSystem").is_none()
    );

    // 2. previewPatch on !ok keeps set/remove strictly empty and emits previewSet/previewRemove.
    let r = call(json!({
        "original": {"RemoteDNSType": "DoU", "RemoteDns": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "FakeDns": "false"},
        "rows": [{"id": "r0", "type": "DoU", "ip": "1.1.1.1"}, {"id": "r1", "type": "DoU", "ip": "8.8.8.8"}, {"id": "r2", "type": "DoU", "ip": ""}],
        "hosts": [{"host": " a.lan ", "address": " 192.0.2.1 "}],
        "fakeDns": true,
        "previewPatch": true
    }));
    assert_eq!(
        (&r["ok"], &r["set"], &r["remove"]),
        (&json!(false), &json!({}), &json!([]))
    );
    assert!(issue_codes(&r).contains("invalidResolverIp"));
    assert_eq!(r["previewSet"]["DnsHosts"], json!({"a.lan": "192.0.2.1"}));
    assert_eq!(r["previewSet"]["FakeDNS"], json!("true"));
    assert_eq!(
        r["previewSet"]["DnsLookups"]["Resolvers"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let prem = r["previewRemove"].as_array().unwrap();
    assert!(prem.iter().any(|k| k == "RemoteDns") && prem.iter().any(|k| k == "FakeDns"));

    // 3. previewPatch on unsupported v2 or empty resolvers omits previewSet / previewRemove.
    for req in [
        json!({"original": {"DnsLookups": {"Version": 2, "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1"}]}}, "rows": one, "unsupported": true, "previewPatch": true}),
        json!({"original": {}, "rows": [], "previewPatch": true}),
    ] {
        let r = call(req);
        assert_eq!(
            (&r["ok"], &r["set"], &r["remove"]),
            (&json!(false), &json!({}), &json!([]))
        );
        assert!(r.get("previewSet").is_none() && r.get("previewRemove").is_none());
    }

    // 4. deduplicateSystem: false (default) reports duplicateSystemName and omits normalizedSystem.
    let r =
        call(json!({"original": {}, "rows": one, "system": ["*.internal.lan", "*.Internal.LAN."]}));
    assert_eq!(r["ok"], false);
    assert!(issue_codes(&r).contains("duplicateSystemName") && r.get("normalizedSystem").is_none());

    // 5. deduplicateSystem: true keeps first spelling and writes deduplicated SystemDomains.
    let r = call(json!({
        "original": {}, "rows": one, "deduplicateSystem": true,
        "system": ["*.internal.lan", "nas.home.arpa", "*.Internal.LAN.", "_srv.example", "пример.рф", "ПРИМЕР.РФ."]
    }));
    let want = json!([
        "*.internal.lan",
        "nas.home.arpa",
        "_srv.example",
        "пример.рф"
    ]);
    assert_eq!(
        (&r["ok"], &r["issues"], &r["normalizedSystem"]),
        (&json!(true), &json!([]), &want)
    );
    assert_eq!(r["set"]["DnsLookups"]["SystemDomains"], want);

    // 6. deduplicateSystem: true rejects invalid names with value and empty list with emptySystemNames.
    let r = call(json!({
        "original": {}, "rows": one, "deduplicateSystem": true,
        "system": ["one.lan", "a.*.lan", "two.lan", "tab\tname", "123.456", "bad!.lan", "a/b", "host:53", "a b.lan", "::1", "2001:db8::1"]
    }));
    assert_eq!(
        (&r["ok"], &r["set"], &r["remove"]),
        (&json!(false), &json!({}), &json!([]))
    );
    assert_eq!(
        r["issues"][0],
        json!({"code": "invalidSystemName", "rowIndex": 1, "value": "a.*.lan"})
    );
    assert_eq!(r["normalizedSystem"], json!(["one.lan", "two.lan"]));
    let r = call(json!({"original": {}, "rows": one, "system": [], "deduplicateSystem": false}));
    assert!(
        issue_codes(&r).contains("emptySystemNames")
            && ISSUE_CODES.contains(&"emptySystemNames")
            && r.get("normalizedSystem").is_none()
    );
    let r = call(json!({"original": {}, "rows": one, "system": [], "deduplicateSystem": true}));
    assert!(issue_codes(&r).contains("emptySystemNames") && r["normalizedSystem"] == json!([]));

    // 7. deduplicateSystem: true enforces MAX_SYSTEM_DNS_NAMES post-dedup and still emits normalizedSystem on !ok rows.
    let mut at_limit: Vec<String> = (0..1024).map(|i| format!("s{i}.lan")).collect();
    at_limit.push("S0.LAN.".to_owned());
    let r = call(
        json!({"original": {}, "rows": [{"id": "r0", "type": "DoU", "ip": ""}], "system": at_limit, "deduplicateSystem": true}),
    );
    let codes = issue_codes(&r);
    assert!(
        codes.contains("invalidResolverIp")
            && !codes.contains("tooManySystemNames")
            && !codes.contains("duplicateSystemName")
    );
    assert_eq!(r["normalizedSystem"].as_array().unwrap().len(), 1024);

    let over_limit: Vec<String> = (0..1025).map(|i| format!("s{i}.lan")).collect();
    let r =
        call(json!({"original": {}, "rows": one, "system": over_limit, "deduplicateSystem": true}));
    assert_eq!(r["ok"], false);
    assert!(issue_codes(&r).contains("tooManySystemNames"));

    // 8. deduplicateSystem: true with unsupported: true emits normalizedSystem while keeping patches empty.
    let unsup_orig =
        json!({"DnsLookups": {"Version": 2, "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1"}]}});
    for (system, want_norm, extra_code) in [
        (
            json!(["*.internal.lan", "*.Internal.LAN."]),
            json!(["*.internal.lan"]),
            None,
        ),
        (
            json!(["one.lan", "a.*.lan", "ONE.LAN."]),
            json!(["one.lan"]),
            Some("invalidSystemName"),
        ),
        (json!([]), json!([]), Some("emptySystemNames")),
    ] {
        let r = call(json!({
            "original": unsup_orig, "rows": one, "unsupported": true,
            "previewPatch": true, "deduplicateSystem": true, "system": system,
        }));
        assert_eq!(
            (&r["ok"], &r["set"], &r["remove"], &r["normalizedSystem"]),
            (&json!(false), &json!({}), &json!([]), &want_norm)
        );
        assert!(r.get("previewSet").is_none() && r.get("previewRemove").is_none());
        let c = issue_codes(&r);
        assert!(c.contains("unsupportedDnsLookups"));
        assert!(extra_code.map_or(c.len() == 1, |code| c.contains(code)));
    }
}
