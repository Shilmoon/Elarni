//! Mutation fuzzing of the provider-facing parsers that `cargo test` runs on stable:
//! cargo-fuzz needs a nightly toolchain that CI does not carry. Each target mutates the
//! fixtures of this crate's tests and keeps the mutants it accepts, so later rounds go
//! deeper. `ELARNI_FUZZ_ITERATIONS=200000 cargo test -p elarni-domain fuzz_ -- --nocapture`
//! runs longer and then also fails an input slower than a second; `ELARNI_FUZZ_SEED`
//! picks another sequence. A failure prints the input that caused it.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::compiler::{compile_xray_config, compile_xray_outbound_config_with_options};
use crate::model::{
    CompileRequest, PacketBackend, RouteModel, RuntimeOptions, SecretMaterial, SecretRef,
};
use crate::parser::parse_hy2_uri;
use crate::profile::{compile_profile, prepare_config, profile_endpoints};
use crate::routing::{ManagedMatchMode, decode_routing, parse_managed_domains};

const SOURCES: &[&str] = &[
    include_str!("tests.rs"),
    include_str!("profile_tests.rs"),
    include_str!("vless_tests.rs"),
    include_str!("router_fixtures.rs"),
];
const GO_FIXTURE: &str =
    include_str!("../../../Vendor/libXray/share/testdata/compiled_routing.json");

const TOKENS: &[&str] = &[
    "%",
    "%25",
    "%ff",
    "%00",
    "%2C",
    ":",
    "@",
    ",",
    "-",
    "[",
    "]",
    "[::1]",
    "?",
    "&",
    "=",
    "#",
    "/",
    "0",
    "1",
    "5",
    "3600",
    "65535",
    "65536",
    "4294967296",
    "-1",
    "+1",
    "é",
    "\u{202e}",
    " ",
    "\n",
    "\"",
    "\\",
    "{",
    "}",
    "null",
    "hy2://",
    "hysteria2://",
    "auth=",
    "port=",
    "ports=",
    "mportHopInt=",
    "hop-interval=",
    "obfs=salamander",
    "obfs-password=",
    "insecure=1",
    "security=",
    "alpn=",
    "sni=",
    "fp=",
    "up=",
    "down=",
    "full:",
    "domain:",
    "regexp:",
    "geosite:",
    "geoip:",
    "happ://routing/add/",
    "incy://routing/onadd/",
    "routing/off",
];

struct Fuzzer {
    state: u64,
    iterations: usize,
    long: bool,
}

impl Fuzzer {
    fn new() -> Self {
        let env = |name| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
        };
        let iterations: Option<u64> = env("ELARNI_FUZZ_ITERATIONS");
        Self {
            state: env("ELARNI_FUZZ_SEED").unwrap_or(0x9E37_79B9_7F4A_7C15) | 1,
            iterations: iterations.unwrap_or(1_000) as usize,
            long: iterations.is_some(),
        }
    }

    fn next(&mut self) -> u64 {
        // xorshift64*: enough spread for choosing mutations, no dependency.
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    /// Checks the seeds, then mutants of the corpus; `check` reports whether it accepted one.
    fn run<T: Clone + Debug>(
        &mut self,
        name: &str,
        seeds: Vec<T>,
        mutate: impl Fn(&mut Self, &T, &[T]) -> T,
        check: impl Fn(&T) -> bool,
    ) {
        assert!(!seeds.is_empty(), "{name}: no seeds");
        let limit = seeds.len() + 4096;
        let mut corpus = seeds.clone();
        for seed in &seeds {
            self.check_one(name, seed, &check);
        }
        let started = Instant::now();
        for _ in 0..self.iterations {
            let parent = &corpus[self.below(corpus.len())];
            let input = mutate(self, parent, &corpus);
            if self.check_one(name, &input, &check) && corpus.len() < limit {
                corpus.push(input);
            }
        }
        let elapsed = started.elapsed();
        eprintln!(
            "{name}: {} seeds, {} mutants in {elapsed:.1?} ({:.0}/s), {} accepted kept",
            seeds.len(),
            self.iterations,
            self.iterations as f64 / elapsed.as_secs_f64().max(1e-9),
            corpus.len() - seeds.len()
        );
    }

    fn check_one<T: Debug>(&self, name: &str, input: &T, check: &impl Fn(&T) -> bool) -> bool {
        let started = Instant::now();
        let accepted = match catch_unwind(AssertUnwindSafe(|| check(input))) {
            Ok(accepted) => accepted,
            Err(panic) => {
                eprintln!("{name} failed on input: {input:?}");
                resume_unwind(panic)
            }
        };
        let elapsed = started.elapsed();
        assert!(
            !self.long || elapsed < Duration::from_secs(1),
            "{name} took {elapsed:?} on input: {input:?}"
        );
        accepted
    }
}

fn mutate_text(fuzzer: &mut Fuzzer, seed: &String, corpus: &[String]) -> String {
    let mut bytes = seed.as_bytes().to_vec();
    for _ in 0..=fuzzer.below(4) {
        let at = fuzzer.below(bytes.len() + 1);
        let span = 1 + fuzzer.below(16);
        match fuzzer.below(6) {
            0 if at < bytes.len() => bytes[at] ^= 1 << fuzzer.below(8),
            1 if at < bytes.len() => drop(bytes.drain(at..(at + span).min(bytes.len()))),
            2 if at < bytes.len() => {
                let copy = bytes[at..(at + span).min(bytes.len())].to_vec();
                bytes.splice(at..at, copy);
            }
            3 if !corpus.is_empty() => {
                let other = corpus[fuzzer.below(corpus.len())].as_bytes();
                let from = fuzzer.below(other.len() + 1);
                let to = (from + span * 4).min(other.len());
                bytes.splice(at..at, other[from..to].iter().copied());
            }
            4 => bytes.insert(at, fuzzer.next() as u8),
            _ => drop(bytes.splice(at..at, TOKENS[fuzzer.below(TOKENS.len())].bytes())),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A random node: each level stops with probability 1/3 or at a leaf.
fn pick<'a>(fuzzer: &mut Fuzzer, mut value: &'a mut Value) -> &'a mut Value {
    loop {
        let children = match &*value {
            Value::Object(map) => map.len(),
            Value::Array(items) => items.len(),
            _ => 0,
        };
        if children == 0 || fuzzer.below(3) == 0 {
            return value;
        }
        let index = fuzzer.below(children);
        value = match value {
            Value::Object(map) => map.values_mut().nth(index).expect("index below length"),
            Value::Array(items) => &mut items[index],
            _ => unreachable!("only containers have children"),
        };
    }
}

/// Replaces, removes, duplicates or adds nodes, taking subtrees and keys from `donors`.
fn mutate_json(fuzzer: &mut Fuzzer, seed: &Value, donors: &[Value], keys: &[String]) -> Value {
    let mut value = seed.clone();
    for _ in 0..=fuzzer.below(3) {
        let mut donor = donors[fuzzer.below(donors.len())].clone();
        let donor = pick(fuzzer, &mut donor).clone();
        let numbers = [
            json!(0),
            json!(-1),
            json!(1),
            json!(443),
            json!(65535),
            json!(65536),
            json!(u64::MAX),
            json!(i64::MIN),
            json!(0.5),
            json!(1e308),
        ];
        let choice = fuzzer.below(10);
        let number = numbers[fuzzer.below(numbers.len())].clone();
        let key = keys[fuzzer.below(keys.len())].clone();
        let node = pick(fuzzer, &mut value);
        match choice {
            0 => *node = Value::Null,
            1 => *node = Value::Bool(fuzzer.below(2) == 0),
            2 => *node = number,
            3 => {
                *node = json!(mutate_text(
                    fuzzer,
                    &node.as_str().unwrap_or("").to_owned(),
                    &[]
                ))
            }
            4 => *node = json!([]),
            5 => *node = json!({}),
            6 => *node = donor,
            7 => match node {
                Value::Object(map) if !map.is_empty() => {
                    let key = map.keys().nth(fuzzer.below(map.len())).cloned();
                    map.remove(&key.expect("index below length"));
                }
                Value::Array(items) if !items.is_empty() => {
                    let index = fuzzer.below(items.len());
                    if fuzzer.below(2) == 0 {
                        items.remove(index);
                    } else {
                        items.insert(index, items[index].clone());
                    }
                }
                _ => *node = donor,
            },
            _ => match node {
                Value::Object(map) => drop(map.insert(key, donor)),
                Value::Array(items) => items.push(donor),
                _ => *node = donor,
            },
        }
    }
    value
}

/// The JSON values written as `json!(...)` in this crate's tests that parse as plain JSON.
fn fixture_values() -> Vec<Value> {
    let mut values = Vec::new();
    for source in SOURCES {
        for (start, _) in source.match_indices("json!(") {
            let text = &source[start + 6..];
            let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
            for (index, c) in text.char_indices() {
                match c {
                    _ if escaped => escaped = false,
                    '\\' if quoted => escaped = true,
                    '"' => quoted = !quoted,
                    '{' | '[' if !quoted => depth += 1,
                    '}' | ']' if !quoted => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if let Ok(value) = serde_json::from_str(&expand_nodes(&text[..=index]))
                            {
                                values.push(value);
                            }
                            break;
                        }
                    }
                    _ if depth == 0 && !c.is_whitespace() => break,
                    _ => {}
                }
            }
        }
    }
    values
}

/// Writes out the `node("tag", "address")` calls that most profile fixtures use.
fn expand_nodes(text: &str) -> String {
    let (mut expanded, mut rest) = (String::new(), text);
    while let Some(start) = rest.find("node(\"") {
        expanded.push_str(&rest[..start]);
        rest = &rest[start + 6..];
        let call = rest.split_once("\", \"").and_then(|(tag, tail)| {
            let (address, tail) = tail.split_once("\")")?;
            (!tag.contains('"') && !address.contains('"')).then_some((tag, address, tail))
        });
        match call {
            Some((tag, address, tail)) => {
                expanded.push_str(&crate::profile_tests::node(tag, address).to_string());
                rest = tail;
            }
            None => expanded.push_str("node(\""),
        }
    }
    expanded + rest
}

fn keys_of(value: &Value, keys: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                keys.insert(key.clone());
                keys_of(child, keys);
            }
        }
        Value::Array(items) => items.iter().for_each(|child| keys_of(child, keys)),
        _ => {}
    }
}

fn routes() -> RouteModel {
    serde_json::from_value(json!({
        "rules": [{"action": "block", "domains": ["full:blocked.test"], "ips": []},
            {"action": "direct", "domains": ["geosite:private"], "ips": ["198.51.100.0/24"]}],
        "dnsServers": ["192.0.2.53"], "staticHosts": {"pinned.test": ["203.0.113.9"]},
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch"}))
    .expect("fixture routes")
}

fn reference(id: &str) -> SecretRef {
    SecretRef { id: id.to_owned() }
}

#[test]
fn fuzz_hy2_uri_parser_and_compiler() {
    let mut seeds = BTreeSet::new();
    for source in SOURCES {
        for scheme in ["\"hy2://", "\"hysteria2://"] {
            for (start, _) in source.match_indices(scheme) {
                let literal = &source[start + 1..];
                if let Some(end) = literal.find('"') {
                    seeds.insert(literal[..end].to_owned());
                }
            }
        }
    }
    let routes = routes();
    Fuzzer::new().run("hy2", seeds.into_iter().collect(), mutate_text, |uri| {
        let _ = parse_hy2_uri(uri, reference("fuzz.auth"), None);
        let Ok(parsed) = parse_hy2_uri(uri, reference("fuzz.auth"), Some(reference("fuzz.obfs")))
        else {
            return false;
        };
        let endpoint = &parsed.endpoint;
        assert!(
            !endpoint.host.is_empty() && endpoint.port != 0 && !parsed.authentication.is_empty()
        );
        // ffi.rs expects the obfuscation metadata whenever a password comes back.
        assert_eq!(
            parsed.obfuscation_password.is_some(),
            endpoint.obfuscation.is_some()
        );
        let request = CompileRequest {
            endpoint: parsed.endpoint,
            authentication: SecretMaterial {
                secret_ref: reference("fuzz.auth"),
                value: parsed.authentication,
            },
            obfuscation_password: parsed.obfuscation_password.map(|value| SecretMaterial {
                secret_ref: reference("fuzz.obfs"),
                value,
            }),
            routes: routes.clone(),
            socks_port: 1080,
            packet_backend: PacketBackend::NativeTun2Proxy,
            tun_mtu: 1500,
            runtime: RuntimeOptions::default(),
        };
        if let Ok(config) = compile_xray_config(&request) {
            serde_json::from_slice::<Value>(&config).expect("compiled config is JSON");
        }
        true
    });
}

#[test]
fn fuzz_routing_imports() {
    let mut seeds = vec![
        "happ://routing/off".to_owned(),
        "example.com\n# comment\nsub.example.org".to_owned(),
    ];
    // Every field a Happ routing profile can set, beside the tests' minimal one.
    let full = json!({"Name": "fuzz", "GlobalProxy": "true", "RouteOrder": "direct-block-proxy",
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://dns.example/dns-query", "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DomesticDNSDomains": ["domain:example.org"],
        "DnsHosts": {"dns.example": "1.1.1.1"}, "DirectSites": ["geosite:private", "full:direct.example"],
        "DirectIp": ["geoip:private", "10.0.0.0/8"], "ProxySites": ["domain:proxy.example"],
        "ProxyIp": ["203.0.113.0/24"], "BlockSites": ["regexp:^ads\\."], "BlockIp": ["198.51.100.1"],
        "DomainStrategy": "IPIfNonMatch", "FakeDNS": "true"});
    assert!(
        decode_routing(&full.to_string()).is_ok(),
        "full routing seed"
    );
    for value in fixture_values()
        .into_iter()
        .chain([full])
        .filter(|value| decode_routing(&value.to_string()).is_ok())
    {
        let encoded = STANDARD.encode(value.to_string());
        seeds.extend([
            value.to_string(),
            format!("happ://routing/add/{encoded}"),
            format!("incy://routing/onadd/{encoded}"),
        ]);
    }
    Fuzzer::new().run("routing", seeds, mutate_text, |input| {
        for mode in [ManagedMatchMode::Exact, ManagedMatchMode::Subdomains] {
            let _ = parse_managed_domains(input, mode);
        }
        match decode_routing(input) {
            Ok(import) => {
                serde_json::to_value(&import).expect("routing import serializes");
                true
            }
            Err(_) => false,
        }
    });
}

#[test]
fn fuzz_profile_compiler() {
    // Profiles and lone outbounds seed the corpus; every fixture value donates subtrees and keys.
    let mut donors = fixture_values();
    let compiled: BTreeMap<String, Value> = serde_json::from_str(GO_FIXTURE).expect("Go fixture");
    donors.extend(compiled.into_values());
    let seeds: Vec<Value> = donors
        .iter()
        .filter_map(|value| {
            if value.get("outbounds").is_some() {
                Some(value.clone())
            } else {
                value.get("protocol").map(|_| json!({"outbounds": [value]}))
            }
        })
        .collect();
    let mut keys = BTreeSet::new();
    donors.iter().for_each(|donor| keys_of(donor, &mut keys));
    let keys: Vec<String> = keys.into_iter().collect();
    let (routes, runtime) = (routes(), RuntimeOptions::default());
    let mutate =
        |fuzzer: &mut Fuzzer, seed: &Value, _: &[Value]| mutate_json(fuzzer, seed, &donors, &keys);
    Fuzzer::new().run("profile", seeds, mutate, |profile| {
        if let Ok(endpoints) = profile_endpoints(profile) {
            let resolved = endpoints
                .iter()
                .map(|endpoint| (endpoint.host.clone(), "192.0.2.1".to_owned()))
                .collect();
            let _ = prepare_config(
                profile.clone(),
                &resolved,
                &BTreeSet::new(),
                true,
                &BTreeSet::new(),
            );
        }
        for outbound in profile["outbounds"].as_array().into_iter().flatten() {
            if let Ok((config, _)) = compile_xray_outbound_config_with_options(
                outbound.clone(),
                &routes,
                1080,
                PacketBackend::XrayTun,
                1500,
                &runtime,
            ) {
                serde_json::from_slice::<Value>(&config).expect("compiled outbound is JSON");
            }
        }
        let mut accepted = false;
        for (overlay, backend) in [
            (None, PacketBackend::NativeTun2Proxy),
            (Some(&routes), PacketBackend::XrayTun),
        ] {
            if let Ok(result) = compile_profile(
                profile.clone(),
                overlay,
                1080,
                backend,
                1500,
                &runtime,
                None,
            ) {
                let config: Value =
                    serde_json::from_slice(&result.config).expect("compiled profile is JSON");
                let _ = profile_endpoints(&config);
                accepted = true;
            }
        }
        accepted
    });
}

/// The shared subscription cases as request payloads: (operation, payload).
fn subscription_seeds() -> Vec<(String, Value)> {
    let schedule: Value =
        serde_json::from_str(include_str!("../tests/fixtures/subscription_schedule.json"))
            .expect("schedule fixture");
    let merge: Value =
        serde_json::from_str(include_str!("../tests/fixtures/subscription_merge.json"))
            .expect("merge fixture");
    let mut seeds = Vec::new();
    for case in schedule["cases"].as_array().into_iter().flatten() {
        let mut payload = json!({"op": case["op"], "now": schedule["now"], "hours": case["hours"]});
        for key in ["state", "jitter", "code", "manual", "at"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        seeds.push(("subscriptionSchedule".to_owned(), payload));
    }
    let resolve = |nodes: &Value| {
        let mut nodes = nodes.clone();
        for node in nodes.as_array_mut().into_iter().flatten() {
            if let Some(name) = node["config"].as_str() {
                node["config"] = merge["configs"][name].clone();
            }
        }
        nodes
    };
    for case in merge["cases"].as_array().into_iter().flatten() {
        let mut payload = json!({"previous": resolve(&case["previous"]), "imported": resolve(&case["imported"]), "now": merge["now"]});
        for key in ["selected", "automation", "explicitImport", "importSkipped"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        seeds.push(("subscriptionMerge".to_owned(), payload));
    }
    seeds
}

#[test]
fn fuzz_subscription_schedule_and_merge() {
    use crate::subscription::{MergeRequest, ScheduleRequest, merge, schedule};
    let seeds = subscription_seeds();
    let donors: Vec<Value> = seeds.iter().map(|(_, payload)| payload.clone()).collect();
    let mut keys = BTreeSet::new();
    donors.iter().for_each(|donor| keys_of(donor, &mut keys));
    let keys: Vec<String> = keys.into_iter().collect();
    let mutate = |fuzzer: &mut Fuzzer, seed: &(String, Value), _: &[(String, Value)]| {
        (seed.0.clone(), mutate_json(fuzzer, &seed.1, &donors, &keys))
    };
    Fuzzer::new().run("subscription", seeds, mutate, |(operation, payload)| {
        if operation == "subscriptionSchedule" {
            let Ok(request) = serde_json::from_value::<ScheduleRequest>(payload.clone()) else {
                return false;
            };
            let (op, now) = (request.op.clone(), request.now);
            let Ok(reply) = schedule(request) else {
                return false;
            };
            if op == "success" {
                let next = reply["state"]["nextRefreshAt"].as_f64().expect("next time");
                assert!((now + 900.0..=now + 604_800.0).contains(&next), "{reply}");
            }
            return true;
        }
        let Ok(request) = serde_json::from_value::<MergeRequest>(payload.clone()) else {
            return false;
        };
        let accepted = request.imported.iter().filter(|node| !node.refused).count();
        let Ok(reply) = merge(request) else {
            return false;
        };
        assert_eq!(reply.nodes.len(), accepted);
        let mut ids = BTreeSet::new();
        for node in &reply.nodes {
            if let Some(id) = &node.previous_id {
                assert!(ids.insert(id.clone()), "{id} continued twice");
            }
        }
        for candidate in &reply.selection.candidates {
            if let crate::subscription::Candidate::Here { position } = candidate {
                assert!(*position < reply.nodes.len());
            }
        }
        assert!(reply.skipped.kinds.len() <= 5);
        true
    });
}

#[test]
fn fuzz_routing_export() {
    use crate::model::RouteAction;
    use crate::policy::{PolicyRule, PolicyTarget, RoutingPolicy, ServerRef, UnavailableReason};
    use crate::routing::{
        HappRoutingProfile, ManagedDestination, ManagedMatchMode, ManagedSource, RoutingImport,
        merge_managed_routing, without_system_dns,
    };
    use crate::routing_export::{
        ExportFormat, ExportManagedListState, ExportMode, ExportRoutingRequest, ExportStatus,
        export_routing_profile,
    };

    const SUB_SENTINEL: &str = "FUZZ_SENTINEL_SUB_771";
    const NODE_SENTINEL: &str = "FUZZ_SENTINEL_NODE_772";
    const GROUP_SENTINEL: &str = "FUZZ_SENTINEL_GRP_773";
    const RESTRICTED_SENTINEL: &str = "https://restricted.fuzz.invalid/FUZZ_SECRET_774";

    let base_profile: HappRoutingProfile = match decode_routing(
        &json!({
            "Name": "FuzzBase",
            "GlobalProxy": "true",
            "RouteOrder": "block-proxy-direct",
            "BlockSites": ["geosite:category-ads-all"],
            "DirectSites": ["domain:direct.fuzz"],
            "ProxySites": ["domain:proxy.fuzz"]
        })
        .to_string(),
    )
    .expect("base routing profile")
    {
        RoutingImport::Add { profile, .. } => profile,
        RoutingImport::Off => unreachable!(),
    };

    // 1. Fuzz arbitrary rule interleavings + managed lists + formats + normalization:
    // every accepted Exported output MUST round-trip via decode_routing/merge_managed_routing,
    // leak ZERO sentinels, and NEVER downgrade a protected target to Proxy or Direct!
    let mut fuzzer = Fuzzer::new();
    let rounds = fuzzer.iterations.min(2_000);
    for round in 0..rounds {
        let mut profile = base_profile.clone();
        if fuzzer.below(3) == 0 {
            profile.block_sites.clear();
        }
        if fuzzer.below(3) == 0 {
            profile.direct_sites.clear();
        }
        if fuzzer.below(3) == 0 {
            profile.proxy_sites.clear();
        }
        if fuzzer.below(4) == 0 {
            profile.global_proxy = false;
        }
        if fuzzer.below(5) == 0 {
            let urls = [
                "https://geo.example/geoip.dat",
                "https://u:p@geo.example/geoip.dat",
                "https://geo.example/geoip.dat?access_token=FUZZ_SECRET_774",
                "https://restricted.fuzz.invalid:443/%46UZZ_SECRET_774",
                "file:///etc/passwd",
                RESTRICTED_SENTINEL,
                "not-a-url",
            ];
            profile.geoip_url = urls[fuzzer.below(urls.len())].to_owned();
        }
        let has_managed = fuzzer.below(2) == 0;
        let mut managed_lists = BTreeMap::new();
        let mut rules = vec![
            PolicyRule::Builtin {
                action: RouteAction::Block,
            },
            PolicyRule::Builtin {
                action: RouteAction::Direct,
            },
            PolicyRule::Builtin {
                action: RouteAction::Proxy,
            },
        ];
        // Shuffle the 3 built-ins.
        for i in (1..rules.len()).rev() {
            let j = fuzzer.below(i + 1);
            rules.swap(i, j);
        }
        let mut protected_domains: Vec<String> = Vec::new();
        let extra = fuzzer.below(6);
        for k in 0..extra {
            let domain = format!("domain:fuzz-{round}-{k}.example");
            let target = match fuzzer.below(6) {
                0 => PolicyTarget::Block,
                1 => PolicyTarget::Direct,
                2 => PolicyTarget::Proxy,
                3 => {
                    protected_domains.push(domain.clone());
                    PolicyTarget::Server {
                        server: ServerRef {
                            subscription_id: SUB_SENTINEL.into(),
                            node_id: NODE_SENTINEL.into(),
                        },
                    }
                }
                4 => {
                    protected_domains.push(domain.clone());
                    PolicyTarget::Group {
                        group_id: GROUP_SENTINEL.into(),
                    }
                }
                _ => {
                    protected_domains.push(domain.clone());
                    PolicyTarget::Unavailable {
                        reason: UnavailableReason::Missing,
                    }
                }
            };
            let pos = fuzzer.below(rules.len() + 1);
            let ips = match fuzzer.below(10) {
                0 => vec!["!192.0.2.0/24".into()],
                1 => vec!["!198.51.100.0/24".into()],
                2 => vec!["!geoip:cn".into()],
                3 => vec!["!geoip:us".into()],
                4 => vec!["198.51.100.0/24".into()],
                _ => vec![],
            };
            rules.insert(
                pos,
                PolicyRule::Custom {
                    id: format!("r-{k}"),
                    domains: vec![domain],
                    ips,
                    target,
                },
            );
        }
        let mut managed_protected = false;
        let managed_domain = format!("domain:managed-{round}.example");
        if has_managed {
            profile.managed_sources.push(ManagedSource {
                id: "m1".into(),
                url: if fuzzer.below(6) == 0 {
                    RESTRICTED_SENTINEL.into()
                } else {
                    "https://lists.example/m1.txt".into()
                },
                destination: ManagedDestination::Block,
                match_mode: ManagedMatchMode::Subdomains,
            });
            let target = match fuzzer.below(4) {
                0 => PolicyTarget::Block,
                1 => PolicyTarget::Direct,
                2 => {
                    managed_protected = true;
                    PolicyTarget::Server {
                        server: ServerRef {
                            subscription_id: SUB_SENTINEL.into(),
                            node_id: NODE_SENTINEL.into(),
                        },
                    }
                }
                _ => {
                    managed_protected = true;
                    PolicyTarget::Group {
                        group_id: GROUP_SENTINEL.into(),
                    }
                }
            };
            let pos = fuzzer.below(rules.len() + 1);
            rules.insert(
                pos,
                PolicyRule::Managed {
                    source_id: "m1".into(),
                    target,
                },
            );
            managed_lists.insert(
                "m1".into(),
                if fuzzer.below(4) == 0 {
                    ExportManagedListState::Missing
                } else {
                    ExportManagedListState::Ready {
                        domains: vec![managed_domain.clone()],
                    }
                },
            );
        }
        let format = if fuzzer.below(2) == 0 {
            ExportFormat::Json
        } else {
            ExportFormat::Base64
        };
        let req = ExportRoutingRequest {
            policy_version: 1,
            profile: profile.into(),
            policy: Some(RoutingPolicy {
                version: 1,
                rules: rules.clone(),
            }),
            managed_lists: managed_lists.clone(),
            mode: ExportMode::Export,
            format,
            accept_loss: true,
            allow_managed_snapshot: true,
            hide_url: false,
            restricted_urls: vec![RESTRICTED_SENTINEL.into()],
        };
        let Ok(res) = export_routing_profile(&req) else {
            continue;
        };
        assert_eq!(res.status, ExportStatus::Exported);
        let payload = res.exported.as_ref().expect("exported payload");
        let raw_json = match payload.format {
            ExportFormat::Json => payload.content.clone(),
            ExportFormat::Base64 => String::from_utf8(
                STANDARD
                    .decode(
                        payload
                            .content
                            .strip_prefix("elarni://routing/add/")
                            .expect("elarni routing prefix"),
                    )
                    .expect("valid standard base64"),
            )
            .expect("utf8 json"),
        };
        let dbg = format!("{req:?} {res:?}");
        for s in [
            SUB_SENTINEL,
            NODE_SENTINEL,
            GROUP_SENTINEL,
            RESTRICTED_SENTINEL,
        ] {
            assert!(!payload.content.contains(s), "sentinel {s} in wire content");
            assert!(!raw_json.contains(s), "sentinel {s} in decoded json");
            assert!(!dbg.contains(s), "sentinel {s} in Debug output");
        }
        let RoutingImport::Add {
            profile: decoded_profile,
            route_model: decoded_base,
            ..
        } = without_system_dns(
            decode_routing(&payload.content).expect("exported output decodes cleanly"),
        )
        .expect("public import filtering succeeds")
        else {
            panic!("expected Add");
        };
        // Conflicting independently negated CIDRs or GeoIPs must never be merged into one rule.
        for rule in &decoded_base.rules {
            let has_neg_cidr_a = rule.ips.iter().any(|ip| ip == "!192.0.2.0/24");
            let has_neg_cidr_b = rule.ips.iter().any(|ip| ip == "!198.51.100.0/24");
            assert!(
                !(has_neg_cidr_a && has_neg_cidr_b),
                "conflicting negated CIDRs collapsed into one rule: {:?}",
                rule.ips
            );
            let has_neg_geo_cn = rule
                .ips
                .iter()
                .any(|ip| ip == "!geoip:cn" || ip == "geoip:!cn");
            let has_neg_geo_us = rule
                .ips
                .iter()
                .any(|ip| ip == "!geoip:us" || ip == "geoip:!us");
            assert!(
                !(has_neg_geo_cn && has_neg_geo_us),
                "conflicting negated GeoIPs collapsed into one rule: {:?}",
                rule.ips
            );
        }
        // Any protected managed list MUST be statically snapshotted into decoded_base (empty
        // cache), NEVER exported as a remote ManagedSource or accepted when Missing.
        if managed_protected {
            assert!(
                matches!(
                    managed_lists.get("m1"),
                    Some(ExportManagedListState::Ready { .. })
                ),
                "missing protected managed list must never export"
            );
            assert!(
                !decoded_profile.managed_sources.iter().any(|s| s.id == "m1"),
                "protected managed list must not remain a remote ManagedSource"
            );
            let fresh_winner = decoded_base
                .rules
                .iter()
                .find(|r| r.domains.contains(&managed_domain))
                .expect("protected managed domain must be present in empty-cache RouteModel");
            assert_eq!(fresh_winner.action, RouteAction::Block);
        }
        let ready: BTreeMap<String, Vec<String>> = managed_lists
            .iter()
            .filter_map(|(k, v)| match v {
                ExportManagedListState::Ready { domains }
                    if decoded_profile.managed_sources.iter().any(|s| s.id == *k) =>
                {
                    Some((k.clone(), domains.clone()))
                }
                _ => None,
            })
            .collect();
        let merged = if decoded_profile.managed_sources.is_empty() {
            decoded_base
        } else {
            merge_managed_routing(&decoded_profile, &ready).expect("managed merge succeeds")
        };
        // Every protected custom rule domain MUST match under Block, never Proxy or Direct!
        for dom in &protected_domains {
            let winner = merged
                .rules
                .iter()
                .find(|r| r.domains.contains(dom))
                .expect("protected domain present in exported RouteModel");
            assert_eq!(
                winner.action,
                RouteAction::Block,
                "protected domain {dom} downgraded to {:?}",
                winner.action
            );
        }
        // Strict relative-order preservation across every distinct-action rule pair!
        let mut expected_positions: Vec<(RouteAction, usize)> = Vec::new();
        for rule in &rules {
            let (dom, action) = match rule {
                PolicyRule::Custom {
                    domains, target, ..
                } => {
                    let act = match target {
                        PolicyTarget::Direct => RouteAction::Direct,
                        PolicyTarget::Proxy => RouteAction::Proxy,
                        _ => RouteAction::Block,
                    };
                    (&domains[0], act)
                }
                PolicyRule::Managed { target, .. }
                    if matches!(
                        managed_lists.get("m1"),
                        Some(ExportManagedListState::Ready { .. })
                    ) =>
                {
                    let act = match target {
                        PolicyTarget::Direct => RouteAction::Direct,
                        PolicyTarget::Proxy => RouteAction::Proxy,
                        _ => RouteAction::Block,
                    };
                    (&managed_domain, act)
                }
                _ => continue,
            };
            let pos = merged
                .rules
                .iter()
                .position(|r| r.domains.contains(dom))
                .expect("rule domain present in merged RouteModel");
            assert_eq!(merged.rules[pos].action, action);
            expected_positions.push((action, pos));
        }
        for i in 0..expected_positions.len() {
            for j in (i + 1)..expected_positions.len() {
                let (act_i, pos_i) = expected_positions[i];
                let (act_j, pos_j) = expected_positions[j];
                if act_i == act_j {
                    assert!(pos_i <= pos_j, "equal-action rule reordered");
                } else {
                    assert!(
                        pos_i < pos_j,
                        "distinct-action rule reordered: {act_i:?}@{pos_i} vs {act_j:?}@{pos_j}"
                    );
                }
            }
        }
    }

    // 2. Mutation-fuzz raw ExportRoutingRequest JSON (normalization, URL fields, size/shape).
    let seeds = vec![
        json!({"policyVersion": 1, "profile": {"Name": "Seed", "GlobalProxy": "true",
            "Geoipurl": "https://geo.example/geoip.dat", "BlockSites": ["domain:ads.example"]},
            "mode": "preview"}),
        json!({"policyVersion": 1, "profile": {"Name": "Seed2", "GlobalProxy": "true",
            "ManagedSources": [{"id": "l1", "url": "https://lists.example/a.txt", "destination": "block", "matchMode": "subdomains"}]},
            "managedLists": {"l1": {"state": "ready", "domains": ["domain:a.example"]}},
            "mode": "export", "format": "base64", "acceptLoss": true, "allowManagedSnapshot": true}),
    ];
    let mut keys = BTreeSet::new();
    seeds.iter().for_each(|s| keys_of(s, &mut keys));
    let keys: Vec<String> = keys.into_iter().collect();
    let donors = seeds.clone();
    let mutate = |f: &mut Fuzzer, s: &Value, _: &[Value]| mutate_json(f, s, &donors, &keys);
    Fuzzer::new().run("routing_export", seeds, mutate, |val| {
        let Ok(req) = serde_json::from_value::<ExportRoutingRequest>(val.clone()) else {
            return false;
        };
        if let Ok(res) = export_routing_profile(&req)
            && let Some(payload) = &res.exported
        {
            assert!(
                decode_routing(&payload.content).is_ok(),
                "exported payload failed decode_routing"
            );
        }
        true
    });
}
