//! `compileDigests` against `compileProfile`, which it stands in for.

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_RESPONSE_TOO_LARGE,
};
use crate::test_support::ffi;

const D: &str = "domain:host0.example.com";
const E: &str = "domain:host1.example.com";

fn with(mut base: Value, change: impl Fn(&mut Value)) -> Value {
    change(&mut base);
    base
}

fn vless(tag: &str, index: usize) -> Value {
    json!({"tag": tag, "protocol": "vless", "settings": {
        "address": format!("s{index}.example.com"), "port": 443,
        "id": format!("00000000-0000-4000-8000-{index:012x}"), "encryption": "none"
    }, "streamSettings": {"network": "raw", "security": "tls",
        "tlsSettings": {"serverName": "www.example.org"}}})
}

fn plain(index: usize) -> Value {
    json!({"outbounds": [vless("proxy", index)]})
}

/// A provider's whole Xray config: its DNS, routing and three outbounds.
fn whole() -> Value {
    json!({"remarks": "Server", "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", {"address": "8.8.8.8", "domains": ["domain:example.net"]}]},
        "inbounds": [{"tag": "socks", "port": 10808, "protocol": "socks", "settings": {"udp": true}}],
        "outbounds": [vless("proxy", 1),
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
            {"type": "field", "domain": ["domain:d.example.net"], "outboundTag": "direct"}]}})
}

fn grouped(kind: &str) -> Value {
    let mut group = json!({"name": "PROXY", "type": kind, "options": ["n0", "n1"]});
    if kind == "select" {
        group["selected"] = json!("n0");
    } else {
        group["intervalSeconds"] = json!(300);
    }
    json!({"elarniGroups": [group], "outbounds": [
        {"tag": "PROXY", "protocol": "blackhole", "settings": {}}, vless("n0", 1), vless("n1", 2),
        {"tag": "DIRECT", "protocol": "freedom", "settings": {}}]})
}

fn servers() -> Vec<(&'static str, Value)> {
    let rules = |rules: Value| with(whole(), |server| server["routing"]["rules"] = rules.clone());
    vec![
        ("plain", plain(1)),
        ("another", plain(2)),
        (
            "another name",
            with(plain(1), |server| server["remarks"] = json!("Other")),
        ),
        ("whole", whole()),
        (
            "fake DNS",
            with(whole(), |server| {
                server["dns"]["servers"] = json!(["fakedns", "1.1.1.1"])
            }),
        ),
        ("select group", grouped("select")),
        ("url-test group", grouped("url-test")),
        ("fallback group", grouped("fallback")),
        (
            "takes Elarni's tags",
            with(whole(), |server| {
                server["outbounds"][1]["tag"] = json!("elarni-direct");
                server["routing"]["rules"] = json!([
                {"type": "field", "domain": ["domain:a.example"], "outboundTag": "elarni-direct"}]);
            }),
        ),
        (
            "the user's rule",
            rules(json!([
            {"type": "field", "domain": [D], "outboundTag": "direct"}])),
        ),
        (
            "reserved rule tag",
            rules(json!([
            {"type": "field", "network": "tcp", "outboundTag": "direct", "ruleTag": "elarni-policy-x"}])),
        ),
        (
            "balancer",
            with(whole(), |server| {
                server["outbounds"]
                    .as_array_mut()
                    .unwrap()
                    .push(vless("proxy-2", 9));
                server["routing"]["balancers"] = json!([{"tag": "b", "selector": ["proxy"]}]);
                server["routing"]["rules"] = json!([
                {"type": "field", "network": "tcp,udp", "balancerTag": "b"}]);
            }),
        ),
        (
            "refused: protocol",
            with(plain(1), |server| {
                server["outbounds"][0]["protocol"] = json!("nope")
            }),
        ),
        (
            "refused: rule target",
            rules(json!([
            {"type": "field", "network": "tcp", "outboundTag": "gone"}])),
        ),
        (
            "refused: DNS",
            with(whole(), |server| server["dns"] = json!("1.1.1.1")),
        ),
        ("refused: no server", json!([])),
    ]
}

fn rule(action: &str, domains: &[&str], ips: &[&str]) -> Value {
    json!({"action": action, "domains": domains, "ips": ips})
}

fn contexts() -> Vec<(String, Value)> {
    let resolver = |address: &str| json!({"address": address});
    let dns = |domains: Value| {
        json!({"remote": resolver("1.1.1.1"), "domestic": resolver("9.9.9.9"),
            "domesticDomains": domains})
    };
    let ordered = |first: Value, second: Value| {
        json!({"remote": resolver("1.1.1.1"), "domestic": resolver("9.9.9.9"), "lookups": [
            {"address": "9.9.9.9", "domains": first}, {"address": "8.8.8.8", "domains": second},
            {"address": "1.1.1.1"}]})
    };
    let shared = |rules: Value| {
        json!({"socksPort": 10890, "packetBackend": "xrayTun", "tunMtu": 1500, "runtime": {},
            "routes": {"rules": rules, "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"}})
    };
    let mut contexts = Vec::new();
    for (name, rules) in [
        ("direct d", json!([rule("direct", &[D], &[])])),
        ("direct d, e", json!([rule("direct", &[D, E], &[])])),
        ("direct e, d", json!([rule("direct", &[E, D], &[])])),
        ("proxy d", json!([rule("proxy", &[D], &[])])),
        ("block d", json!([rule("block", &[D], &[])])),
        (
            "block e; direct d",
            json!([rule("block", &[E], &[]), rule("direct", &[D], &[])]),
        ),
        (
            "direct d; block e",
            json!([rule("direct", &[D], &[]), rule("block", &[E], &[])]),
        ),
        (
            "direct d; direct e",
            json!([rule("direct", &[D], &[]), rule("direct", &[E], &[])]),
        ),
        (
            "direct d and an IP",
            json!([rule("direct", &[D], &["10.0.0.0/8"])]),
        ),
        (
            "direct d; direct an IP",
            json!([
                rule("direct", &[D], &[]),
                rule("direct", &[], &["10.0.0.0/8"])
            ]),
        ),
        ("direct .ru", json!([rule("direct", &["domain:.ru"], &[])])),
        ("direct ru", json!([rule("direct", &["domain:ru"], &[])])),
        (
            "geofiles",
            json!([rule("direct", &["geosite:category-ru"], &["geoip:ru"])]),
        ),
        ("none", json!([])),
        ("refused: empty rule", json!([rule("direct", &[], &[])])),
        ("refused: twice", json!([rule("direct", &[D, D], &[])])),
        ("refused: IP", json!([rule("direct", &[], &["nowhere"])])),
    ] {
        for fallback in ["proxy", "direct", "block", "unset"] {
            for profile_dns in [Value::Null, dns(json!([D]))] {
                let context = with(shared(rules.clone()), |context| {
                    let routes = context["routes"].as_object_mut().unwrap();
                    routes.insert("fallbackAction".into(), json!(fallback));
                    if fallback == "unset" {
                        routes.remove("fallbackAction");
                    }
                    if !profile_dns.is_null() {
                        routes.insert("dnsPolicy".into(), profile_dns.clone());
                    }
                });
                let own = if profile_dns.is_null() { "no" } else { "own" };
                contexts.push((format!("{name}, else {fallback}, {own} DNS"), context));
            }
        }
    }
    let base = || shared(json!([rule("direct", &[D], &[])]));
    let mut more = |name: &str, change: &dyn Fn(&mut Value)| {
        contexts.push((name.to_owned(), with(base(), change)));
    };
    more("no routes", &|context| {
        context.as_object_mut().unwrap().remove("routes");
    });
    for (name, policy) in [
        ("names d, e", dns(json!([D, E]))),
        ("names e, d", dns(json!([E, D]))),
        ("names empty", dns(json!([]))),
        ("names unset", dns(Value::Null)),
        ("refused: names", dns(json!(["two words"]))),
        ("ordered d; e", ordered(json!([D]), json!([E]))),
        ("ordered e; d", ordered(json!([E]), json!([D]))),
        ("ordered d; none", ordered(json!([D]), json!([]))),
        ("ordered d; all", ordered(json!([D]), Value::Null)),
    ] {
        more(name, &|context| {
            context["routes"]["dnsPolicy"] = policy.clone()
        });
        // The app's own DNS leaves the profile's out, lists and all.
        for mode in ["default", "custom", "routing"] {
            more(&format!("{name}, {mode}"), &|context| {
                context["routes"]["dnsPolicy"] = policy.clone();
                context["runtime"] = json!({"profileDnsMode": mode, "customDns": {
                    "RemoteDNSType": "DoU", "RemoteDNSIP": "8.8.4.4"}});
            });
        }
    }
    for (name, custom) in [
        ("names", json!({"DomesticDNSDomains": [D]})),
        ("no resolver", Value::Null),
        (
            "a fixed name",
            json!({"DomesticDNSDomains": [D], "DnsHosts": {"a.example.com": "192.0.2.1"}}),
        ),
        (
            "fake DNS",
            json!({"DomesticDNSDomains": [D], "FakeDNS": "true"}),
        ),
        (
            "refused: names",
            json!({"DomesticDNSDomains": ["two words"]}),
        ),
        (
            "refused: a list",
            json!({"DomesticDNSDomains": ["geosite:ru"]}),
        ),
        ("refused: a type", json!({"DomesticDNSDomains": [D, 1]})),
        (
            "refused: a field",
            json!({"DomesticDNSDomains": [D], "DirectSites": [D]}),
        ),
        ("refused: no object", json!([D])),
    ] {
        for alone in [false, true] {
            more(&format!("Custom DNS, {name}, alone: {alone}"), &|context| {
                context["runtime"] = json!({"profileDnsMode": "custom", "customDns": custom});
                if alone {
                    context.as_object_mut().unwrap().remove("routes");
                }
            });
        }
    }
    more("fake DNS", &|context| {
        context["routes"]["dnsPolicy"] = dns(json!([D]));
        context["routes"]["fakeDns"] = json!(true);
    });
    more("resolver", &|context| {
        context["routes"]["dnsServers"] = json!(["8.8.8.8"])
    });
    more("hosts", &|context| {
        context["routes"]["staticHosts"] = json!({"a.example.com": ["192.0.2.1"]});
    });
    more("strategy", &|context| {
        context["routes"]["domainStrategy"] = json!("IPIfNonMatch")
    });
    more("MTU", &|context| context["tunMtu"] = json!(1400));
    more("refused: MTU", &|context| context["tunMtu"] = json!(1));
    more("preferred IP", &|context| {
        context["preferredIp"] = json!("ipv6")
    });
    more("no TUN", &|context| {
        context["packetBackend"] = json!("nativeTun2Proxy")
    });
    more("no profile DNS", &|context| {
        context["runtime"] = json!({"useDnsFromJson": false})
    });
    more("mux, fragments", &|context| {
        context["runtime"] = json!({"muxEnabled": true, "fragmentationEnabled": true});
    });
    for target in [
        json!({"process": "curl", "target": "direct"}),
        json!({"process": "curl", "target": "block"}),
        json!({"process": "curl", "target": "server", "server": plain(5)}),
        json!({"process": "curl", "target": "server", "server": {}}),
    ] {
        more(&format!("per-app {target}"), &|context| {
            context["runtime"] = json!({"perAppMode": "bypass", "perAppProcesses": ["curl"],
                "perAppTargets": [target.clone()]});
        });
    }
    contexts
}

/// What `compileProfile` says of [profile] under [shared]: the config as the apps compare it, or the
/// refusal.
fn today(shared: &Value, profile: &Value) -> Result<String, String> {
    let request = with(shared.clone(), |request| {
        request["profile"] = profile.clone()
    });
    let (status, response) = ffi("compileProfile", request);
    if status != ELARNI_STATUS_OK {
        return Err(format!("{status} {response}"));
    }
    let mut config: Value = serde_json::from_str(response["configUtf8"].as_str().unwrap()).unwrap();
    let root = config.as_object_mut().unwrap();
    root.remove("name");
    root.remove("remarks");
    Ok(config.to_string())
}

fn digests(shared: &Value, profiles: &[Value]) -> Vec<Result<String, String>> {
    let (status, response) = ffi(
        "compileDigests",
        json!({"shared": shared, "profiles": profiles}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    let servers = response["servers"].as_array().unwrap();
    assert_eq!(servers.len(), profiles.len());
    (servers.iter())
        .map(|server| match server["digest"].as_str() {
            Some(digest) => Ok(digest.to_owned()),
            None => Err(format!("{} {}", server["status"], server["error"])),
        })
        .collect()
}

/// Each server under each context: the config behind every digest, and the refusals, checked
/// against `compileProfile`.
fn compare(servers: &[(&str, Value)], contexts: &[(String, Value)]) -> (usize, usize, usize) {
    let profiles: Vec<Value> = servers.iter().map(|(_, server)| server.clone()).collect();
    // Equal on both sides or on neither, over every pair of compiles: each config has one digest,
    // and each digest one config.
    let (mut by_config, mut by_digest) = (HashMap::new(), HashMap::new());
    let (mut accepted, mut refused) = (0, HashSet::new());
    for (context, shared) in contexts {
        for ((server, profile), digest) in servers.iter().zip(digests(shared, &profiles)) {
            let name = format!("{server} | {context}");
            match (today(shared, profile), digest) {
                (Ok(config), Ok(digest)) => {
                    accepted += 1;
                    let (known, first) = by_config
                        .entry(config.clone())
                        .or_insert_with(|| (digest.clone(), name.clone()));
                    assert_eq!(*known, digest, "one config, two digests: {first} <> {name}");
                    let (known, first) = by_digest
                        .entry(digest)
                        .or_insert_with(|| (config.clone(), name.clone()));
                    assert!(
                        *known == config,
                        "two configs, one digest: {first} <> {name}"
                    );
                }
                (Err(today), Err(digest)) => {
                    assert_eq!(today, digest, "{name}");
                    refused.insert(today);
                }
                (today, digest) => panic!("{name}: {:?}, digest {digest:?}", today.map(|_| ())),
            }
        }
    }
    (accepted, by_config.len(), refused.len())
}

#[test]
fn a_digest_changes_exactly_when_the_compiled_config_does() {
    let (accepted, configs, refusals) = compare(&servers(), &contexts());
    // The cases reach what they are for.
    assert!(accepted >= 1_500, "{accepted}");
    assert!(configs >= 900, "{configs}");
    assert!(refusals >= 4, "{refusals}");
}

/// The same resolvers and lists as a routing profile gives them, as Custom DNS does over a profile
/// with a DNS of its own, and as Custom DNS does without any profile.
fn equal_dns() -> Vec<(String, Value)> {
    let resolver = |address: &str| json!({"address": address});
    let named = |domains: Value| {
        let policy = json!({"remote": resolver("1.1.1.1"), "domestic": resolver("9.9.9.9"),
            "domesticDomains": domains});
        let custom = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
            "DomesticDNSType": "DoU", "DomesticDNSIP": "9.9.9.9", "DomesticDNSDomains": domains});
        (policy, custom)
    };
    let ordered = |first: Value, second: Value| {
        let policy = json!({"remote": resolver("9.9.9.9"), "domestic": resolver("8.8.8.8"),
            "lookups": [{"address": "9.9.9.9", "domains": first},
                {"address": "8.8.8.8", "domains": second}, {"address": "1.1.1.1"}]});
        let custom = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
            "DomesticDNSType": "DoU", "DomesticDNSIP": "1.1.1.1", "DnsLookups": {"Version": 1, "Resolvers": [
            {"Type": "DoU", "IP": "9.9.9.9", "Domains": first},
            {"Type": "DoU", "IP": "8.8.8.8", "Domains": second}, {"Type": "DoU", "IP": "1.1.1.1"}]}});
        (policy, custom)
    };
    let mut contexts = Vec::new();
    for (name, (policy, custom)) in [
        ("names d", named(json!([D]))),
        ("names d, e", named(json!([D, E]))),
        ("names e, d", named(json!([E, D]))),
        ("names empty", named(json!([]))),
        ("names unset", named(Value::Null)),
        ("ordered d; e", ordered(json!([D]), json!([E]))),
        ("ordered e; d", ordered(json!([E]), json!([D]))),
        ("ordered d; none", ordered(json!([D]), json!([]))),
        ("ordered d; all", ordered(json!([D]), Value::Null)),
    ] {
        for backend in ["xrayTun", "nativeTun2Proxy"] {
            let shared = |runtime: Value, routes: Value| {
                with(
                    json!({"socksPort": 10890, "packetBackend": backend, "runtime": runtime}),
                    |shared| {
                        if !routes.is_null() {
                            shared["routes"] = routes.clone();
                        }
                    },
                )
            };
            let routes = |rules: Value, policy: &Value| json!({"rules": rules, "dnsServers": ["1.1.1.1"], "dnsPolicy": policy});
            let chosen = || json!({"profileDnsMode": "custom", "customDns": custom});
            let other = named(json!(["domain:other.example"])).0;
            for (from, context) in [
                (
                    "a profile",
                    shared(
                        json!({}),
                        routes(json!([rule("direct", &[D], &[])]), &policy),
                    ),
                ),
                (
                    "Custom DNS",
                    shared(chosen(), routes(json!([rule("direct", &[D], &[])]), &other)),
                ),
                (
                    "a profile without rules",
                    shared(json!({}), routes(json!([]), &policy)),
                ),
                ("Custom DNS alone", shared(chosen(), Value::Null)),
            ] {
                contexts.push((format!("{name} by {from}, {backend}"), context));
            }
        }
    }
    contexts
}

#[test]
fn custom_dns_and_a_profile_with_the_same_dns_give_one_digest() {
    let contexts = equal_dns();
    for pair in contexts.chunks(2) {
        for (name, server) in [("plain", plain(1)), ("whole", whole())] {
            assert_eq!(
                today(&pair[0].1, &server),
                today(&pair[1].1, &server),
                "{name} | {} <> {}",
                pair[0].0,
                pair[1].0
            );
        }
    }
    let (accepted, configs, refusals) = compare(&servers(), &contexts);
    assert!(
        accepted >= 2 * configs && configs >= 288,
        "{accepted} {configs}"
    );
    assert!(refusals >= 3, "{refusals}");
}

#[test]
fn a_resolver_written_as_an_array_is_compiled_too() {
    // Settings accept one: its fields in their order.
    let custom = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU",
        "DomesticDNSIP": "1.1.1.1", "DnsLookups": {"Version": 1, "Resolvers": [
            ["DoU", "", "9.9.9.9", [D], []], {"Type": "DoU", "IP": "8.8.8.8", "Domains": [E]},
            {"Type": "DoU", "IP": "1.1.1.1"}]}});
    let shared = json!({"socksPort": 10890,
        "runtime": {"profileDnsMode": "custom", "customDns": custom}});
    assert!(today(&shared, &plain(1)).is_ok());
    let digests = digests(&shared, &[plain(1), plain(2)]);
    assert!(digests.iter().all(Result::is_ok), "{digests:?}");
    assert_ne!(digests[0], digests[1]);
}

#[test]
fn lists_that_are_too_long_only_together_refuse_who_reads_them() {
    let many: Vec<String> = (0..100_000)
        .map(|index| format!("domain:m{index}"))
        .collect();
    let dns = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "8.8.4.4", "DomesticDNSType": "DoU",
        "DomesticDNSIP": "9.9.9.9", "DomesticDNSDomains": [D]});
    let context = |runtime: Value| {
        json!({"socksPort": 10890, "runtime": runtime, "routes": {"dnsServers": ["1.1.1.1"],
            "rules": [rule("direct", &many.iter().map(String::as_str).collect::<Vec<_>>(), &[])]}})
    };
    let named = with(context(json!({})), |context| {
        context["routes"]["dnsPolicy"] = json!({"remote": {"address": "1.1.1.1"},
            "domestic": {"address": "9.9.9.9"}, "domesticDomains": [D]});
    });
    let contexts = [
        ("rules".to_owned(), context(json!({}))),
        (
            "and Custom DNS".to_owned(),
            context(json!({"profileDnsMode": "custom", "customDns": dns})),
        ),
        (
            "and unread names".to_owned(),
            with(named.clone(), |context| {
                context["runtime"] = json!({"profileDnsMode": "default"});
            }),
        ),
        ("and names".to_owned(), named),
    ];
    // Accepted under the rules alone and with the names left out.
    assert_eq!(compare(&[("plain", plain(1))], &contexts), (2, 1, 1));
}

#[test]
fn a_config_too_large_to_answer_is_refused() {
    // The lists are most of a reply, a name of the server is the rest of it.
    let long = |count: usize| -> Vec<String> {
        (0..count)
            .map(|index| format!("domain:{index:05}{}", "a".repeat(240)))
            .collect()
    };
    let routes = json!({"rules": [{"action": "direct", "domains": long(20_000), "ips": []}],
        "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"});
    let custom = |count: usize| {
        json!({"profileDnsMode": "custom", "customDns": {"RemoteDNSType": "DoU",
            "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "9.9.9.9",
            "DomesticDNSDomains": long(count)}})
    };
    let sized = |bytes: usize| {
        with(plain(1), |server| {
            server["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] =
                json!(["a".repeat(bytes)]);
        })
    };
    for shared in [
        with(
            json!({"socksPort": 10890, "runtime": {}, "routes": routes}),
            |shared| {
                shared["routes"]["dnsPolicy"] = json!({"remote": {"address": "1.1.1.1"},
                "domestic": {"address": "9.9.9.9"}, "domesticDomains": long(10_000)});
            },
        ),
        json!({"socksPort": 10890, "runtime": custom(10_000), "routes": routes}),
        json!({"socksPort": 10890, "runtime": custom(30_000)}),
    ] {
        // Each letter of the name is one more byte of the reply.
        let request = with(shared.clone(), |request| request["profile"] = sized(0));
        let reply = ffi("compileProfile", request).1.to_string().len();
        let under = crate::ffi::MAX_RESPONSE_BYTES - reply;
        let over = under + 1;
        assert!(today(&shared, &sized(under)).is_ok() && today(&shared, &sized(over)).is_err());
        let answers = digests(&shared, &[sized(under), sized(over), plain(2)]);
        assert!(answers[0].is_ok() && answers[2].is_ok(), "{answers:?}");
        assert_eq!(
            answers[1],
            Err(format!("{ELARNI_STATUS_RESPONSE_TOO_LARGE} null"))
        );
    }
}

#[test]
fn only_plain_rules_are_shared() {
    let shared = json!({"socksPort": 10890, "runtime": {}});
    let status = |shared: Value| {
        ffi(
            "compileDigests",
            json!({"shared": shared, "profiles": [plain(1)]}),
        )
    };
    assert_eq!(status(shared.clone()).0, ELARNI_STATUS_OK);
    for change in [
        json!({"policyVersion": 1}),
        json!({"policyGroupImportVersion": 1}),
        json!({"runtime": {"failoverServers": [plain(2)]}}),
        json!({"runtime": {"failoverCandidates": [{"server": plain(2)}]}}),
        json!({"other": 1}),
    ] {
        let changed = with(shared.clone(), |shared| {
            for (key, value) in change.as_object().unwrap() {
                shared[key] = value.clone();
            }
        });
        assert_eq!(
            status(changed).0,
            ELARNI_STATUS_INVALID_ARGUMENT,
            "{change}"
        );
    }
    assert_eq!(status(json!([])).0, ELARNI_STATUS_INVALID_ARGUMENT);
}
