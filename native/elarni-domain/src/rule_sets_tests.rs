//! A server that stands behind the selected one under rules of its own (rule_sets.rs).
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::model::{PacketBackend, RouteModel, RuntimeOptions};
use crate::profile::{ProfileEndpoint, compile_profile, prepare_config, profile_endpoints};
use crate::profile_tests::node;
use crate::test_support::outbound;

/// A routing profile that sends one name direct and asks one resolver.
fn routes(direct: &str, resolver: &str) -> Value {
    json!({"rules": [{"action": "direct", "domains": [format!("full:{direct}")], "ips": []}],
        "dnsServers": [resolver], "fallbackAction": "proxy"})
}

struct Compiled {
    config: Value,
    failover: Option<Value>,
    left_out: Value,
    endpoints: Vec<ProfileEndpoint>,
}

impl Compiled {
    /// The members after the selected server, as the compile reports them.
    fn members(&self) -> Vec<Value> {
        self.failover.as_ref().map_or(Vec::new(), |failover| {
            failover["members"].as_array().unwrap()[1..].to_vec()
        })
    }

    fn tags(&self) -> Vec<String> {
        self.members()
            .iter()
            .map(|member| member["tag"].as_str().unwrap().to_owned())
            .collect()
    }

    fn sets(&self) -> Vec<Value> {
        self.config["elarniRuleSets"]["sets"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    /// Why each candidate that is not a member was left out, by its place.
    fn reasons(&self) -> BTreeMap<u64, String> {
        self.left_out
            .as_array()
            .unwrap()
            .iter()
            .map(|left| {
                (
                    left["candidate"].as_u64().unwrap(),
                    left["reason"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }
}

fn compile_with(
    profile: Value,
    routes: Option<&Value>,
    runtime: Value,
    preferred_ip: Option<&str>,
) -> Compiled {
    let routes: Option<RouteModel> =
        routes.map(|routes| serde_json::from_value(routes.clone()).unwrap());
    let runtime: RuntimeOptions = serde_json::from_value(runtime).unwrap();
    let compiled = compile_profile(
        profile,
        routes.as_ref(),
        1080,
        PacketBackend::XrayTun,
        1500,
        &runtime,
        preferred_ip.map(|ip| serde_json::from_value(json!(ip)).unwrap()),
    )
    .unwrap();
    let config: Value = serde_json::from_slice(&compiled.config).unwrap();
    assert_whole(&config);
    Compiled {
        config,
        failover: compiled
            .failover
            .map(|failover| serde_json::to_value(failover).unwrap()),
        left_out: serde_json::to_value(&compiled.left_out).unwrap(),
        endpoints: compiled.endpoints,
    }
}

/// Every name a config uses for an outbound is the name of one it has: in the rules and
/// balancers of the tunnel and of each rule set, in the dialers, and in what a rule set says of
/// its servers and DNS outbounds.
fn assert_whole(config: &Value) {
    let outbounds = config["outbounds"].as_array().unwrap();
    let protocol = |tag: &Value| {
        let found: Vec<&Value> = outbounds
            .iter()
            .filter(|outbound| &outbound["tag"] == tag)
            .collect();
        assert_eq!(found.len(), 1, "outbounds tagged {tag}");
        found[0]["protocol"].as_str().unwrap()
    };
    for outbound in outbounds {
        for dialer in crate::profile::outbound_dependencies(outbound) {
            protocol(&json!(dialer));
        }
    }
    let sets = config["elarniRuleSets"]["sets"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut names = BTreeSet::new();
    for set in &sets {
        assert!(names.insert(set["name"].as_str().unwrap()), "{names:?}");
        assert!(!set["members"].as_array().unwrap().is_empty());
        for member in set["members"].as_array().unwrap() {
            assert_ne!(protocol(member), "blackhole");
        }
        for tag in set["dnsOutbounds"].as_object().unwrap().keys() {
            assert_eq!(protocol(&json!(tag)), "dns");
        }
    }
    for routing in std::iter::once(&config["routing"]).chain(sets.iter().map(|set| &set["routing"]))
    {
        let balancers: Vec<&Value> = routing["balancers"]
            .as_array()
            .into_iter()
            .flatten()
            .collect();
        for balancer in &balancers {
            for selector in balancer["selector"].as_array().unwrap() {
                protocol(&json!(
                    selector
                        .as_str()
                        .unwrap()
                        .strip_prefix("elarni-exact:")
                        .unwrap()
                ));
            }
        }
        for rule in routing["rules"].as_array().unwrap() {
            match (rule.get("outboundTag"), rule.get("balancerTag")) {
                (Some(tag), None) => {
                    protocol(tag);
                }
                (None, Some(tag)) => {
                    assert_eq!(
                        balancers
                            .iter()
                            .filter(|balancer| &balancer["tag"] == tag)
                            .count(),
                        1
                    )
                }
                _ => panic!("{rule}"),
            }
        }
    }
}

/// The tunnel a server would be started with by itself.
fn alone(server: Value, routes: Option<&Value>, preferred_ip: Option<&str>) -> Value {
    alone_with(server, routes, json!({}), preferred_ip)
}

fn alone_with(
    server: Value,
    routes: Option<&Value>,
    runtime: Value,
    preferred_ip: Option<&str>,
) -> Value {
    let profile = if server.get("outbounds").is_some() {
        server
    } else {
        json!({"outbounds": [server]})
    };
    compile_with(profile, routes, runtime, preferred_ip).config
}

fn tags(config: &Value) -> BTreeSet<String> {
    config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|outbound| outbound["tag"].as_str().unwrap().to_owned())
        .collect()
}

/// A tunnel's rules with what went to its server sent to the balancer, and its other outbounds
/// under the names `renamed` gives them.
fn led(rules: &Value, server: &str, renamed: &BTreeMap<&str, &str>) -> Value {
    let mut rules = rules.clone();
    for rule in rules.as_array_mut().unwrap() {
        let rule = rule.as_object_mut().unwrap();
        let Some(tag) = rule
            .get("outboundTag")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        if tag == server {
            rule.remove("outboundTag");
            rule.insert("balancerTag".into(), json!("elarni-failover"));
        } else if let Some(name) = renamed.get(tag.as_str()) {
            rule.insert("outboundTag".into(), json!(name));
        }
    }
    rules
}

/// A config with its outbounds after the first in the order of their tags.
fn ordered(mut config: Value) -> Value {
    config["outbounds"].as_array_mut().unwrap()[1..]
        .sort_by_key(|outbound| outbound["tag"].as_str().unwrap().to_owned());
    config
}

fn selected() -> Value {
    json!({"outbounds": [node("proxy", "a.example.com")]})
}

// A candidate whose own tunnel is the tunnel that runs stands in as a backup of layer 1 did: an
// outbound behind the balancer, no rule set. The tunnel is the one `failoverServers` gave.
#[test]
fn a_candidate_under_the_tunnels_own_rules_stands_in_without_a_rule_set() {
    // Alone, and under a routing profile whose DNS outranks a profile's own.
    let mut rules = routes("one.test", "1.1.1.1");
    rules["dnsPolicy"] =
        json!({"remote": {"address": "198.51.100.53"}, "domestic": {"address": "203.0.113.53"}});
    let profile = |host: &str| {
        json!({"outbounds": [node("proxy", host)], "dns": {"servers": ["9.9.9.9"],
            "hosts": {"kept.test": "10.0.0.1"}}})
    };
    // A profile whose hosts say where its own server is.
    let pinned = |host: &str| {
        let mut pinned = profile(host);
        pinned["dns"]["hosts"][format!("full:{host}")] = json!("127.0.0.9");
        pinned
    };
    for routing in [None, Some(&rules)] {
        let candidates = json!([
            {"server": profile("b.example.com"), "routes": routing},
            {"server": profile("c.example.com"), "routes": routing}]);
        let taken = compile_with(
            profile("a.example.com"),
            routing,
            json!({"failoverCandidates": candidates}),
            None,
        );
        let backups = compile_with(
            profile("a.example.com"),
            routing,
            json!({"failoverServers": [profile("b.example.com"), profile("c.example.com")]}),
            None,
        );
        assert_eq!(backups.members().len(), 2);
        assert_eq!(taken.tags(), backups.tags());
        assert_eq!(
            taken.members(),
            [
                json!({"tag": taken.tags()[0], "candidate": 0}),
                json!({"tag": taken.tags()[1], "candidate": 1}),
            ]
        );
        assert!(taken.config.get("elarniRuleSets").is_none());
        assert_eq!(
            ordered(taken.config.clone()),
            ordered(backups.config.clone())
        );
        assert_eq!(taken.left_out, json!([]));
        assert_eq!(
            taken.config["dns"],
            alone(profile("a.example.com"), routing, None)["dns"]
        );
        // A server whose profile says something else of another name runs under its own hosts.
        let mut other = profile("d.example.com");
        other["dns"]["hosts"]["kept.test"] = json!("10.0.0.2");
        let taken = compile_with(
            profile("a.example.com"),
            routing,
            json!({"failoverCandidates": [{"server": other, "routes": routing}]}),
            None,
        );
        assert_eq!(taken.sets().len(), 1, "{:?}", taken.left_out);
        assert_eq!(taken.sets()[0]["dns"]["hosts"]["kept.test"], "10.0.0.2");
        assert_eq!(taken.config["dns"]["hosts"]["kept.test"], "10.0.0.1");
        // Behind a backup of the old kind.
        let both = |backup: Value| {
            compile_with(
                profile("a.example.com"),
                routing,
                json!({"failoverServers": [backup],
                    "failoverCandidates": [{"server": profile("c.example.com"), "routes": routing}]}),
                None,
            )
        };
        let plain = both(profile("b.example.com"));
        assert!(plain.sets().is_empty(), "{:?}", plain.left_out);
        assert_eq!(
            plain.members(),
            [
                json!({"tag": plain.tags()[0], "server": 0}),
                json!({"tag": plain.tags()[1], "candidate": 0}),
            ]
        );
        // One whose hosts say where its own server is keeps that address for itself: the
        // tunnel's DNS does not answer the name, and the candidate still shares it.
        let kept = both(pinned("b.example.com"));
        assert!(kept.sets().is_empty(), "{:?}", kept.left_out);
        assert_eq!(
            kept.config["dns"],
            alone(profile("a.example.com"), routing, None)["dns"]
        );
        assert_eq!(
            kept.config["elarniFailoverHosts"][&kept.tags()[0]],
            json!({"b.example.com": ["127.0.0.9"]})
        );
        assert_eq!(
            kept.members(),
            [
                json!({"tag": kept.tags()[0], "server": 0}),
                json!({"tag": kept.tags()[1], "candidate": 0}),
            ]
        );
    }
}

// A candidate whose own tunnel has other rules and another DNS brings them as a rule set: the
// routing and DNS sections its tunnel would have started with, its rules led to the balancer.
// The tunnel's own sections stay those of the selected server.
#[test]
fn a_candidate_under_other_rules_brings_its_rule_set() {
    let (own, other) = (routes("one.test", "1.1.1.1"), routes("two.test", "8.8.8.8"));
    let compiled = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": [{"server": node("b", "b.example.com"), "routes": other}]}),
        None,
    );
    let member = compiled.tags().remove(0);
    assert_eq!(
        compiled.failover.as_ref().unwrap()["members"],
        json!([{"tag": "proxy"}, {"tag": member, "candidate": 0, "set": "elarni-rules-1"}])
    );
    assert_eq!(
        compiled.failover.as_ref().unwrap()["balancer"],
        "elarni-failover"
    );
    let sets = compiled.sets();
    assert_eq!(sets.len(), 1);
    let (set, its) = (
        &sets[0],
        alone(node("b", "b.example.com"), Some(&other), None),
    );
    assert_eq!(set["name"], "elarni-rules-1");
    assert_eq!(set["members"], json!([member]));
    assert_eq!(set["dns"], its["dns"]);
    assert_eq!(
        set["routing"]["rules"],
        led(&its["routing"]["rules"], "b", &BTreeMap::new())
    );
    assert_eq!(
        set["routing"]["domainStrategy"],
        its["routing"]["domainStrategy"]
    );
    assert_eq!(
        set["routing"]["balancers"],
        json!([{"tag": "elarni-failover", "selector": [format!("elarni-exact:{member}")]}])
    );
    // Its DNS outbound sends what it does not answer to its own resolver.
    assert_eq!(
        its["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["protocol"] == "dns")
            .count(),
        1
    );
    assert_eq!(
        set["dnsOutbounds"],
        json!({"elarni-dns": outbound(&its, "elarni-dns")["settings"]})
    );
    assert_eq!(set["dnsOutbounds"]["elarni-dns"]["address"], "8.8.8.8");
    assert_eq!(set.as_object().unwrap().len(), 5, "{set}");
    // Its server is the outbound its own tunnel has, under the member's name.
    let mut server = outbound(&its, "b").clone();
    server["tag"] = json!(member);
    assert_eq!(outbound(&compiled.config, &member), &server);
    // The tunnel's own sections are the selected server's, led to the balancer.
    let base = alone(selected(), Some(&own), None);
    assert_eq!(compiled.config["dns"], base["dns"]);
    assert_eq!(
        compiled.config["routing"]["rules"],
        led(&base["routing"]["rules"], "proxy", &BTreeMap::new())
    );
    assert_eq!(
        compiled.config["routing"]["balancers"],
        json!([{"tag": "elarni-failover", "selector": ["elarni-exact:proxy"]}])
    );
    let mut expected = tags(&base);
    expected.insert(member.clone());
    assert_eq!(tags(&compiled.config), expected);
    for key in ["inbounds", "policy", "stats", "log"] {
        assert_eq!(compiled.config[key], base[key], "{key}");
    }
    assert_eq!(compiled.left_out, json!([]));
    // Every server's address is resolved before the start.
    for host in ["a.example.com", "b.example.com"] {
        assert!(
            compiled
                .endpoints
                .iter()
                .any(|endpoint| endpoint.physical && endpoint.host == host),
            "{host}"
        );
    }
}

// Servers whose tunnels are the same share one rule set; the order the app gave stays the
// order they are tried in, whatever rules each runs under. A server whose profile says where it
// is has that said under rules of its own only.
#[test]
fn candidates_under_the_same_other_rules_share_a_rule_set() {
    let (own, other, third) = (
        routes("one.test", "1.1.1.1"),
        routes("two.test", "8.8.8.8"),
        routes("three.test", "8.8.8.8"),
    );
    let pinned = |host: &str, address: &str| json!({"outbounds": [node("proxy", host)], "dns": {"hosts": {host: address}}});
    let compiled = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": [
            {"server": node("b", "b.example.com"), "routes": other},
            {"server": node("c", "c.example.com"), "routes": own},
            {"server": node("d", "d.example.com"), "routes": other},
            {"server": node("e", "e.example.com"), "routes": third},
            {"server": pinned("f.example.com", "127.0.0.6"), "routes": other}]}),
        None,
    );
    let members = compiled.tags();
    assert_eq!(members.len(), 5);
    assert_eq!(
        compiled.members(),
        [
            json!({"tag": members[0], "candidate": 0, "set": "elarni-rules-1"}),
            json!({"tag": members[1], "candidate": 1}),
            json!({"tag": members[2], "candidate": 2, "set": "elarni-rules-1"}),
            json!({"tag": members[3], "candidate": 3, "set": "elarni-rules-2"}),
            json!({"tag": members[4], "candidate": 4, "set": "elarni-rules-3"}),
        ]
    );
    let sets = compiled.sets();
    assert_eq!(sets.len(), 3);
    assert_eq!(sets[0]["members"], json!([members[0], members[2]]));
    assert_eq!(sets[1]["members"], json!([members[3]]));
    assert_eq!(sets[2]["members"], json!([members[4]]));
    assert_eq!(sets[0]["routing"]["rules"], sets[2]["routing"]["rules"]);
    // The first server of a set is the one its balancer holds.
    assert_eq!(
        sets[0]["routing"]["balancers"][0]["selector"],
        json!([format!("elarni-exact:{}", members[0])])
    );
    assert_eq!(sets[2]["dns"]["hosts"]["f.example.com"], "127.0.0.6");
    // And no other rules know it.
    for hosts in [
        &compiled.config["dns"]["hosts"],
        &sets[0]["dns"]["hosts"],
        &sets[1]["dns"]["hosts"],
    ] {
        assert!(hosts.get("f.example.com").is_none());
    }
    let addresses = |host: &str| {
        compiled
            .endpoints
            .iter()
            .find(|endpoint| endpoint.host == host)
            .unwrap()
            .addresses
            .clone()
    };
    assert_eq!(addresses("f.example.com"), ["127.0.0.6"]);
    assert!(addresses("b.example.com").is_empty());
    assert!(addresses("e.example.com").is_empty());
}

// A candidate with another IP preference dials direct traffic otherwise: its tunnel's direct
// outbound is not the tunnel's own, and it comes with the rule set under a name of its own.
// Two rule sets that need the same outbound share it.
#[test]
fn an_outbound_that_differs_comes_with_the_rule_set() {
    let (own, other) = (routes("one.test", "1.1.1.1"), routes("two.test", "1.1.1.1"));
    let compiled = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": [
            {"server": node("b", "b.example.com"), "routes": own, "preferredIp": "ipv6"},
            {"server": node("c", "c.example.com"), "routes": other, "preferredIp": "ipv6"}]}),
        Some("ipv4"),
    );
    let (base, its) = (
        alone(selected(), Some(&own), Some("ipv4")),
        alone(node("b", "b.example.com"), Some(&own), Some("ipv6")),
    );
    assert_ne!(
        outbound(&base, "elarni-direct"),
        outbound(&its, "elarni-direct")
    );
    let sets = compiled.sets();
    assert_eq!(sets.len(), 2, "{:?}", compiled.left_out);
    let direct = sets[0]["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["domain"] == json!(["full:one.test"]))
        .unwrap()["outboundTag"]
        .as_str()
        .unwrap()
        .to_owned();
    let name = direct.strip_prefix("elarni-set-").unwrap();
    assert!(
        name.len() == 16 && name.chars().all(|digit| digit.is_ascii_hexdigit()),
        "{direct}"
    );
    let mut copy = outbound(&its, "elarni-direct").clone();
    copy["tag"] = json!(direct);
    assert_eq!(outbound(&compiled.config, &direct), &copy);
    assert_eq!(
        outbound(&compiled.config, "elarni-direct"),
        outbound(&base, "elarni-direct")
    );
    assert_eq!(
        sets[0]["routing"]["rules"],
        led(
            &its["routing"]["rules"],
            "b",
            &BTreeMap::from([("elarni-direct", direct.as_str())])
        )
    );
    assert_eq!(sets[0]["dns"]["queryStrategy"], its["dns"]["queryStrategy"]);
    assert_ne!(
        sets[0]["dns"]["queryStrategy"],
        compiled.config["dns"]["queryStrategy"]
    );
    // The second rule set sends its direct traffic to the same outbound.
    let copies: Vec<String> = tags(&compiled.config)
        .into_iter()
        .filter(|tag| tag.starts_with("elarni-set-"))
        .collect();
    assert_eq!(copies, std::slice::from_ref(&direct));
    assert!(
        sets[1]["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["domain"] == json!(["full:two.test"])
                && rule["outboundTag"] == direct.as_str())
    );
    // Each server dials as its own tunnel does.
    for (member, host) in compiled
        .tags()
        .iter()
        .zip(["b.example.com", "c.example.com"])
    {
        let mut server = outbound(&alone(node("x", host), Some(&own), Some("ipv6")), "x").clone();
        server["tag"] = json!(member);
        assert_eq!(outbound(&compiled.config, member), &server);
    }
}

// A server dials as its own tunnel does: through the fragments of the running tunnel when they
// are its own, through a copy of its own otherwise.
#[test]
fn a_server_dials_through_the_fragments_of_its_own_tunnel() {
    let own = routes("one.test", "1.1.1.1");
    let fragments = || json!({"fragmentationEnabled": true});
    let mut runtime = fragments();
    runtime["failoverCandidates"] = json!([
        {"server": node("b", "b.example.com"), "routes": own, "preferredIp": "ipv4"},
        {"server": node("c", "c.example.com"), "routes": own, "preferredIp": "ipv6"}]);
    let compiled = compile_with(selected(), Some(&own), runtime, Some("ipv4"));
    let members = compiled.tags();
    assert_eq!(members.len(), 2, "{:?}", compiled.left_out);
    let dialer = |tag: &str| {
        outbound(&compiled.config, tag)["streamSettings"]["sockopt"]["dialerProxy"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(dialer("proxy"), "elarni-fragment-0");
    assert_eq!(dialer(&members[0]), "elarni-fragment-0");
    assert_eq!(compiled.members()[0].get("set"), None);
    let copy = dialer(&members[1]);
    assert!(copy.starts_with("elarni-set-"), "{copy}");
    let its = alone_with(
        node("c", "c.example.com"),
        Some(&own),
        fragments(),
        Some("ipv6"),
    );
    let mut fragment = outbound(&its, "elarni-fragment-0").clone();
    assert_ne!(&fragment, outbound(&compiled.config, "elarni-fragment-0"));
    fragment["tag"] = json!(copy);
    assert_eq!(outbound(&compiled.config, &copy), &fragment);
    let mut server = outbound(&its, "c").clone();
    server["tag"] = json!(members[1]);
    server["streamSettings"]["sockopt"]["dialerProxy"] = json!(copy);
    assert_eq!(outbound(&compiled.config, &members[1]), &server);
}

// Two accounts on one server are two servers; their outbounds are named after the settings
// without the secrets, so the second takes a suffix.
#[test]
fn two_accounts_on_one_server_are_two_servers() {
    let (own, other) = (routes("one.test", "1.1.1.1"), routes("two.test", "8.8.8.8"));
    let mut second = node("b", "b.example.com");
    second["settings"]["id"] = json!("00000000-0000-4000-8000-000000000002");
    let compiled = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": [
            {"server": node("b", "b.example.com"), "routes": own},
            {"server": second, "routes": other}]}),
        None,
    );
    let members = compiled.tags();
    assert_eq!(members.len(), 2, "{:?}", compiled.left_out);
    assert_eq!(members[1], format!("{}-1", members[0]));
    let id = |tag: &str| outbound(&compiled.config, tag)["settings"]["id"].clone();
    assert_eq!(id(&members[0]), "00000000-0000-4000-8000-000000000001");
    assert_eq!(id(&members[1]), "00000000-0000-4000-8000-000000000002");
    assert_eq!(compiled.sets()[0]["members"], json!([members[1]]));
}

// What a core has one of on the side of the selected server keeps every candidate out, as it
// does on a candidate's side.
#[test]
fn what_the_selected_server_has_one_of_keeps_candidates_out() {
    let own = routes("one.test", "1.1.1.1");
    let candidates =
        json!({"failoverCandidates": [{"server": node("b", "b.example.com"), "routes": own}]});
    for (key, value, reason) in [
        (
            "observatory",
            json!({"subjectSelector": ["proxy"]}),
            "observatory",
        ),
        (
            "burstObservatory",
            json!({"subjectSelector": ["proxy"]}),
            "observatory",
        ),
        (
            "policy",
            json!({"levels": {"0": {"handshake": 2}}}),
            "settings",
        ),
    ] {
        let mut profile = selected();
        profile[key] = value;
        let compiled = compile_with(profile.clone(), Some(&own), candidates.clone(), None);
        assert_eq!(
            compiled.reasons(),
            BTreeMap::from([(0, reason.to_owned())]),
            "{key}"
        );
        assert!(compiled.failover.is_none());
        assert_eq!(
            compiled.config,
            compile_with(profile, Some(&own), json!({}), None).config
        );
    }
}

// What a candidate's own profile sends to an outbound of its own comes with its rule set; an
// outbound the tunnel has under the same name and settings is the tunnel's.
#[test]
fn a_profiles_own_outbounds_come_with_its_rule_set() {
    let direct =
        json!({"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}});
    let provider = json!({"outbounds": [node("proxy", "b.example.com"), direct],
        "routing": {"rules": [{"type": "field", "domain": ["domain:example.org"], "outboundTag": "direct"}]}});
    let compiled = compile_with(
        selected(),
        None,
        json!({"failoverCandidates": [{"server": provider}]}),
        None,
    );
    let sets = compiled.sets();
    assert_eq!(sets.len(), 1, "{:?}", compiled.left_out);
    let rule = sets[0]["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["domain"] == json!(["domain:example.org"]))
        .unwrap();
    let copy = rule["outboundTag"].as_str().unwrap();
    assert!(copy.starts_with("elarni-set-"), "{copy}");
    let mut expected = direct.clone();
    expected["tag"] = json!(copy);
    assert_eq!(outbound(&compiled.config, copy), &expected);
    // The selected server's profile has that very outbound: the rule set names it as it is.
    let compiled = compile_with(
        json!({"outbounds": [node("proxy", "a.example.com"), direct]}),
        None,
        json!({"failoverCandidates": [{"server": provider}]}),
        None,
    );
    let sets = compiled.sets();
    assert_eq!(sets.len(), 1, "{:?}", compiled.left_out);
    assert!(
        sets[0]["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["domain"] == json!(["domain:example.org"])
                && rule["outboundTag"] == "direct")
    );
    assert!(
        tags(&compiled.config)
            .iter()
            .all(|tag| !tag.starts_with("elarni-set-"))
    );
    // An outbound the tunnel has too, dialing through one the tunnel has otherwise: both come
    // with the rule set, and the copy dials through the copy.
    let through = |host: &str, packets: &str| {
        json!({"outbounds": [node("proxy", host),
            {"tag": "out", "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": "split"}}},
            {"tag": "split", "protocol": "freedom", "settings": {"fragment":
                {"packets": packets, "length": "10-20", "interval": "10-20"}}}],
            "routing": {"rules": [{"type": "field", "domain": ["domain:example.org"], "outboundTag": "out"}]}})
    };
    let compiled = compile_with(
        through("a.example.com", "tlshello"),
        None,
        json!({"failoverCandidates": [{"server": through("b.example.com", "1-3")}]}),
        None,
    );
    let sets = compiled.sets();
    assert_eq!(sets.len(), 1, "{:?}", compiled.left_out);
    let target = |rules: &Value| {
        rules
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["domain"] == json!(["domain:example.org"]))
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let out = target(&sets[0]["routing"]["rules"]);
    assert!(out.starts_with("elarni-set-"), "{out}");
    let split = outbound(&compiled.config, &out)["streamSettings"]["sockopt"]["dialerProxy"]
        .as_str()
        .unwrap();
    assert!(split.starts_with("elarni-set-") && split != out, "{split}");
    assert_eq!(
        outbound(&compiled.config, split)["settings"]["fragment"]["packets"],
        "1-3"
    );
    assert_eq!(target(&compiled.config["routing"]["rules"]), "out");
    assert_eq!(
        outbound(&compiled.config, "out")["streamSettings"]["sockopt"]["dialerProxy"],
        "split"
    );
    assert_eq!(
        outbound(&compiled.config, "split")["settings"]["fragment"]["packets"],
        "tlshello"
    );
}

// A candidate that cannot stand in is left out with the reason, and the others keep their
// place. None of them keeps the selected server from starting.
#[test]
fn a_candidate_that_cannot_stand_in_is_left_out_with_a_reason() {
    let own = routes("one.test", "1.1.1.1");
    let mut chained = node("hop", "hop.example.com");
    chained["streamSettings"]["sockopt"] = json!({"dialerProxy": "direct"});
    let direct = json!({"tag": "direct", "protocol": "freedom", "settings": {}});
    let fake = {
        let mut routes = own.clone();
        routes["fakeDns"] = json!(true);
        routes
    };
    let geo = {
        let mut routes = own.clone();
        routes["rules"][0]["domains"] = json!(["geosite:cn"]);
        routes
    };
    let unresolved = json!({"rules": [], "dnsServers": []});
    let with = |key: &str, value: Value| {
        let mut profile = json!({"outbounds": [node("proxy", "x.example.com")]});
        profile[key] = value;
        profile
    };
    let candidates = json!([
        {"server": node("same", "a.example.com"), "routes": own},
        {"server": {"outbounds": [chained, direct]}, "routes": own},
        {"server": direct, "routes": own},
        {"server": {"outbounds": [node("one", "one.example.com"), node("two", "two.example.com")],
            "routing": {"rules": [{"type": "field", "port": "443", "outboundTag": "two"}]}}, "routes": own},
        {"server": node("u", "u.example.com"), "routes": unresolved},
        {"server": node("f", "f.example.com"), "routes": fake},
        {"server": with("policy", json!({"levels": {"0": {"handshake": 2}}})), "routes": own},
        {"server": with("observatory", json!({"subjectSelector": ["proxy"]})), "routes": own},
        {"server": node("g", "g.example.com"), "routes": geo},
        {"server": with("routing", json!({"script": "return 'direct'"})), "routes": own},
        {"server": {"outbounds": [node("proxy", "t.example.com"),
            {"tag": "relay", "protocol": "freedom", "settings": {"redirect": "203.0.113.5:443"}}],
            "routing": {"rules": [{"type": "field", "port": "25", "outboundTag": "relay"}]}}, "routes": own},
        {"server": {"outbounds": [node("proxy", "p.example.com"), {"tag": "elarni-x", "protocol": "freedom", "settings": {}}]},
            "routes": own},
        {"server": node("g", "g.example.com"), "routes": geo, "sameGeofiles": true},
        {"server": node("again", "g.example.com"), "routes": own},
        {"server": node("b", "b.example.com"), "routes": own},
    ]);
    let compiled = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": candidates}),
        None,
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from(
            [
                (0, "sameServer"),
                (1, "noClient"),
                (2, "noClient"),
                (3, "choosesAmongServers"),
                (4, "invalid"),
                (5, "fakeDns"),
                (6, "settings"),
                (7, "observatory"),
                (8, "geofiles"),
                (9, "invalid"),
                (10, "endpoint"),
                (11, "tags"),
                (13, "sameServer"),
            ]
            .map(|(place, reason)| (place, reason.to_owned()))
        )
    );
    let members = compiled.tags();
    assert_eq!(
        compiled.members(),
        [
            json!({"tag": members[0], "candidate": 12, "set": "elarni-rules-1"}),
            json!({"tag": members[1], "candidate": 14}),
        ]
    );
    // What was left out left nothing behind.
    let hosts: BTreeSet<&str> = compiled
        .endpoints
        .iter()
        .map(|endpoint| endpoint.host.as_str())
        .collect();
    assert_eq!(
        hosts,
        BTreeSet::from(["a.example.com", "b.example.com", "g.example.com"])
    );
    assert_eq!(compiled.sets().len(), 1);
    assert!(
        tags(&compiled.config)
            .iter()
            .all(|tag| !tag.starts_with("elarni-set-"))
    );
    // With none that can stand in the tunnel is the one without candidates.
    let none = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": candidates.as_array().unwrap()[..12]}),
        None,
    );
    assert!(none.failover.is_none());
    assert_eq!(none.config, alone(selected(), Some(&own), None));
    assert_eq!(none.reasons().len(), 12);
    // Nothing stands in for a selected server whose profile chooses among its servers.
    let chooses = compile_with(
        json!({"outbounds": [node("one", "one.example.com"), node("two", "two.example.com")],
            "routing": {"rules": [{"type": "field", "port": "443", "outboundTag": "two"}]}}),
        Some(&own),
        json!({"failoverCandidates": [{"server": node("b", "b.example.com"), "routes": own}]}),
        None,
    );
    assert!(chooses.failover.is_none());
    assert_eq!(
        chooses.reasons(),
        BTreeMap::from([(0, "selected".to_owned())])
    );
}

// The settings of the DNS outbound are part of what a server runs under: a server whose tunnel
// differs from another's in them alone does not share its rules.
#[test]
fn servers_that_differ_in_the_dns_outbound_alone_do_not_share_rules() {
    let profile = |host: &str, resolver: &str| json!({"outbounds": [node("proxy", host)], "dns": {"tag": "first", "servers": [resolver]}});
    let compiled = compile_with(
        profile("a.example.com", "9.9.9.9"),
        None,
        json!({"failoverCandidates": [
            // The selected server's tunnel, but its DNS outbound checks IPv6.
            {"server": profile("b.example.com", "9.9.9.9"), "preferredIp": "automatic"},
            {"server": profile("c.example.com", "8.8.4.4"), "preferredIp": "ipv4"},
            {"server": profile("d.example.com", "8.8.4.4"), "preferredIp": "automatic"},
            {"server": profile("e.example.com", "8.8.4.4"), "preferredIp": "ipv4"}]}),
        Some("ipv4"),
    );
    assert_eq!(compiled.left_out, json!([]));
    let members = compiled.members();
    let of: Vec<&str> = members
        .iter()
        .map(|member| member["set"].as_str().unwrap())
        .collect();
    assert_eq!(
        of,
        [
            "elarni-rules-1",
            "elarni-rules-2",
            "elarni-rules-3",
            "elarni-rules-2"
        ]
    );
    let sets = compiled.sets();
    // Nothing else tells the first from the tunnel's own rules, or the third from the second.
    let rules = |routing: &Value| {
        let mut routing = routing.clone();
        routing.as_object_mut().unwrap().remove("balancers");
        routing
    };
    assert_eq!(sets[0]["dns"], compiled.config["dns"]);
    assert_eq!(
        rules(&sets[0]["routing"]),
        rules(&compiled.config["routing"])
    );
    assert_eq!(sets[1]["dns"], sets[2]["dns"]);
    assert_eq!(rules(&sets[1]["routing"]), rules(&sets[2]["routing"]));
    let settings = |set: usize| &sets[set]["dnsOutbounds"]["elarni-dns"];
    assert_eq!(settings(0)["address"], "9.9.9.9");
    assert_eq!(settings(0)["checkIPv6"], true);
    assert_eq!(settings(1)["address"], "8.8.4.4");
    assert!(settings(1).get("checkIPv6").is_none());
    assert_eq!(settings(2)["address"], "8.8.4.4");
    assert_eq!(settings(2)["checkIPv6"], true);
}

// A profile that inherits a provider's DNS under another tag forwards its DNS outbound's
// queries by a loopback of that tag. The tunnel has one DNS outbound and one loopback behind
// it: such a candidate is left out. So is one whose FakeDNS pool follows another IP family.
#[test]
fn a_candidate_whose_dns_path_differs_is_left_out() {
    let dns = |tag: &str| json!({"tag": tag, "servers": ["9.9.9.9"]});
    let profile = |host: &str, dns: Value| json!({"outbounds": [node("proxy", host)], "dns": dns});
    let compiled = compile_with(
        profile("a.example.com", dns("first")),
        None,
        json!({"failoverCandidates": [
            {"server": profile("b.example.com", dns("second"))},
            {"server": profile("c.example.com", json!({"tag": "first", "servers": ["8.8.4.4"]}))},
            // Geodata read by a DNS section is geodata read: in a server's names, in the hosts.
            {"server": profile("d.example.com", json!({"tag": "first",
                "servers": ["9.9.9.9", {"address": "8.8.4.4", "domains": ["geosite:cn"]}]}))},
            {"server": profile("e.example.com", json!({"tag": "first", "servers": ["9.9.9.9"],
                "hosts": {"geosite:category-ads": "127.0.0.1"}}))}]}),
        None,
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([
            (0, "dnsOutbound".to_owned()),
            (2, "geofiles".to_owned()),
            (3, "geofiles".to_owned())
        ])
    );
    assert_eq!(compiled.sets().len(), 1);
    assert_eq!(
        compiled.sets()[0]["dnsOutbounds"]["elarni-dns"]["address"],
        "8.8.4.4"
    );
    let fake = {
        let mut routes = routes("one.test", "1.1.1.1");
        routes["fakeDns"] = json!(true);
        routes
    };
    let compiled = compile_with(
        selected(),
        Some(&fake),
        json!({"failoverCandidates": [
            {"server": node("b", "b.example.com"), "routes": fake, "preferredIp": "ipv6"},
            {"server": node("c", "c.example.com"), "routes": fake, "preferredIp": "ipv4"}]}),
        Some("ipv4"),
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([(0, "fakeDns".to_owned())])
    );
    assert_eq!(compiled.members().len(), 1);
}

// A provider's DNS without a tag of its own forwards its DNS outbound's queries as a compiled
// DNS does: either server stands in for the other, under a rule set with its own DNS.
#[test]
fn an_inherited_untagged_dns_and_a_compiled_one_stand_in_for_each_other() {
    let inherited =
        |host: &str| json!({"outbounds": [node("proxy", host)], "dns": {"servers": ["9.9.9.9"]}});
    let compiled_dns = |host: &str| json!({"outbounds": [node("proxy", host)]});
    for (tunnel, candidate, its_resolver) in [
        (
            inherited("a.example.com"),
            compiled_dns("b.example.com"),
            "1.1.1.1",
        ),
        (
            compiled_dns("a.example.com"),
            inherited("b.example.com"),
            "9.9.9.9",
        ),
    ] {
        let compiled = compile_with(
            tunnel,
            None,
            json!({"failoverCandidates": [{"server": candidate}]}),
            None,
        );
        assert_eq!(compiled.left_out, json!([]));
        let members = compiled.members();
        assert_eq!(members.len(), 1);
        let sets = compiled.sets();
        assert_eq!(sets.len(), 1);
        assert_eq!(members[0]["set"], sets[0]["name"]);
        assert_eq!(
            sets[0]["dnsOutbounds"]["elarni-dns"]["address"],
            its_resolver
        );
        assert_eq!(compiled.config["dns"]["tag"], "elarni-dns-client");
        assert_eq!(sets[0]["dns"]["tag"], compiled.config["dns"]["tag"]);
    }
}

// A provider's DNS with a tag of its own keeps it, as its rules may name it: a server whose DNS
// is compiled still needs a restart to stand in for it.
#[test]
fn an_inherited_dns_with_its_own_tag_still_needs_a_restart() {
    let compiled = compile_with(
        json!({"outbounds": [node("proxy", "a.example.com")],
            "dns": {"tag": "provider-dns", "servers": ["9.9.9.9"]}}),
        None,
        json!({"failoverCandidates": [
            {"server": {"outbounds": [node("proxy", "b.example.com")]}}]}),
        None,
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([(0, "dnsOutbound".to_owned())])
    );
    assert_eq!(compiled.config["dns"]["tag"], "provider-dns");
}

// The list is as long as the selector's, and the tunnel as large as the caller can hand on.
#[test]
fn candidates_beyond_the_limits_are_left_out() {
    let own = routes("one.test", "1.1.1.1");
    let candidates: Vec<Value> = (0..10)
        .map(|index| json!({"server": node("x", &format!("s{index}.example.com")), "routes": own}))
        .collect();
    let compiled = compile_with(
        selected(),
        Some(&own),
        json!({"failoverServers": [node("old", "old.example.com")], "failoverCandidates": candidates}),
        None,
    );
    assert_eq!(compiled.members().len(), 8);
    assert_eq!(compiled.members()[0]["server"], 0);
    assert_eq!(compiled.members()[7]["candidate"], 6);
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([
            (7, "limit".to_owned()),
            (8, "limit".to_owned()),
            (9, "limit".to_owned())
        ])
    );
    // A rule set is charged before it is taken: the second one does not fit.
    let other = |name: &str| routes(name, "8.8.8.8");
    let candidates = json!([
        {"server": node("b", "b.example.com"), "routes": other("two.test")},
        {"server": node("c", "c.example.com"), "routes": other("three.test")},
        {"server": node("d", "d.example.com"), "routes": other("two.test")}]);
    let all = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": candidates}),
        None,
    );
    assert_eq!(all.sets().len(), 2);
    let size = |config: &Value| serde_json::to_vec(config).unwrap().len();
    let one = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": candidates.as_array().unwrap()[..1]}),
        None,
    );
    let budget = size(&one.config) + (size(&all.config) - size(&one.config)) / 2;
    let fitted = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": candidates, "failoverBudget": {"configBytes": budget, "outbounds": 1024}}),
        None,
    );
    assert_eq!(fitted.reasons(), BTreeMap::from([(1, "budget".to_owned())]));
    assert_eq!(fitted.sets().len(), 1);
    assert_eq!(fitted.sets()[0]["members"].as_array().unwrap().len(), 2);
    assert!(
        size(&fitted.config) <= budget,
        "{} over {budget}",
        size(&fitted.config)
    );
    let outbounds = one.config["outbounds"].as_array().unwrap().len();
    let fitted = compile_with(
        selected(),
        Some(&own),
        json!({"failoverCandidates": candidates, "failoverBudget": {"configBytes": 8 << 20, "outbounds": outbounds}}),
        None,
    );
    assert_eq!(
        fitted.reasons(),
        BTreeMap::from([(1, "budget".to_owned()), (2, "budget".to_owned())])
    );
}

// Two servers that connect to one name, each with its own profile's address for it: each is
// resolved by the hosts of its own rules, at the start and when the config is prepared.
#[test]
fn a_member_is_resolved_by_the_hosts_of_its_own_rule_set() {
    let server = |port: u16, address: &str, resolver: &str| {
        let mut outbound = node("proxy", "shared.example.com");
        outbound["settings"]["port"] = json!(port);
        json!({"outbounds": [outbound],
            "dns": {"servers": [resolver], "hosts": {"shared.example.com": address}}})
    };
    let compiled = compile_with(
        server(443, "10.0.0.1", "9.9.9.9"),
        None,
        json!({"failoverCandidates": [
            {"server": server(8443, "10.0.0.2", "8.8.4.4")},
            {"server": server(9443, "10.0.0.3", "8.8.8.8")}]}),
        None,
    );
    // The same rules under another DNS are another rule set.
    assert_eq!(compiled.sets().len(), 2, "{:?}", compiled.left_out);
    assert_eq!(
        compiled.sets()[0]["routing"]["rules"],
        compiled.sets()[1]["routing"]["rules"]
    );
    let addresses: BTreeMap<u16, Vec<String>> = compiled
        .endpoints
        .iter()
        .map(|endpoint| (endpoint.port, endpoint.addresses.clone()))
        .collect();
    assert_eq!(
        addresses,
        BTreeMap::from([
            (443, vec!["10.0.0.1".to_owned()]),
            (8443, vec!["10.0.0.2".to_owned()]),
            (9443, vec!["10.0.0.3".to_owned()])
        ])
    );
    assert_eq!(
        compiled.config["dns"]["hosts"]["shared.example.com"],
        "10.0.0.1"
    );
    assert_eq!(
        compiled.sets()[0]["dns"]["hosts"]["shared.example.com"],
        "10.0.0.2"
    );
    // The config says the same by itself, as the apps read it back.
    let read: BTreeMap<u16, Vec<String>> = profile_endpoints(&compiled.config)
        .unwrap()
        .into_iter()
        .map(|endpoint| (endpoint.port, endpoint.addresses))
        .collect();
    assert_eq!(read, addresses);
    // A member whose address is not found is a closed outbound the selector never takes; its
    // rule set and both balancers stand.
    let member = compiled.tags().remove(0);
    let path = compiled
        .endpoints
        .iter()
        .find(|endpoint| endpoint.port == 8443)
        .unwrap()
        .address_path
        .clone();
    // The apps give each address by its place: one name has an address for each server here.
    let resolved: BTreeMap<String, String> = compiled
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.port != 8443)
        .map(|endpoint| (endpoint.address_path.clone(), endpoint.addresses[0].clone()))
        .collect();
    let prepared = prepare_config(
        compiled.config.clone(),
        &resolved,
        &BTreeSet::from([path]),
        false,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(
        outbound(&prepared, &compiled.tags()[1])["settings"]["address"],
        "10.0.0.3"
    );
    assert_eq!(outbound(&prepared, &member)["protocol"], "blackhole");
    assert_eq!(
        outbound(&prepared, "proxy")["settings"]["address"],
        "10.0.0.1"
    );
    // The failed member's empty rule set is cleaned out of elarniRuleSets while the surviving
    // member's rule set and top-level routing stand.
    let sets = prepared["elarniRuleSets"]["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0], compiled.config["elarniRuleSets"]["sets"][1]);
    assert_eq!(prepared["routing"], compiled.config["routing"]);
}

// What a server's own hosts say of its name answers every program's question for that name, so
// it is said only while the tunnel is on that server: a server runs under the DNS of its own
// tunnel, whole, and its hosts join no DNS another server runs under. A profile of another
// subscription cannot answer a name for the selected server's tunnel.
#[test]
fn a_servers_own_hosts_answer_only_under_its_own_rules() {
    let server = |host: &str, port: u16, address: Option<&str>| {
        let mut outbound = node("proxy", host);
        outbound["settings"]["port"] = json!(port);
        let mut dns = json!({"servers": ["9.9.9.9"]});
        if let Some(address) = address {
            dns["hosts"] = json!({host: address});
        }
        json!({"outbounds": [outbound], "dns": dns})
    };
    let check = |selected: Value, candidates: Vec<Value>, want: &[Option<&str>]| {
        let listed: Vec<Value> = candidates
            .iter()
            .map(|candidate| json!({"server": candidate}))
            .collect();
        let compiled = compile_with(
            selected.clone(),
            None,
            json!({"failoverCandidates": listed}),
            None,
        );
        assert_eq!(compiled.left_out, json!([]));
        let members = compiled.members();
        let sets: Vec<Option<&str>> = members
            .iter()
            .map(|member| member["set"].as_str())
            .collect();
        assert_eq!(sets, want);
        assert_eq!(compiled.config["dns"], alone(selected, None, None)["dns"]);
        let rule_sets = compiled.sets();
        for (member, candidate) in members.iter().zip(candidates) {
            let under = match member["set"].as_str() {
                None => &compiled.config["dns"],
                Some(name) => &rule_sets.iter().find(|set| set["name"] == name).unwrap()["dns"],
            };
            assert_eq!(under, &alone(candidate, None, None)["dns"], "{member}");
        }
        compiled
    };
    check(
        server("a.example.com", 443, None),
        vec![
            server("b.example.com", 443, Some("10.0.0.2")),
            // Nothing of its DNS differs: the tunnel's own rules.
            server("c.example.com", 443, None),
            server("d.example.com", 443, Some("10.0.0.4")),
            // Another server of the first candidate's name, at the same address.
            server("b.example.com", 8443, Some("10.0.0.2")),
        ],
        &[
            Some("elarni-rules-1"),
            None,
            Some("elarni-rules-2"),
            Some("elarni-rules-1"),
        ],
    );
    // The selected server's hosts answer under its own rules only, too.
    check(
        server("a.example.com", 443, Some("10.0.0.1")),
        vec![
            server("c.example.com", 443, None),
            server("a.example.com", 8443, Some("10.0.0.1")),
        ],
        &[Some("elarni-rules-1"), None],
    );
}

// A change of the per-app rules changes the rules of every set and nothing else: the names of
// the sets, the servers and the outbounds stay, so the running core takes it without a restart.
// Every server is found where its own tunnel would find it. Servers of one name whose hosts
// give it other addresses do not share a DNS, though nothing else of their tunnels differs; and
// a DNS that differs in another name is another rule set, with the same rules and DNS outbound.
#[test]
fn servers_of_one_name_keep_the_addresses_their_own_hosts_give() {
    let server = |host: &str, port: u16, address: Option<&str>, kept: &str| {
        let mut outbound = node("proxy", host);
        outbound["settings"]["port"] = json!(port);
        let mut hosts = json!({"kept.test": kept});
        if let Some(address) = address {
            hosts[host] = json!(address);
        }
        json!({"outbounds": [outbound], "dns": {"servers": ["9.9.9.9"], "hosts": hosts}})
    };
    let shared =
        |port: u16, address: Option<&str>| server("shared.example.com", port, address, "10.9.9.1");
    let compiled = compile_with(
        shared(443, Some("10.0.0.1")),
        None,
        json!({"failoverCandidates": [
            {"server": shared(8443, Some("10.0.0.2"))},
            {"server": shared(9443, Some("10.0.0.3"))},
            // At the address of the first candidate: its rule set's.
            {"server": shared(7443, Some("10.0.0.2"))},
            // At the selected server's address: the tunnel's own rules.
            {"server": shared(6443, Some("10.0.0.1"))},
            // Its own hosts do not say where it is: the app asks, as for its own tunnel.
            {"server": shared(5443, None)},
            {"server": server("d.example.com", 4443, Some("10.0.1.1"), "10.9.9.2")},
            {"server": server("e.example.com", 3443, Some("10.0.1.2"), "10.9.9.3")}]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    let members = compiled.members();
    let sets: Vec<&str> = members
        .iter()
        .map(|member| member["set"].as_str().unwrap_or("the tunnel's own"))
        .collect();
    assert_eq!(
        sets,
        [
            "elarni-rules-1",
            "elarni-rules-2",
            "elarni-rules-1",
            "the tunnel's own",
            "elarni-rules-3",
            "elarni-rules-4",
            "elarni-rules-5"
        ]
    );
    let found: BTreeMap<u16, Vec<String>> = compiled
        .endpoints
        .iter()
        .map(|endpoint| (endpoint.port, endpoint.addresses.clone()))
        .collect();
    let at = |address: &str| vec![address.to_owned()];
    assert_eq!(
        found,
        BTreeMap::from([
            (443, at("10.0.0.1")),
            (8443, at("10.0.0.2")),
            (9443, at("10.0.0.3")),
            (7443, at("10.0.0.2")),
            (6443, at("10.0.0.1")),
            (5443, vec![]),
            (4443, at("10.0.1.1")),
            (3443, at("10.0.1.2")),
        ])
    );
    let rule_sets = compiled.sets();
    assert_eq!(rule_sets[3]["dns"]["hosts"]["kept.test"], "10.9.9.2");
    assert_eq!(rule_sets[4]["dns"]["hosts"]["kept.test"], "10.9.9.3");
    assert_eq!(rule_sets[3]["dnsOutbounds"], json!({}));
    assert_eq!(
        rule_sets[3]["routing"]["rules"],
        rule_sets[4]["routing"]["rules"]
    );

    // A server whose name the selected server's hosts lead to, without saying where it is:
    // its address in the tunnel's hosts would move the selected server there.
    let compiled = compile_with(
        json!({"outbounds": [node("proxy", "a.example.com")],
            "dns": {"servers": ["9.9.9.9"], "hosts": {"a.example.com": "edge.example.com"}}}),
        None,
        json!({"failoverCandidates": [{"server": {"outbounds": [node("proxy", "edge.example.com")],
            "dns": {"servers": ["9.9.9.9"], "hosts": {"edge.example.com": "10.0.0.7"}}}}]}),
        None,
    );
    assert_eq!(compiled.members().len(), 1, "{:?}", compiled.left_out);
    assert_eq!(compiled.members()[0]["set"], "elarni-rules-1");
    let found: BTreeMap<&str, &[String]> = compiled
        .endpoints
        .iter()
        .map(|endpoint| (endpoint.host.as_str(), endpoint.addresses.as_slice()))
        .collect();
    assert_eq!(found["a.example.com"], [] as [String; 0]);
    assert_eq!(found["edge.example.com"], ["10.0.0.7".to_owned()]);
}

#[test]
fn a_per_app_change_changes_only_the_rules() {
    let (own, other) = (routes("one.test", "1.1.1.1"), routes("two.test", "8.8.8.8"));
    let compile = |processes: Value| {
        compile_with(
            selected(),
            Some(&own),
            json!({"perAppMode": "bypass", "perAppProcesses": processes, "failoverCandidates": [
                {"server": node("b", "b.example.com"), "routes": other, "preferredIp": "ipv6"},
                {"server": node("c", "c.example.com"), "routes": own, "preferredIp": "ipv4"}]}),
            Some("ipv4"),
        )
    };
    let (before, after) = (
        compile(json!(["/opt/one"])),
        compile(json!(["/opt/one", "/opt/two"])),
    );
    assert_eq!(before.failover, after.failover);
    assert_eq!(before.sets().len(), 1);
    let rest = |compiled: &Compiled| {
        let mut config = compiled.config.clone();
        let rules = config["routing"]["rules"].take();
        let set = config["elarniRuleSets"]["sets"][0]["routing"]["rules"].take();
        (config, rules, set)
    };
    let (before, after) = (rest(&before), rest(&after));
    assert_eq!(before.0, after.0);
    assert_ne!(before.1, after.1);
    assert_ne!(before.2, after.2);
    // The same gate in both: the programs listed take the same way in every rule set.
    let gate = |rules: &Value| -> Vec<Value> {
        rules
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule.get("process").is_some())
            .map(|rule| rule["process"].clone())
            .collect()
    };
    assert!(!gate(&after.1).is_empty());
    assert_eq!(gate(&after.1), gate(&after.2));
}

// A candidate carries its credentials; the options' debug text shows none of them.
#[test]
fn failover_candidates_stay_out_of_the_debug_text() {
    let runtime: RuntimeOptions = serde_json::from_value(
        json!({"failoverCandidates": [{"server": node("b", "b.example.com"),
            "routes": routes("secret-name.test", "1.1.1.1")}]}),
    )
    .unwrap();
    let text = format!("{runtime:?}");
    assert!(text.contains("failover_candidates"), "{text}");
    for hidden in [
        "00000000-0000-4000-8000-000000000001",
        "b.example.com",
        "secret-name.test",
    ] {
        assert!(!text.contains(hidden), "{text}");
    }
}

// Item #6: Two profiles sharing an identical routed freedom helper whose redirect hostname maps
// to different addresses in their dns.hosts must not share the primary's helper.
#[test]
fn a_helper_whose_redirect_hostname_maps_to_another_address_is_not_reused() {
    let profile_with_redirect = |host: &str, redirect_ip: &str| {
        json!({
            "outbounds": [
                node("proxy", host),
                {"tag": "hop", "protocol": "freedom", "settings": {"redirect": "redirect.example:8443"}}
            ],
            "dns": {"hosts": {"redirect.example": redirect_ip}},
            "routing": {"rules": [{"type": "field", "domain": ["full:site.test"], "outboundTag": "hop"}]}
        })
    };
    let compiled = compile_with(
        profile_with_redirect("a.example.com", "192.0.2.1"),
        None,
        json!({"failoverCandidates": [{"server": profile_with_redirect("b.example.com", "192.0.2.2")}]}),
        None,
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([(0, "endpoint".to_owned())])
    );
    // When both map redirect.example to the same IP, sharing the helper succeeds.
    let same = compile_with(
        profile_with_redirect("a.example.com", "192.0.2.1"),
        None,
        json!({"failoverCandidates": [{"server": profile_with_redirect("b.example.com", "192.0.2.1")}]}),
        None,
    );
    assert_eq!(same.left_out, json!([]));
    assert_eq!(same.members().len(), 1);
}

// Item #7: A candidate referencing geodata only inside a routed DNS outbound's rules is rejected
// with "geofiles" when sameGeofiles is false.
#[test]
fn a_candidate_with_geodata_only_in_dns_outbound_rules_needs_same_geofiles() {
    let primary = json!({
        "outbounds": [
            node("proxy", "a.example.com"),
            {"tag": "provider-dns", "protocol": "dns", "settings": {"network": "udp", "address": "1.1.1.1", "port": 53}}
        ],
        "routing": {"rules": [{"type": "field", "port": 53, "outboundTag": "provider-dns"}]}
    });
    let candidate = json!({
        "outbounds": [
            node("proxy", "b.example.com"),
            {
                "tag": "provider-dns",
                "protocol": "dns",
                "settings": {
                    "network": "udp",
                    "address": "1.1.1.1",
                    "port": 53,
                    "rules": [{"action": "drop", "domain": ["geosite:blocked"]}]
                }
            }
        ],
        "routing": {"rules": [{"type": "field", "port": 53, "outboundTag": "provider-dns"}]}
    });
    let rejected = compile_with(
        primary.clone(),
        None,
        json!({"failoverCandidates": [{"server": candidate.clone(), "sameGeofiles": false}]}),
        None,
    );
    assert_eq!(
        rejected.reasons(),
        BTreeMap::from([(0, "geofiles".to_owned())])
    );
    let accepted = compile_with(
        primary,
        None,
        json!({"failoverCandidates": [{"server": candidate, "sameGeofiles": true}]}),
        None,
    );
    assert_eq!(accepted.left_out, json!([]));
    assert_eq!(accepted.members().len(), 1);
}

// Item #8: Two servers with identical outbound credentials/hostname/port but different bootstrap
// IPs in dns.hosts are distinct servers on both failoverCandidates and failoverServers.
#[test]
fn identical_outbounds_with_different_bootstrap_ips_are_distinct_servers() {
    let with_ip = |ip: &str| {
        json!({
            "outbounds": [node("proxy", "edge.example.com")],
            "dns": {"hosts": {"edge.example.com": ip}}
        })
    };
    // Path 1: failoverCandidates (primary has IP1, backup has IP2).
    let candidates = compile_with(
        with_ip("192.0.2.1"),
        None,
        json!({"failoverCandidates": [{"server": with_ip("192.0.2.2")}, {"server": with_ip("192.0.2.1")}]}),
        None,
    );
    assert_eq!(
        candidates.reasons(),
        BTreeMap::from([(1, "sameServer".to_owned())])
    );
    assert_eq!(candidates.members().len(), 1);
    let addrs: BTreeSet<Vec<String>> = profile_endpoints(&candidates.config)
        .unwrap()
        .into_iter()
        .filter(|ep| ep.host == "edge.example.com")
        .map(|ep| ep.addresses)
        .collect();
    assert_eq!(
        addrs,
        BTreeSet::from([vec!["192.0.2.1".to_owned()], vec!["192.0.2.2".to_owned()]])
    );

    // Path 2: failoverServers (primary is another host; two backups have identical outbound but
    // different dns.hosts IPs).
    let legacy = compile_with(
        json!({"outbounds": [node("proxy", "primary.example.com")]}),
        None,
        json!({"failoverServers": [with_ip("192.0.2.1"), with_ip("192.0.2.2"), with_ip("192.0.2.1")]}),
        None,
    );
    assert_eq!(legacy.members().len(), 2);
    let legacy_addrs: BTreeSet<Vec<String>> = profile_endpoints(&legacy.config)
        .unwrap()
        .into_iter()
        .filter(|ep| ep.host == "edge.example.com")
        .map(|ep| ep.addresses)
        .collect();
    assert_eq!(
        legacy_addrs,
        BTreeSet::from([vec!["192.0.2.1".to_owned()], vec!["192.0.2.2".to_owned()]])
    );
}

// Items #1 & #9: A sameRoutes candidate compiles with the tunnel's own routes: it gets a rule set
// when its untagged provider DNS differs from the primary's app DNS, shares without a rule set
// (using elarniFailoverHosts) when only its own server's dns.hosts differs, and preserves order.
#[test]
fn same_routes_candidate_handles_differing_provider_dns_and_own_hosts() {
    let primary = json!({"outbounds": [node("proxy", "a.example.com")]});
    let with_provider_dns = json!({
        "outbounds": [node("proxy", "b.example.com")],
        "dns": {"servers": ["9.9.9.9"]}
    });
    let with_own_hosts = json!({
        "outbounds": [node("proxy", "bank.example")],
        "dns": {"hosts": {"bank.example": "192.0.2.9"}}
    });
    let compiled = compile_with(
        primary,
        None,
        json!({"failoverCandidates": [
            {"server": with_provider_dns, "sameRoutes": true, "sameGeofiles": true},
            {"server": with_own_hosts, "sameRoutes": true, "sameGeofiles": true}
        ]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    let members = compiled.members();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0]["set"], "elarni-rules-1");
    assert!(members[1].get("set").is_none());
    assert_eq!(compiled.sets().len(), 1);
    assert!(
        compiled.config["dns"]["hosts"]
            .get("bank.example")
            .is_none()
    );
    let bank_tag = members[1]["tag"].as_str().unwrap();
    assert_eq!(
        compiled.config["elarniFailoverHosts"][bank_tag]["bank.example"],
        json!(["192.0.2.9"])
    );
}

// Re-review P1 #1: Materialized rule sets (including sameRoutes backups whose provider DNS differs)
// are charged against failoverBudget.ruleSetBytes, while backups sharing primary rules or an
// existing rule set remain uncharged.
#[test]
fn same_routes_materialized_rule_sets_respect_rule_set_bytes_budget() {
    // Build a route model large enough that each materialized rule set is ~35 KiB.
    let domains: Vec<Value> = (0..1200)
        .map(|i| json!(format!("full:domain-{i:04}.example.invalid")))
        .collect();
    let routes = json!({
        "rules": [{"action": "direct", "domains": domains, "ips": []}],
        "dnsServers": ["1.1.1.1"],
        "staticHosts": {}
    });
    let primary = json!({"outbounds": [node("proxy", "192.0.2.1")]});
    let mut candidates = Vec::new();
    // 8 sameRoutes backups with distinct provider DNS: each would materialize a full copy of the
    // primary's ~35 KiB routing rules if uncharged.
    for i in 1..=8u8 {
        candidates.push(json!({
            "server": {
                "outbounds": [node("proxy", &format!("192.0.2.{}", 10 + i))],
                "dns": {"servers": [format!("9.9.9.{i}")]}
            },
            "sameRoutes": true,
            "sameGeofiles": true
        }));
    }
    // Budget allows 1 materialized rule set (~35-45 KiB) but not 2 (~70+ KiB).
    let compiled = compile_with(
        primary.clone(),
        Some(&routes),
        json!({
            "failoverCandidates": candidates,
            "failoverBudget": {"configBytes": 8 << 20, "outbounds": 1024, "ruleSetBytes": 50_000}
        }),
        None,
    );
    assert_eq!(compiled.sets().len(), 1);
    assert_eq!(compiled.members().len(), 1);
    assert_eq!(compiled.reasons().len(), 7);
    assert!(compiled.reasons().values().all(|r| r == "budget"));

    // Truly shared-rule backups and backups reusing an already-materialized set are uncharged.
    let mixed = vec![
        // Materializes set 1 (fits in 50_000).
        json!({
            "server": {
                "outbounds": [node("proxy", "192.0.2.21")],
                "dns": {"servers": ["9.9.9.1"]}
            },
            "sameRoutes": true,
            "sameGeofiles": true
        }),
        // Reuses set 1 (0 extra bytes -> admitted).
        json!({
            "server": {
                "outbounds": [node("proxy", "192.0.2.22")],
                "dns": {"servers": ["9.9.9.1"]}
            },
            "sameRoutes": true,
            "sameGeofiles": true
        }),
        // Shares primary's own rules (0 extra bytes -> admitted).
        json!({
            "server": {"outbounds": [node("proxy", "192.0.2.23")]},
            "sameRoutes": true,
            "sameGeofiles": true
        }),
        // Would materialize set 2 (exceeds 50_000 -> rejected with "budget").
        json!({
            "server": {
                "outbounds": [node("proxy", "192.0.2.24")],
                "dns": {"servers": ["9.9.9.2"]}
            },
            "sameRoutes": true,
            "sameGeofiles": true
        }),
    ];
    let compiled_mixed = compile_with(
        primary,
        Some(&routes),
        json!({
            "failoverCandidates": mixed,
            "failoverBudget": {"configBytes": 8 << 20, "outbounds": 1024, "ruleSetBytes": 50_000}
        }),
        None,
    );
    assert_eq!(compiled_mixed.sets().len(), 1);
    assert_eq!(compiled_mixed.members().len(), 3);
    assert_eq!(
        compiled_mixed.reasons(),
        BTreeMap::from([(3, "budget".to_owned())])
    );
}

// Re-review P1 #4: A sameRoutes backup whose dns.hosts gives an alias or blocked answer (`#3`)
// must materialize a rule set instead of collapsing onto the IP-only elarniFailoverHosts path.
#[test]
fn same_routes_backup_preserves_dns_alias_and_blocked_answer() {
    let primary = json!({"outbounds": [node("proxy", "primary.example.com")]});
    let with_alias = json!({
        "outbounds": [node("proxy", "backup-alias.example")],
        "dns": {"hosts": {"backup-alias.example": "target-alias.example"}}
    });
    let with_block = json!({
        "outbounds": [node("proxy", "backup-blocked.example")],
        "dns": {"hosts": {"backup-blocked.example": "#3"}}
    });
    let compiled = compile_with(
        primary,
        None,
        json!({"failoverCandidates": [
            {"server": with_alias, "sameRoutes": true, "sameGeofiles": true},
            {"server": with_block, "sameRoutes": true, "sameGeofiles": true}
        ]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    let members = compiled.members();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0]["set"], "elarni-rules-1");
    assert_eq!(members[1]["set"], "elarni-rules-2");
    let sets = compiled.sets();
    assert_eq!(sets.len(), 2);
    assert_eq!(
        sets[0]["dns"]["hosts"]["backup-alias.example"],
        json!("target-alias.example")
    );
    assert_eq!(
        sets[1]["dns"]["hosts"]["backup-blocked.example"],
        json!("#3")
    );
    assert!(compiled.config.get("elarniFailoverHosts").is_none());
}

// Re-review P1 #5: A routed physical helper outbound whose hostname maps to a different DNS alias
// or blocked answer (`#3`) must not be reused across profiles.
#[test]
fn a_helper_with_different_dns_alias_or_block_is_not_reused() {
    let with_helper_mapping = |host: &str, mapping: Value| {
        json!({
            "outbounds": [
                node("proxy", host),
                {"tag": "relay", "protocol": "freedom", "settings": {"redirect": "redir.example:8443"}}
            ],
            "routing": {"rules": [{"type": "field", "domain": ["full:app.example"], "outboundTag": "relay"}]},
            "dns": {"hosts": {"redir.example": mapping}}
        })
    };
    let alias_diff = compile_with(
        with_helper_mapping("192.0.2.1", json!("first.example")),
        None,
        json!({"failoverCandidates": [{"server": with_helper_mapping("192.0.2.2", json!("other.example"))}]}),
        None,
    );
    assert_eq!(
        alias_diff.reasons(),
        BTreeMap::from([(0, "endpoint".to_owned())])
    );

    let block_diff = compile_with(
        with_helper_mapping("192.0.2.1", json!("#3")),
        None,
        json!({"failoverCandidates": [{"server": with_helper_mapping("192.0.2.2", json!("other.example"))}]}),
        None,
    );
    assert_eq!(
        block_diff.reasons(),
        BTreeMap::from([(0, "endpoint".to_owned())])
    );
}

// Re-review P1 #6: Identical outbounds dialing a hostname whose patterned DNS host mappings differ
// (e.g. `domain:edge.example` -> 127.0.0.1 vs 127.0.0.2) must not collapse as sameServer.
#[test]
fn identical_outbounds_with_different_patterned_dns_hosts_are_distinct_servers() {
    let with_pattern = |ip: &str| {
        json!({
            "outbounds": [node("proxy", "edge.example")],
            "dns": {"hosts": {"domain:edge.example": ip}}
        })
    };
    let compiled = compile_with(
        with_pattern("127.0.0.1"),
        None,
        json!({"failoverCandidates": [
            {"server": with_pattern("127.0.0.2")},
            {"server": with_pattern("127.0.0.1")}
        ]}),
        None,
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([(1, "sameServer".to_owned())])
    );
    assert_eq!(compiled.members().len(), 1);
}

// Final edge case #1: Patterned DNS rules that alias to another hostname must follow that
// alias chain so differing targets of the alias are captured in OutboundDnsView.
#[test]
fn patterned_dns_alias_chain_distinguishes_servers() {
    let with_chain = |ip: &str| {
        json!({
            "outbounds": [node("proxy", "edge.example")],
            "dns": {"hosts": {"domain:edge.example": "target.test", "target.test": ip}}
        })
    };
    let compiled = compile_with(
        with_chain("127.0.0.1"),
        None,
        json!({"failoverCandidates": [{"server": with_chain("127.0.0.2")}]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    assert_eq!(compiled.members().len(), 1);
}

// Final edge case #2: Case-sensitive pattern keys (e.g. `regexp:^edge\d` vs `regexp:^edge\D`)
// must not collide when lowercased.
#[test]
fn case_sensitive_regexp_pattern_keys_distinguish_servers() {
    let with_regex = |pattern: &str| {
        json!({
            "outbounds": [node("proxy", "edge1.example")],
            "dns": {"hosts": {pattern: "127.0.0.1"}}
        })
    };
    let compiled = compile_with(
        with_regex(r"regexp:^edge\d"),
        None,
        json!({"failoverCandidates": [{"server": with_regex(r"regexp:^edge\D")}]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    assert_eq!(compiled.members().len(), 1);
}

// Final edge case #3: Trailing dots in configured exact dns.hosts keys are significant in Xray's
// FullMatcherGroup (`edge.example` != `edge.example.`), so they must not be collapsed.
#[test]
fn trailing_dot_in_exact_dns_host_key_is_significant() {
    let primary = json!({
        "outbounds": [node("proxy", "edge.example")],
        "dns": {"hosts": {"edge.example": "127.0.0.1"}}
    });
    let with_trailing_dot = json!({
        "outbounds": [node("proxy", "edge.example")],
        "dns": {"hosts": {"edge.example.": "127.0.0.1"}}
    });
    let compiled = compile_with(
        primary,
        None,
        json!({"failoverCandidates": [{"server": with_trailing_dot}]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    assert_eq!(compiled.members().len(), 1);
}

// Final edge case #4: Outbounds with more than 64 physical peers (e.g. WireGuard) must check
// every peer's DNS host mapping without truncating at 64.
#[test]
fn multi_peer_outbound_beyond_64_peers_checks_all_dns_mappings() {
    let wg = |last_ip: &str| {
        let peers: Vec<Value> = (0..70)
            .map(|i| {
                json!({
                    "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "endpoint": format!("peer-{i:02}.example:51820")
                })
            })
            .collect();
        json!({
            "outbounds": [{
                "tag": "proxy",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                    "address": ["10.0.0.2/32"],
                    "peers": peers
                }
            }],
            "dns": {"hosts": {"peer-69.example": last_ip}}
        })
    };
    let compiled = compile_with(
        wg("127.0.0.1"),
        None,
        json!({"failoverCandidates": [{"server": wg("127.0.0.2")}]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    assert_eq!(compiled.members().len(), 1);
}

#[test]
fn r2_2_3_and_r2_2_15_ech_sockopt_rename_and_prepare_config_cleans_rule_sets() {
    // R2-2.3 (part 1): candidate whose first outbound chains via tlsSettings.echSockopt.dialerProxy
    // is recognized as chained by standing_outbound (left out as noClient, never broken).
    let mut chained_first = node("proxy", "chained.example.com");
    chained_first["streamSettings"]["tlsSettings"]["echSockopt"] =
        json!({"dialerProxy": "ech-hop"});
    let chained_candidate = json!({
        "outbounds": [chained_first, node("ech-hop", "hop.example.com")]
    });
    let rejected = compile_with(
        json!({"outbounds": [node("proxy", "main.example.com")]}),
        None,
        json!({"failoverCandidates": [{"server": chained_candidate}]}),
        None,
    );
    assert_eq!(
        rejected.left_out,
        json!([{"candidate": 0, "reason": "noClient"}])
    );

    // R2-2.3 (part 2): candidate with a non-client helper outbound chaining via
    // tlsSettings.echSockopt.dialerProxy gets its dependency placed and renamed end-to-end.
    let aux = json!({
        "tag": "aux",
        "protocol": "freedom",
        "settings": {"domainStrategy": "UseIPv4"},
        "streamSettings": {"tlsSettings": {"echSockopt": {"dialerProxy": "ech-hop"}}}
    });
    let ech_hop = json!({
        "tag": "ech-hop",
        "protocol": "freedom",
        "settings": {"domainStrategy": "UseIPv6"}
    });
    let candidate = json!({
        "outbounds": [node("proxy", "cand.example.com"), aux, ech_hop],
        "routing": {
            "rules": [{"type": "field", "domain": ["full:alt.example"], "outboundTag": "aux"}]
        }
    });
    let compiled = compile_with(
        json!({"outbounds": [node("proxy", "main.example.com")]}),
        None,
        json!({"failoverCandidates": [{"server": candidate}]}),
        None,
    );
    assert_eq!(compiled.left_out, json!([]));
    let set_rule = compiled.config["elarniRuleSets"]["sets"][0]["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["domain"] == json!(["full:alt.example"]))
        .expect("missing aux rule in candidate rule set");
    let aux_tag = set_rule["outboundTag"].as_str().unwrap();
    let aux_outbound = outbound(&compiled.config, aux_tag);
    let renamed_hop = aux_outbound["streamSettings"]["tlsSettings"]["echSockopt"]["dialerProxy"]
        .as_str()
        .expect("missing renamed echSockopt.dialerProxy");
    assert_ne!(renamed_hop, "ech-hop");
    assert!(
        compiled.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ob| ob["tag"] == renamed_hop),
        "renamed echSockopt hop {renamed_hop} must exist in compiled outbounds"
    );

    // R2-2.15: prepare_config removes failed members from surviving multi-member sets,
    // updates the set's balancer selector to a surviving member, and strips failed start.
    let shared_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:local.example"], "ips": []}],
        "dnsServers": ["192.0.2.53"]
    });
    let two_in_one_set = compile_with(
        json!({"outbounds": [node("proxy", "main.example.com")]}),
        None,
        json!({
            "failoverCandidates": [
                {"server": node("c1", "c1.example.com"), "routes": shared_routes.clone()},
                {"server": node("c2", "c2.example.com"), "routes": shared_routes}
            ]
        }),
        None,
    );
    let tags = two_in_one_set.tags();
    assert_eq!(tags.len(), 2);
    let mut cfg = two_in_one_set.config.clone();
    let set_name = cfg["elarniRuleSets"]["sets"][0]["name"]
        .as_str()
        .unwrap()
        .to_owned();
    // Simulate a saved start pointing at the member that fails to resolve.
    cfg["elarniRuleSets"]["start"] = json!({"member": tags[0], "set": set_name});
    let prepared = prepare_config(
        cfg,
        &BTreeMap::from([
            ("main.example.com".into(), "192.0.2.1".into()),
            ("c2.example.com".into(), "192.0.2.2".into()),
        ]),
        &BTreeSet::from(["c1.example.com".into()]),
        true,
        &BTreeSet::new(),
    )
    .unwrap();
    let sets = prepared["elarniRuleSets"]["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0]["members"], json!([tags[1]]));
    assert_eq!(
        sets[0]["routing"]["balancers"][0]["selector"],
        json!([format!("elarni-exact:{}", tags[1])])
    );
    assert!(
        prepared["elarniRuleSets"].get("start").is_none(),
        "stale start pointing to failed member must be removed: {}",
        prepared["elarniRuleSets"]
    );
}

#[test]
fn reserve_member_keeps_its_own_rules_while_waiting_for_dns() {
    let group = compile_with(
        json!({"outbounds": [node("proxy", "a.example.com")]}),
        None,
        json!({"failoverCandidates": [
            {"server": node("b", "b.example.com"), "routes": routes("local.example", "127.0.0.53")},
            {"server": node("r", "r.example.com")}
        ]}),
        None,
    );
    let spec = group.failover.as_ref().unwrap();
    let members = spec["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member["tag"].as_str().unwrap().to_owned())
        .collect();
    let rules = group.sets();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["members"], json!([group.tags()[0]]));
    let prepared = crate::profile::prepare_config_with_failover(
        group.config,
        &BTreeMap::from([
            ("a.example.com".into(), "127.0.0.1".into()),
            ("r.example.com".into(), "127.0.0.3".into()),
        ]),
        &BTreeSet::from(["b.example.com".into()]),
        true,
        &BTreeSet::new(),
        Some((spec["balancer"].as_str().unwrap(), &members)),
    )
    .unwrap();
    assert_eq!(prepared["elarniRuleSets"]["sets"], json!(rules));
}

// Round 1 Finding 5 (P2): Legacy v1 compilation without policy routing admits candidates whose
// profile has an unused provider balancer named `elarni-policy-*` (discarding the unused balancer),
// while continuing to reject candidates whose routing rules actually reference it.
#[test]
fn legacy_v1_candidate_admits_unused_policy_prefixed_provider_balancer() {
    let primary = json!({"outbounds": [node("proxy", "a.example.com")]});
    let unused_policy_balancer_candidate = json!({
        "outbounds": [node("b0", "b0.example.com")],
        "routing": {
            "balancers": [{"tag": "elarni-policy-legacy", "selector": ["b0"]}],
            "rules": [{"type": "field", "domain": ["full:alt.example"], "outboundTag": "b0"}]
        }
    });
    let used_policy_balancer_candidate = json!({
        "outbounds": [node("b1", "b1.example.com")],
        "routing": {
            "balancers": [{"tag": "elarni-policy-legacy", "selector": ["b1"]}],
            "rules": [{"type": "field", "domain": ["full:alt.example"], "balancerTag": "elarni-policy-legacy"}]
        }
    });
    let compiled = compile_with(
        primary,
        None,
        json!({"failoverCandidates": [
            {"server": unused_policy_balancer_candidate},
            {"server": used_policy_balancer_candidate}
        ]}),
        None,
    );
    assert_eq!(
        compiled.reasons(),
        BTreeMap::from([(1, "choosesAmongServers".to_owned())])
    );
    assert_eq!(compiled.members().len(), 1);
    assert_eq!(compiled.members()[0]["candidate"], 0);
    // Unused provider balancer is never carried into compiled balancers.
    let serialized = serde_json::to_string(&compiled.config).unwrap();
    assert!(
        !serialized.contains("elarni-policy-legacy"),
        "unused legacy provider balancer must be discarded"
    );
}

mod policy_composition_tests {
    use super::*;
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, FailoverBudget,
        FailoverCandidate, PolicyGroupRuntime, PolicyRoutingRuntime, PolicyServerTarget,
        PreferredIp, RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
    };
    use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};
    use crate::policy_manifest::{PolicyManifest, PolicyManifestError};
    use crate::profile::{CompiledProfile, compile_profile_v2};

    fn vless(tag: &str, host: &str, uuid: &str) -> Value {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "address": host,
                "port": 443,
                "id": uuid,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": host}
            }
        })
    }

    fn shadowquic(tag: &str, host: &str, password: &str) -> Value {
        json!({
            "tag": tag,
            "protocol": "shadowquic",
            "settings": {
                "address": host,
                "port": 443,
                "username": "user",
                "password": password,
                "serverName": host,
                "alpn": ["h3"]
            }
        })
    }

    fn custom_rule(
        index: u32,
        target: EffectiveTarget,
        domains: &[&str],
        ips: &[&str],
    ) -> EffectiveRuleV2 {
        EffectiveRuleV2 {
            id: format!("r-{index}"),
            target,
            domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            ips: ips.iter().map(|s| (*s).to_owned()).collect(),
            origin: EffectiveRouteOrigin::Custom { index },
        }
    }

    fn v2_routes(
        rules: Vec<EffectiveRuleV2>,
        dns_servers: &[&str],
        fallback_action: Option<RouteAction>,
        fake_dns: bool,
    ) -> RouteModelV2 {
        RouteModelV2 {
            version: crate::model::ROUTE_MODEL_V2_VERSION,
            rules,
            dns_servers: dns_servers.iter().map(|s| (*s).to_owned()).collect(),
            static_hosts: BTreeMap::new(),
            fallback_action,
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns,
            dns_policy: None,
        }
    }

    fn server_target(
        slot: u32,
        server: Value,
        preferred_ip: Option<PreferredIp>,
        dns_hosts: BTreeMap<String, Vec<String>>,
    ) -> PolicyServerTarget {
        PolicyServerTarget {
            slot,
            server,
            preferred_ip,
            dns_hosts,
        }
    }

    fn policy_runtime(
        budget_class: DeviceClass,
        servers: Vec<PolicyServerTarget>,
        groups: Vec<PolicyGroupRuntime>,
        candidates: Vec<FailoverCandidate>,
    ) -> RuntimeOptions {
        RuntimeOptions {
            policy_routing: Some(PolicyRoutingRuntime {
                version: ROUTING_POLICY_VERSION,
                revision: Some(10),
                budget_class,
                servers,
                groups,
            }),
            failover_candidates: candidates,
            ..RuntimeOptions::default()
        }
    }

    fn cand(
        server: Value,
        same_routes: bool,
        routes_v2: Option<RouteModelV2>,
        preferred_ip: Option<PreferredIp>,
        same_geofiles: bool,
    ) -> FailoverCandidate {
        FailoverCandidate {
            server,
            routes: None,
            routes_v2,
            same_routes,
            preferred_ip,
            same_geofiles,
        }
    }

    fn compile_v2(
        profile: Value,
        routes_v2: &RouteModelV2,
        runtime: &RuntimeOptions,
        preferred_ip: Option<PreferredIp>,
    ) -> (CompiledProfile, Value, PolicyManifest) {
        let compiled = compile_profile_v2(
            profile,
            routes_v2,
            1080,
            PacketBackend::XrayTun,
            1500,
            runtime,
            preferred_ip,
        )
        .expect("compile_profile_v2");
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        assert_whole(&cfg);
        let manifest = compiled
            .policy_manifest
            .clone()
            .expect("policy manifest emitted");
        manifest
            .validate_against_config(&compiled.config)
            .expect("manifest must validate against final config");
        (compiled, cfg, manifest)
    }

    fn assert_managed_balancers_strict(routing: &Value, expected_tags: &[&str], block_tag: &str) {
        let balancers = routing["balancers"]
            .as_array()
            .expect("routing.balancers array");
        let want_selector = json!([format!("elarni-exact:{block_tag}")]);
        for &tag in expected_tags {
            let matches: Vec<&Value> = balancers.iter().filter(|b| b["tag"] == tag).collect();
            assert_eq!(matches.len(), 1, "managed balancer {tag}: {balancers:?}");
            let b = matches[0];
            assert_eq!(b["selector"], want_selector, "exact blackhole selector");
            assert!(
                b.get("fallbackTag").is_none(),
                "managed balancer must not have fallbackTag: {b}"
            );
            assert!(
                b.get("strategy").is_none(),
                "managed balancer must not have strategy: {b}"
            );
        }
    }

    fn left_out_map(compiled: &CompiledProfile) -> BTreeMap<usize, &'static str> {
        compiled
            .left_out
            .iter()
            .map(|item| (item.candidate, item.reason))
            .collect()
    }

    #[test]
    fn same_routes_true_with_policy_groups_and_fixed_targets_shares_and_composes_rule_sets() {
        let primary = json!({"outbounds": [vless("proxy", "a.grp.test", "00000000-0000-4000-8000-000000000001")]});
        let m0 = vless("m0", "m0.grp.test", "00000000-0000-4000-8000-000000000010");
        let m1 = vless("m1", "m1.grp.test", "00000000-0000-4000-8000-000000000011");
        let fx = vless("fx", "fx.grp.test", "00000000-0000-4000-8000-000000000012");

        let routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:media.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Server { slot: 2 },
                    &["full:office.test"],
                    &[],
                ),
                custom_rule(2, EffectiveTarget::Direct, &["full:local.test"], &[]),
            ],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );

        let mut cand_own_hosts = json!({
            "outbounds": [vless("b2", "b2.grp.test", "00000000-0000-4000-8000-000000000022")],
            "dns": {"hosts": {"b2.grp.test": "198.51.100.22"}}
        });
        cand_own_hosts["dns"]["servers"] = json!([]);

        let runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, m0, None, BTreeMap::new()),
                server_target(1, m1, None, BTreeMap::new()),
                server_target(2, fx, None, BTreeMap::new()),
            ],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0, 1],
                selected: Some(0),
            }],
            vec![
                // 0: identical routing & DNS -> shares primary routing (`set: None`).
                cand(
                    json!({"outbounds": [vless("b1", "b1.grp.test", "00000000-0000-4000-8000-000000000021")]}),
                    true,
                    None,
                    Some(PreferredIp::Ipv4),
                    true,
                ),
                // 1: differs only in its own server host -> `elarniFailoverHosts`, no rule set.
                cand(cand_own_hosts, true, None, Some(PreferredIp::Ipv4), true),
                // 2: different `preferredIp` (IPv6 vs IPv4) -> dedicated rule set `elarni-rules-1`.
                cand(
                    json!({"outbounds": [vless("b3", "b3.grp.test", "00000000-0000-4000-8000-000000000023")]}),
                    true,
                    None,
                    Some(PreferredIp::Ipv6),
                    true,
                ),
                // 3: same `preferredIp: Ipv6` -> shares `elarni-rules-1` without duplication.
                cand(
                    json!({"outbounds": [vless("b4", "b4.grp.test", "00000000-0000-4000-8000-000000000024")]}),
                    true,
                    None,
                    Some(PreferredIp::Ipv6),
                    true,
                ),
                // 4: no preference of its own -> automatic, not the tunnel's IPv4.
                cand(
                    json!({"outbounds": [vless("b5", "b5.grp.test", "00000000-0000-4000-8000-000000000025")]}),
                    true,
                    None,
                    None,
                    true,
                ),
            ],
        );

        let (compiled, cfg, manifest) =
            compile_v2(primary, &routes, &runtime, Some(PreferredIp::Ipv4));
        assert!(compiled.left_out.is_empty(), "{:?}", compiled.left_out);
        let failover = compiled.failover.as_ref().expect("failover");
        assert_eq!(failover.members.len(), 6);
        assert_eq!(failover.members[1].set, None);
        assert_eq!(failover.members[2].set, None);
        assert_eq!(failover.members[3].set.as_deref(), Some("elarni-rules-1"));
        assert_eq!(failover.members[4].set.as_deref(), Some("elarni-rules-1"));
        assert_eq!(failover.members[5].set.as_deref(), Some("elarni-rules-2"));

        assert_eq!(
            cfg["elarniFailoverHosts"][&failover.members[2].tag],
            json!({"b2.grp.test": ["198.51.100.22"]})
        );
        assert_eq!(
            manifest.required_rule_sets,
            vec!["elarni-rules-1", "elarni-rules-2"]
        );
        let sets = cfg["elarniRuleSets"]["sets"].as_array().unwrap();
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[1]["members"], json!([failover.members[5].tag]));
        assert_eq!(
            sets[0]["members"],
            json!([failover.members[3].tag, failover.members[4].tag])
        );
        assert_managed_balancers_strict(
            &cfg["routing"],
            &["elarni-policy-group-0"],
            &manifest.block_tag,
        );
        assert_managed_balancers_strict(
            &sets[0]["routing"],
            &["elarni-policy-group-0"],
            &manifest.block_tag,
        );
        // Policy outbounds are deduplicated (1 fixed + 2 group members = 3, never duplicated).
        assert_eq!(compiled.budget.unwrap().policy_servers, 3);
        let policy_fixed_count = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| {
                o["tag"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("elarni-policy-fixed-"))
            })
            .count();
        let policy_group_count = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| {
                o["tag"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("elarni-policy-group-"))
            })
            .count();
        assert_eq!(policy_fixed_count, 1);
        assert_eq!(policy_group_count, 2);
        // Rule set DNS reflects candidate's IPv6 preference while primary keeps IPv4.
        assert_eq!(cfg["dns"]["queryStrategy"], "UseIPv4");
        assert_eq!(sets[0]["dns"]["queryStrategy"], "UseIP");
    }

    #[test]
    fn default_a_to_b_keeps_explicit_fixed_rule_on_a_and_separates_b_recovery_from_fixed() {
        let server_a = vless("proxy", "a.f1.test", "00000000-0000-4000-8000-0000000000a1");
        let server_b = vless("b", "b.f1.test", "00000000-0000-4000-8000-0000000000b2");

        let routes = v2_routes(
            vec![
                // Explicit fixed rule choosing primary server A.
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:pinned-to-a.test"],
                    &[],
                ),
                // Explicit fixed rule choosing backup server B.
                custom_rule(
                    1,
                    EffectiveTarget::Server { slot: 1 },
                    &["full:pinned-to-b.test"],
                    &[],
                ),
                // Managed policy group containing both A and B.
                custom_rule(
                    2,
                    EffectiveTarget::Group { slot: 0 },
                    &["full:group-ab.test"],
                    &[],
                ),
            ],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );

        let runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, server_a.clone(), None, BTreeMap::new()),
                server_target(1, server_b.clone(), None, BTreeMap::new()),
            ],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0, 1],
                selected: None,
            }],
            // Give backup B a different `preferredIp` so it compiles a dedicated backup rule set.
            vec![cand(
                json!({"outbounds": [server_b]}),
                true,
                None,
                Some(PreferredIp::Ipv6),
                true,
            )],
        );

        let (compiled, cfg, manifest) = compile_v2(
            json!({"outbounds": [server_a]}),
            &routes,
            &runtime,
            Some(PreferredIp::Ipv4),
        );
        assert!(compiled.left_out.is_empty(), "{:?}", compiled.left_out);
        let failover = compiled.failover.as_ref().expect("failover");
        assert_eq!(failover.members.len(), 2);
        let primary_a_tag = &failover.members[0].tag;
        let recovery_b_tag = &failover.members[1].tag;
        assert_eq!(primary_a_tag, "proxy");
        assert!(recovery_b_tag.starts_with("elarni-failover-"));
        assert_eq!(failover.members[1].set.as_deref(), Some("elarni-rules-1"));

        let rule_target = |rules: &Value, domain: &str| -> (Option<String>, Option<String>) {
            let rule = rules
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["domain"] == json!([domain]))
                .unwrap_or_else(|| panic!("missing rule for {domain}"));
            (
                rule.get("outboundTag")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                rule.get("balancerTag")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            )
        };

        let primary_rules = &cfg["routing"]["rules"];
        let backup_rules = &cfg["elarniRuleSets"]["sets"][0]["routing"]["rules"];

        let (p_a_out, p_a_bal) = rule_target(primary_rules, "full:pinned-to-a.test");
        let (b_a_out, b_a_bal) = rule_target(backup_rules, "full:pinned-to-a.test");
        let fixed_a_tag = p_a_out.expect("fixed A must stay outboundTag in primary");
        assert!(p_a_bal.is_none());
        assert_eq!(b_a_out.as_deref(), Some(fixed_a_tag.as_str()));
        assert!(b_a_bal.is_none());
        assert!(fixed_a_tag.starts_with("elarni-policy-fixed-"));
        assert_ne!(&fixed_a_tag, primary_a_tag);
        assert_ne!(&fixed_a_tag, recovery_b_tag);

        let (p_b_out, p_b_bal) = rule_target(primary_rules, "full:pinned-to-b.test");
        let (b_b_out, b_b_bal) = rule_target(backup_rules, "full:pinned-to-b.test");
        let fixed_b_tag = p_b_out.expect("fixed B must stay outboundTag in primary");
        assert!(p_b_bal.is_none());
        assert_eq!(b_b_out.as_deref(), Some(fixed_b_tag.as_str()));
        assert!(b_b_bal.is_none());
        assert!(fixed_b_tag.starts_with("elarni-policy-fixed-"));
        assert_ne!(&fixed_b_tag, recovery_b_tag);
        assert_ne!(&fixed_b_tag, &fixed_a_tag);

        // Policy group rule targets managed policy balancer in BOTH scopes.
        assert_eq!(
            rule_target(primary_rules, "full:group-ab.test"),
            (None, Some("elarni-policy-group-0".to_owned()))
        );
        assert_eq!(
            rule_target(backup_rules, "full:group-ab.test"),
            (None, Some("elarni-policy-group-0".to_owned()))
        );

        // All 6 roles (primary A, Recovery B, PolicyFixed A/B, PolicyGroup A/B) are distinct tags!
        let all_role_tags: BTreeSet<String> = [
            primary_a_tag.clone(),
            recovery_b_tag.clone(),
            fixed_a_tag,
            fixed_b_tag,
            manifest.groups[0].members[0].tag.clone(),
            manifest.groups[0].members[1].tag.clone(),
        ]
        .into_iter()
        .collect();
        assert_eq!(all_role_tags.len(), 6, "{all_role_tags:?}");

        // Default fallback rule in BOTH primary and backup rule set targets Recovery balancer.
        for rules in [primary_rules, backup_rules] {
            let last = rules.as_array().unwrap().last().unwrap();
            assert_eq!(last["fallback"], true);
            assert_eq!(last["balancerTag"], "elarni-failover");
            assert!(last.get("outboundTag").is_none());
        }
    }

    #[test]
    fn distinct_backup_profiles_validate_required_groups_and_rules_strictly() {
        let primary = json!({"outbounds": [vless("proxy", "a.dist.test", "00000000-0000-4000-8000-000000000001")]});
        let m0 = vless("m0", "m0.dist.test", "00000000-0000-4000-8000-000000000010");
        let m1 = vless("m1", "m1.dist.test", "00000000-0000-4000-8000-000000000011");

        let primary_routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:g0.test"],
                    &["198.51.100.0/24"],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Group { slot: 1 },
                    &["domain:g1.test"],
                    &[],
                ),
            ],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );

        // Compatible distinct backup profile: preserves both required groups & rule arms, adds
        // its own Direct rule at index 2 and uses its own DNS resolver `9.9.9.9`.
        let compatible_backup_routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:g0.test"],
                    &["198.51.100.0/24"],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Group { slot: 1 },
                    &["domain:g1.test"],
                    &[],
                ),
                custom_rule(2, EffectiveTarget::Direct, &["full:backup-only.test"], &[]),
            ],
            &["9.9.9.9"],
            Some(RouteAction::Proxy),
            false,
        );
        // Missing required Group 1.
        let missing_group_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["domain:g0.test"],
                &["198.51.100.0/24"],
            )],
            &["9.9.9.9"],
            Some(RouteAction::Proxy),
            false,
        );
        // Missing IP arm of declared protected rule 0.
        let missing_arm_routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:g0.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Group { slot: 1 },
                    &["domain:g1.test"],
                    &[],
                ),
            ],
            &["9.9.9.9"],
            Some(RouteAction::Proxy),
            false,
        );
        // Swapped groups on declared rule indices (rule 0 targets group 1, rule 1 targets group 0).
        let swapped_groups_routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 1 },
                    &["domain:g0.test"],
                    &["198.51.100.0/24"],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:g1.test"],
                    &[],
                ),
            ],
            &["9.9.9.9"],
            Some(RouteAction::Proxy),
            false,
        );
        // Conflicting provider dns.hosts overriding shared policy group member m0's bootstrap IP.
        let conflicting_member_dns = json!({
            "outbounds": [vless("b5", "b5.dist.test", "00000000-0000-4000-8000-000000000025")],
            "dns": {"hosts": {"m0.dist.test": "198.51.100.99"}}
        });

        let runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, m0.clone(), None, BTreeMap::new()),
                server_target(1, m1.clone(), None, BTreeMap::new()),
            ],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0, 1],
                    selected: Some(0),
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![1, 0],
                    selected: None,
                },
            ],
            vec![
                cand(
                    json!({"outbounds": [vless("b0", "b0.dist.test", "00000000-0000-4000-8000-000000000020")]}),
                    false,
                    Some(compatible_backup_routes.clone()),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b1", "b1.dist.test", "00000000-0000-4000-8000-000000000021")]}),
                    false,
                    Some(missing_group_routes),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b2", "b2.dist.test", "00000000-0000-4000-8000-000000000022")]}),
                    false,
                    Some(missing_arm_routes),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b3", "b3.dist.test", "00000000-0000-4000-8000-000000000023")]}),
                    false,
                    Some(swapped_groups_routes),
                    None,
                    true,
                ),
                // Legacy v1 RouteModel cannot carry declared policy groups.
                FailoverCandidate {
                    server: json!({"outbounds": [vless("b4", "b4.dist.test", "00000000-0000-4000-8000-000000000024")]}),
                    routes: Some(serde_json::from_value(routes("v1.test", "9.9.9.9")).unwrap()),
                    routes_v2: None,
                    same_routes: false,
                    preferred_ip: None,
                    same_geofiles: true,
                },
                cand(
                    conflicting_member_dns,
                    false,
                    Some(compatible_backup_routes),
                    None,
                    true,
                ),
            ],
        );

        let (compiled, cfg, manifest) =
            compile_v2(primary.clone(), &primary_routes, &runtime, None);
        assert_eq!(
            left_out_map(&compiled),
            BTreeMap::from([
                (1, "policy"),
                (2, "policy"),
                (3, "policy"),
                (4, "policy"),
                (5, "policy"),
            ])
        );
        let failover = compiled.failover.as_ref().expect("failover");
        assert_eq!(failover.members.len(), 2);
        assert_eq!(failover.members[1].candidate, Some(0));
        assert_eq!(failover.members[1].set.as_deref(), Some("elarni-rules-1"));
        assert_eq!(manifest.required_rule_sets, vec!["elarni-rules-1"]);
        let set = &cfg["elarniRuleSets"]["sets"][0];
        assert_managed_balancers_strict(
            &set["routing"],
            &["elarni-policy-group-0", "elarni-policy-group-1"],
            &manifest.block_tag,
        );
        assert_eq!(set["dnsOutbounds"]["elarni-dns"]["address"], "9.9.9.9");
        assert!(
            set["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["domain"] == json!(["full:backup-only.test"])
                    && r["outboundTag"] == "elarni-direct")
        );

        // Extra undeclared group: primary only references Group 0 (even though policy_routing
        // defines Groups 0 & 1), while candidate tries to introduce Group 1 -> excluded "policy".
        let primary_only_g0 = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["domain:g0.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let candidate_introduces_g1 = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:g0.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Group { slot: 1 },
                    &["domain:g1.test"],
                    &[],
                ),
            ],
            &["9.9.9.9"],
            Some(RouteAction::Proxy),
            false,
        );
        let rt_extra = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, m0, None, BTreeMap::new()),
                server_target(1, m1, None, BTreeMap::new()),
            ],
            vec![
                PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0, 1],
                    selected: Some(0),
                },
                PolicyGroupRuntime {
                    slot: 1,
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![1, 0],
                    selected: None,
                },
            ],
            vec![cand(
                json!({"outbounds": [vless("b-extra", "b-extra.dist.test", "00000000-0000-4000-8000-000000000029")]}),
                false,
                Some(candidate_introduces_g1),
                None,
                true,
            )],
        );
        let (compiled_extra, _, manifest_extra) =
            compile_v2(primary, &primary_only_g0, &rt_extra, None);
        assert_eq!(
            left_out_map(&compiled_extra),
            BTreeMap::from([(0, "policy")])
        );
        assert!(compiled_extra.failover.is_none());
        assert!(manifest_extra.required_rule_sets.is_empty());
    }

    #[test]
    fn fixed_only_primary_composes_distinct_routes_v2_and_merges_hosts_and_strategies() {
        let primary = json!({"outbounds": [vless("proxy", "a.fx.test", "00000000-0000-4000-8000-000000000001")]});
        let s0 = vless("s0", "s0.fx.test", "00000000-0000-4000-8000-000000000010");
        let s1 = shadowquic("s1", "s1.fx.test", "secret-s1");

        let primary_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:one.fx.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let cand_v2 = v2_routes(
            vec![
                // Reuses S0 (deduplicated) and adds new ShadowQUIC fixed server S1.
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:one.fx.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Server { slot: 1 },
                    &["full:two.fx.test"],
                    &[],
                ),
            ],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );
        let cand_tries_group = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:grp.fx.test"],
                &[],
            )],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );

        let runtime = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(
                    0,
                    s0,
                    Some(PreferredIp::Ipv4),
                    BTreeMap::from([("s0.fx.test".into(), vec!["198.51.100.10".into()])]),
                ),
                server_target(
                    1,
                    s1,
                    Some(PreferredIp::Ipv6),
                    BTreeMap::from([("s1.fx.test".into(), vec!["2001:db8::11".into()])]),
                ),
            ],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Fallback,
                members: vec![0, 1],
                selected: None,
            }],
            vec![
                cand(
                    json!({"outbounds": [vless("b0", "b0.fx.test", "00000000-0000-4000-8000-000000000020")]}),
                    false,
                    Some(cand_v2),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b1", "b1.fx.test", "00000000-0000-4000-8000-000000000021")]}),
                    false,
                    Some(cand_tries_group),
                    None,
                    true,
                ),
            ],
        );

        let (compiled, cfg, manifest) = compile_v2(primary, &primary_routes, &runtime, None);
        assert_eq!(left_out_map(&compiled), BTreeMap::from([(1, "policy")]));
        assert_eq!(manifest.required_rule_sets, vec!["elarni-rules-1"]);
        assert_eq!(compiled.budget.unwrap().policy_servers, 2);

        // S1's scoped host and ShadowQUIC IPv6 strategy are merged into top-level policy maps
        // and read back by `profile_endpoints`.
        let set_rules = cfg["elarniRuleSets"]["sets"][0]["routing"]["rules"]
            .as_array()
            .unwrap();
        let s0_tag = set_rules
            .iter()
            .find(|r| r["domain"] == json!(["full:one.fx.test"]))
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap();
        let s1_tag = set_rules
            .iter()
            .find(|r| r["domain"] == json!(["full:two.fx.test"]))
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap();
        assert_eq!(
            cfg["elarniPolicyHosts"][s0_tag],
            json!({"s0.fx.test": ["198.51.100.10"]})
        );
        assert_eq!(
            cfg["elarniPolicyHosts"][s1_tag],
            json!({"s1.fx.test": ["2001:db8::11"]})
        );
        assert_eq!(cfg["elarniPolicyStrategies"][s1_tag], "ForceIPv6");
        let s1_ep = compiled
            .endpoints
            .iter()
            .find(|ep| ep.host == "s1.fx.test")
            .expect("s1 endpoint");
        assert_eq!(s1_ep.addresses, vec!["2001:db8::11"]);
        assert_eq!(s1_ep.domain_strategy, "ForceIPv6");
    }

    #[test]
    fn geodata_fakedns_one_per_core_and_provider_balancer_exclusions_enforced_with_policy() {
        let primary = json!({"outbounds": [vless("proxy", "a.ex.test", "00000000-0000-4000-8000-000000000001")]});
        let m0 = vless("m0", "m0.ex.test", "00000000-0000-4000-8000-000000000010");

        // 1. Geodata inside a policy group rule with `same_geofiles: false` -> "geofiles",
        //    admitted when `same_geofiles: true`.
        let geo_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["geosite:youtube"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let provider_balancer_candidate = json!({
            "outbounds": [
                vless("b-prov", "b-prov.ex.test", "00000000-0000-4000-8000-000000000031"),
                vless("b-alt", "b-alt.ex.test", "00000000-0000-4000-8000-000000000032")
            ],
            "routing": {
                "balancers": [{"tag": "prov-auto", "selector": ["b-"]}],
                "rules": [{"type": "field", "domain": ["full:prov.test"], "balancerTag": "prov-auto"}]
            }
        });
        let fake_dns_backup_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["geosite:youtube"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            true,
        );
        let different_policy_candidate = json!({
            "outbounds": [vless("b-pol", "b-pol.ex.test", "00000000-0000-4000-8000-000000000034")],
            "policy": {"levels": {"0": {"handshake": 9}}}
        });

        let rt = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, m0.clone(), None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![
                // 0: geodata in policy rule with same_geofiles=false -> "geofiles"
                cand(
                    json!({"outbounds": [vless("b0", "b0.ex.test", "00000000-0000-4000-8000-000000000030")]}),
                    true,
                    None,
                    Some(PreferredIp::Ipv6),
                    false,
                ),
                // 1: untrusted provider balancer on candidate -> "choosesAmongServers"
                cand(provider_balancer_candidate, true, None, None, true),
                // 2: FakeDNS mismatch (primary off, candidate on) -> "fakeDns"
                cand(
                    json!({"outbounds": [vless("b2", "b2.ex.test", "00000000-0000-4000-8000-000000000033")]}),
                    false,
                    Some(fake_dns_backup_routes),
                    None,
                    true,
                ),
                // 3: one_per_core settings mismatch -> "settings"
                cand(different_policy_candidate, true, None, None, true),
                // 4: same_geofiles=true -> admitted!
                cand(
                    json!({"outbounds": [vless("b4", "b4.ex.test", "00000000-0000-4000-8000-000000000035")]}),
                    true,
                    None,
                    Some(PreferredIp::Ipv6),
                    true,
                ),
            ],
        );

        let (compiled, _, manifest) = compile_v2(primary.clone(), &geo_routes, &rt, None);
        assert_eq!(
            left_out_map(&compiled),
            BTreeMap::from([
                (0, "geofiles"),
                (1, "choosesAmongServers"),
                (2, "fakeDns"),
                (3, "settings"),
            ])
        );
        assert_eq!(compiled.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            compiled.failover.as_ref().unwrap().members[1].candidate,
            Some(4)
        );
        assert_eq!(manifest.required_rule_sets, vec!["elarni-rules-1"]);

        // 2. Primary FakeDNS ON vs candidate FakeDNS OFF -> "fakeDns".
        let primary_fake_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:media.ex.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            true,
        );
        let cand_no_fake_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["full:media.ex.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let rt_fake = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, m0, None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![cand(
                json!({"outbounds": [vless("b-nf", "b-nf.ex.test", "00000000-0000-4000-8000-000000000036")]}),
                false,
                Some(cand_no_fake_routes),
                None,
                true,
            )],
        );
        let (compiled_fake, _, _) = compile_v2(primary, &primary_fake_routes, &rt_fake, None);
        assert_eq!(
            left_out_map(&compiled_fake),
            BTreeMap::from([(0, "fakeDns")])
        );
    }

    #[test]
    fn optional_budget_overflows_roll_back_transactionally_without_mutating_primary() {
        let primary = json!({"outbounds": [vless("proxy", "a.bgt.test", "00000000-0000-4000-8000-000000000001")]});

        // 1. iOS additionalUniquePolicyServers cap (8): primary uses 8 fixed servers (slots 0..8);
        //    candidate 0 (`sameRoutes: false`) tries to introduce a 9th fixed server (slot 8) with
        //    scoped hosts + ShadowQUIC strategy -> excluded with "budget", primary config,
        //    `elarniPolicyHosts`, `elarniPolicyStrategies`, outbounds, and manifest stay untouched,
        //    while candidate 1 (sameRoutes: true, reusing slots 0..8) is still admitted!
        let mut servers: Vec<PolicyServerTarget> = (0..8u32)
            .map(|slot| {
                server_target(
                    slot,
                    vless(
                        &format!("s{slot}"),
                        &format!("s{slot}.bgt.test"),
                        &format!("00000000-0000-4000-8000-0000000000{slot:02x}"),
                    ),
                    None,
                    BTreeMap::from([(
                        format!("s{slot}.bgt.test"),
                        vec![format!("198.51.100.{}", slot + 10)],
                    )]),
                )
            })
            .collect();
        servers.push(server_target(
            8,
            shadowquic("s8", "s8.bgt.test", "secret-s8"),
            Some(PreferredIp::Ipv6),
            BTreeMap::from([("s8.bgt.test".into(), vec!["2001:db8::88".into()])]),
        ));
        let primary_rules: Vec<EffectiveRuleV2> = (0..8u32)
            .map(|slot| {
                custom_rule(
                    slot,
                    EffectiveTarget::Server { slot },
                    &[&format!("full:f{slot}.bgt.test")],
                    &[],
                )
            })
            .collect();
        let primary_routes =
            v2_routes(primary_rules, &["1.1.1.1"], Some(RouteAction::Proxy), false);
        let ninth_server_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 8 },
                &["full:ninth.bgt.test"],
                &[],
            )],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );

        let rt_base = policy_runtime(DeviceClass::Ios, servers.clone(), vec![], vec![]);
        let (_, base_cfg, base_manifest) =
            compile_v2(primary.clone(), &primary_routes, &rt_base, None);

        let rt_overflow_only = policy_runtime(
            DeviceClass::Ios,
            servers.clone(),
            vec![],
            vec![cand(
                json!({"outbounds": [vless("b-over", "b-over.bgt.test", "00000000-0000-4000-8000-000000000090")]}),
                false,
                Some(ninth_server_routes.clone()),
                None,
                true,
            )],
        );
        let (comp_over, over_cfg, over_manifest) =
            compile_v2(primary.clone(), &primary_routes, &rt_overflow_only, None);
        assert_eq!(left_out_map(&comp_over), BTreeMap::from([(0, "budget")]));
        assert!(comp_over.failover.is_none());
        // Full transactional rollback: config, policy hosts, strategies, outbounds & manifest
        // are byte-for-byte identical to compiling without the rejected candidate.
        assert_eq!(over_cfg, base_cfg);
        assert_eq!(over_manifest, base_manifest);
        assert!(over_cfg.get("elarniPolicyStrategies").is_none());

        // Candidate 0 overflows policy server cap ("budget"), candidate 1 still admitted cleanly.
        let rt_over_then_ok = policy_runtime(
            DeviceClass::Ios,
            servers,
            vec![],
            vec![
                cand(
                    json!({"outbounds": [vless("b-over", "b-over.bgt.test", "00000000-0000-4000-8000-000000000090")]}),
                    false,
                    Some(ninth_server_routes),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b-ok", "b-ok.bgt.test", "00000000-0000-4000-8000-000000000091")]}),
                    true,
                    None,
                    None,
                    true,
                ),
            ],
        );
        let (comp_ok, ok_cfg, _) =
            compile_v2(primary.clone(), &primary_routes, &rt_over_then_ok, None);
        assert_eq!(left_out_map(&comp_ok), BTreeMap::from([(0, "budget")]));
        assert_eq!(comp_ok.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_ok.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );
        assert!(ok_cfg.get("elarniPolicyStrategies").is_none());
        assert_eq!(comp_ok.budget.unwrap().policy_servers, 8);

        // 2. ruleSetBytes, configBytes, and outbounds caps all roll back cleanly with "budget".
        let m0 = vless("m0", "m0.bgt.test", "00000000-0000-4000-8000-000000000010");
        let grp_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["domain:grp.bgt.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let rt_grp_base = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, m0.clone(), None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![],
        );
        let (grp_base_comp, grp_base_cfg, grp_base_manifest) =
            compile_v2(primary.clone(), &grp_routes, &rt_grp_base, None);
        let base_outbounds = grp_base_cfg["outbounds"].as_array().unwrap().len();
        let base_bytes = grp_base_comp.config.len();

        for (label, failover_budget) in [
            (
                "ruleSetBytes",
                FailoverBudget {
                    config_bytes: 8 << 20,
                    outbounds: 1024,
                    rule_set_bytes: Some(100),
                },
            ),
            (
                "configBytes",
                FailoverBudget {
                    config_bytes: base_bytes + 16,
                    outbounds: 1024,
                    rule_set_bytes: None,
                },
            ),
            (
                "outbounds",
                FailoverBudget {
                    config_bytes: 8 << 20,
                    outbounds: base_outbounds,
                    rule_set_bytes: None,
                },
            ),
        ] {
            let mut rt_bgt = policy_runtime(
                DeviceClass::Desktop,
                vec![server_target(0, m0.clone(), None, BTreeMap::new())],
                vec![PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0],
                    selected: Some(0),
                }],
                vec![cand(
                    json!({"outbounds": [vless("b-cap", "b-cap.bgt.test", "00000000-0000-4000-8000-000000000095")]}),
                    true,
                    None,
                    Some(PreferredIp::Ipv6),
                    true,
                )],
            );
            rt_bgt.failover_budget = Some(failover_budget);
            let (c, cfg, manifest) = compile_v2(primary.clone(), &grp_routes, &rt_bgt, None);
            assert_eq!(left_out_map(&c), BTreeMap::from([(0, "budget")]), "{label}");
            assert_eq!(cfg, grp_base_cfg, "{label}");
            assert_eq!(manifest, grp_base_manifest, "{label}");
        }

        // 3. iOS input budget (768 KiB) rejects oversized candidate `routes_v2` cleanly with "budget".
        let huge_domains: Vec<String> = (0..16_000)
            .map(|i| format!("full:d-{i:05}-padding-padding-padding-padding.bgt.test"))
            .collect();
        let huge_cand_routes = RouteModelV2 {
            version: crate::model::ROUTE_MODEL_V2_VERSION,
            rules: vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:grp.bgt.test"],
                    &[],
                ),
                EffectiveRuleV2 {
                    id: "r-big".into(),
                    target: EffectiveTarget::Direct,
                    domains: huge_domains,
                    ips: Vec::new(),
                    origin: EffectiveRouteOrigin::Custom { index: 1 },
                },
            ],
            dns_servers: vec!["9.9.9.9".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };
        let rt_ios_input = policy_runtime(
            DeviceClass::Ios,
            vec![server_target(0, m0, None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![cand(
                json!({"outbounds": [vless("b-big", "b-big.bgt.test", "00000000-0000-4000-8000-000000000096")]}),
                false,
                Some(huge_cand_routes),
                None,
                true,
            )],
        );
        let (comp_in, in_cfg, in_manifest) = compile_v2(primary, &grp_routes, &rt_ios_input, None);
        assert_eq!(left_out_map(&comp_in), BTreeMap::from([(0, "budget")]));
        assert_eq!(in_cfg, grp_base_cfg);
        assert_eq!(in_manifest, grp_base_manifest);
    }

    #[test]
    fn provider_policy_tag_collision_on_candidate_composes_without_bypass_or_duplicate_block() {
        let primary_plain = json!({"outbounds": [vless("proxy", "a.col.test", "00000000-0000-4000-8000-000000000001")]});
        // Primary with a provider tag using `elarni-` escalates both tunnels' prefix to `elarni1-`
        // while managed policy tags stay under `elarni-policy-*`.
        let primary_escalated = json!({
            "outbounds": [
                vless("proxy", "a.col.test", "00000000-0000-4000-8000-000000000001"),
                {"tag": "elarni-custom", "protocol": "freedom", "settings": {}}
            ]
        });
        let m0 = vless("m0", "m0.col.test", "00000000-0000-4000-8000-000000000010");
        let routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:media.col.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Unavailable {
                        reason: crate::policy::UnavailableReason::Missing,
                    },
                    &["full:missing.col.test"],
                    &[],
                ),
            ],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        // Candidate provider profile collides with both `elarni-policy-block` and
        // `elarni-policy-group-0` as freedom helpers (no provider balancer / non-first client).
        let colliding_candidate = json!({
            "outbounds": [
                vless("b", "b.col.test", "00000000-0000-4000-8000-000000000020"),
                {"tag": "elarni-policy-block", "protocol": "freedom", "settings": {}},
                {"tag": "elarni-policy-group-0", "protocol": "freedom", "settings": {}}
            ],
            "routing": {
                "rules": [{
                    "type": "field",
                    "domain": ["full:prov-direct.col.test"],
                    "outboundTag": "elarni-policy-block"
                }]
            }
        });
        let rt = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, m0, None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![cand(colliding_candidate, true, None, None, true)],
        );

        // 1. When primary uses `elarni-` and candidate takes an `elarni-*` tag -> excluded "tags".
        let (compiled_tags, _, _) = compile_v2(primary_plain, &routes, &rt, None);
        assert_eq!(left_out_map(&compiled_tags), BTreeMap::from([(0, "tags")]));

        // 2. When both share escalated prefix `elarni1-`, candidate's suffixed policy block and
        //    managed balancer remap cleanly onto primary's declared policy block & balancer tags.
        let (compiled, cfg, manifest) = compile_v2(primary_escalated, &routes, &rt, None);
        assert!(compiled.left_out.is_empty(), "{:?}", compiled.left_out);
        assert_eq!(manifest.required_rule_sets, vec!["elarni1-rules-1"]);
        let set_rules = cfg["elarniRuleSets"]["sets"][0]["routing"]["rules"]
            .as_array()
            .unwrap();
        // Group rule targets primary's exact managed balancer `elarni-policy-group-0`.
        assert!(set_rules.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-group-rule-0-domain"
                && r["balancerTag"] == "elarni-policy-group-0"
        }));
        // Unavailable rule reuses primary's exact `elarni-policy-block`.
        assert!(set_rules.iter().any(|r| {
            r["ruleTag"] == "elarni-policy-unavailable-rule-1-domain"
                && r["outboundTag"] == manifest.block_tag
        }));
        // Provider helper rule was copied into `elarni1-set-*` instead of colliding with blackhole.
        let prov_rule = set_rules
            .iter()
            .find(|r| r["domain"] == json!(["full:prov-direct.col.test"]))
            .unwrap();
        assert!(
            prov_rule["outboundTag"]
                .as_str()
                .unwrap()
                .starts_with("elarni1-set-")
        );
        // Verify tampered rule set omitting managed balancer fails manifest self-validation.
        let mut tampered = cfg;
        tampered["elarniRuleSets"]["sets"][0]["routing"]["balancers"] = json!([{"tag": "elarni1-failover", "selector": [format!("elarni-exact:{}", compiled.failover.unwrap().members[1].tag)]}]);
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        let mut tampered_manifest = manifest;
        tampered_manifest.config_digest = crate::catalog::sha256_hex(&tampered_bytes);
        assert_eq!(
            tampered_manifest.validate_against_config(&tampered_bytes),
            Err(PolicyManifestError::InvalidManagedBalancer)
        );
    }

    // Round 1 Finding 1 (P1): Under `sameRoutes: true`, backup DNS must never silently redirect an
    // explicit `PolicyFixed` rule to a second outbound / different IP (tested both fixed-only and
    // with an active managed policy group).
    #[test]
    fn same_routes_backup_dns_cannot_alter_fixed_rule_destination() {
        let fixed_a = vless("fixed-a", "a.test", "00000000-0000-4000-8000-000000000001");
        let primary = json!({
            "outbounds": [fixed_a.clone()],
            "dns": {"hosts": {"a.test": "127.0.0.1"}}
        });
        let backup_conflicting_dns = json!({
            "outbounds": [vless("b", "b.test", "00000000-0000-4000-8000-000000000002")],
            "dns": {"hosts": {"a.test": "127.0.0.2"}}
        });
        let backup_matching_dns = json!({
            "outbounds": [vless("c", "c.test", "00000000-0000-4000-8000-000000000003")],
            "dns": {
                "servers": ["9.9.9.9"],
                "hosts": {"a.test": "127.0.0.1"}
            }
        });
        let m0 = vless("m0", "m0.test", "00000000-0000-4000-8000-000000000010");

        // Case 1: Fixed-only primary (no active managed group).
        let fixed_only_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:pin.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let rt_fixed = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, fixed_a.clone(), None, BTreeMap::new())],
            vec![],
            vec![
                cand(backup_conflicting_dns.clone(), true, None, None, true),
                cand(backup_matching_dns.clone(), true, None, None, true),
            ],
        );
        let (comp_fixed, cfg_fixed, manifest_fixed) =
            compile_v2(primary.clone(), &fixed_only_routes, &rt_fixed, None);
        assert_eq!(left_out_map(&comp_fixed), BTreeMap::from([(0, "policy")]));
        assert_eq!(comp_fixed.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_fixed.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );
        assert_eq!(manifest_fixed.required_rule_sets, vec!["elarni-rules-1"]);
        assert_eq!(comp_fixed.budget.unwrap().policy_servers, 1);

        let fixed_outbounds: Vec<&str> = cfg_fixed["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|ob| ob["tag"].as_str())
            .filter(|tag| tag.starts_with("elarni-policy-fixed-"))
            .collect();
        assert_eq!(
            fixed_outbounds.len(),
            1,
            "must not emit a second PolicyFixed outbound: {fixed_outbounds:?}"
        );
        let primary_fixed_tag = cfg_fixed["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain"] == json!(["full:pin.test"]))
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap();
        let set_fixed_tag = cfg_fixed["elarniRuleSets"]["sets"][0]["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain"] == json!(["full:pin.test"]))
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap();
        assert_eq!(primary_fixed_tag, fixed_outbounds[0]);
        assert_eq!(set_fixed_tag, primary_fixed_tag);
        assert_eq!(
            cfg_fixed["elarniRuleSets"]["sets"][0]["dns"]["hosts"]["a.test"],
            json!("127.0.0.1")
        );

        // Case 2: Primary with BOTH an active managed group AND the fixed A rule.
        let group_and_fixed_routes = v2_routes(
            vec![
                custom_rule(
                    0,
                    EffectiveTarget::Server { slot: 0 },
                    &["full:pin.test"],
                    &[],
                ),
                custom_rule(
                    1,
                    EffectiveTarget::Group { slot: 0 },
                    &["domain:grp.test"],
                    &[],
                ),
            ],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let rt_group = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, fixed_a, None, BTreeMap::new()),
                server_target(1, m0, None, BTreeMap::new()),
            ],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![1],
                selected: Some(0),
            }],
            vec![
                cand(backup_conflicting_dns, true, None, None, true),
                cand(backup_matching_dns, true, None, None, true),
            ],
        );
        let (comp_grp, cfg_grp, manifest_grp) =
            compile_v2(primary, &group_and_fixed_routes, &rt_group, None);
        assert_eq!(left_out_map(&comp_grp), BTreeMap::from([(0, "policy")]));
        assert_eq!(comp_grp.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_grp.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );
        assert_eq!(manifest_grp.required_rule_sets, vec!["elarni-rules-1"]);
        let grp_fixed_outbounds: Vec<&str> = cfg_grp["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|ob| ob["tag"].as_str())
            .filter(|tag| tag.starts_with("elarni-policy-fixed-"))
            .collect();
        assert_eq!(grp_fixed_outbounds.len(), 1);
        let set_fixed_tag_grp = cfg_grp["elarniRuleSets"]["sets"][0]["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain"] == json!(["full:pin.test"]))
            .unwrap()["outboundTag"]
            .as_str()
            .unwrap();
        assert_eq!(set_fixed_tag_grp, grp_fixed_outbounds[0]);
    }

    // Round 1 Finding 2 (P1): A backup DNS case-folded key collision (`routesV2.staticHosts["bar.test"]`
    // colliding with provider `dns.hosts["BAR.test"]`) must exclude ONLY that backup candidate and
    // never abort the primary compile or drop subsequent valid backups.
    #[test]
    fn backup_dns_folded_key_collision_excludes_only_bad_candidate() {
        let primary = json!({"outbounds": [vless("proxy", "a.dns.test", "00000000-0000-4000-8000-000000000001")]});
        let m0 = vless("m0", "m0.dns.test", "00000000-0000-4000-8000-000000000010");
        let primary_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["domain:app.dns.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let mut colliding_backup_routes = primary_routes.clone();
        colliding_backup_routes
            .static_hosts
            .insert("bar.test".into(), vec!["198.51.100.1".into()]);
        let colliding_backup_server = json!({
            "outbounds": [vless("b0", "b0.dns.test", "00000000-0000-4000-8000-000000000002")],
            "dns": {"hosts": {"BAR.test": "198.51.100.2"}}
        });
        let valid_backup_server = json!({
            "outbounds": [vless("b1", "b1.dns.test", "00000000-0000-4000-8000-000000000003")]
        });
        let rt = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, m0, None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![
                cand(
                    colliding_backup_server,
                    false,
                    Some(colliding_backup_routes),
                    None,
                    true,
                ),
                cand(valid_backup_server, true, None, None, true),
            ],
        );

        let (compiled, _cfg, _manifest) = compile_v2(primary, &primary_routes, &rt, None);
        assert_eq!(left_out_map(&compiled), BTreeMap::from([(0, "invalid")]));
        let failover = compiled.failover.as_ref().expect("valid backup admitted");
        assert_eq!(failover.members.len(), 2);
        assert_eq!(failover.members[1].candidate, Some(1));
    }

    // Round 1 Finding 3 (P1): Duplicate provider `ruleTag`s in a backup rule set are rejected
    // before admission AND rejected by `PolicyManifest::validate_against_config` so Xray's router
    // can never omit a required rule set at core startup.
    #[test]
    fn duplicate_provider_rule_tag_in_backup_rejected_before_admission_and_in_manifest() {
        let primary = json!({"outbounds": [vless("proxy", "a.dup.test", "00000000-0000-4000-8000-000000000001")]});
        let m0 = vless("m0", "m0.dup.test", "00000000-0000-4000-8000-000000000010");
        let routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Group { slot: 0 },
                &["domain:app.dup.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let dup_backup = json!({
            "outbounds": [vless("b0", "b0.dup.test", "00000000-0000-4000-8000-000000000002")],
            "routing": {
                "rules": [
                    {"type": "field", "domain": ["full:d1.dup.test"], "outboundTag": "b0", "ruleTag": "dup"},
                    {"type": "field", "domain": ["full:d2.dup.test"], "outboundTag": "b0", "ruleTag": "dup"}
                ]
            }
        });
        let mixed_case_dup_backup = json!({
            "outbounds": [vless("b0b", "b0b.dup.test", "00000000-0000-4000-8000-000000000004")],
            "routing": {
                "rules": [
                    {"type": "field", "domain": ["full:m1.dup.test"], "outboundTag": "b0b", "ruleTag": "dup2"},
                    {"type": "field", "domain": ["full:m2.dup.test"], "outboundTag": "b0b", "RuleTag": "dup2"}
                ]
            }
        });
        let valid_backup = json!({
            "outbounds": [vless("b1", "b1.dup.test", "00000000-0000-4000-8000-000000000003")]
        });
        let rt = policy_runtime(
            DeviceClass::Desktop,
            vec![server_target(0, m0, None, BTreeMap::new())],
            vec![PolicyGroupRuntime {
                slot: 0,
                strategy: PolicyGroupStrategy::Select,
                members: vec![0],
                selected: Some(0),
            }],
            vec![
                cand(dup_backup, true, None, None, true),
                cand(mixed_case_dup_backup, true, None, None, true),
                cand(valid_backup, true, None, Some(PreferredIp::Ipv6), true),
            ],
        );

        let (compiled, cfg, manifest) = compile_v2(primary, &routes, &rt, None);
        assert_eq!(
            left_out_map(&compiled),
            BTreeMap::from([(0, "invalid"), (1, "invalid")])
        );
        let failover = compiled.failover.as_ref().expect("valid backup admitted");
        assert_eq!(failover.members.len(), 2);
        assert_eq!(failover.members[1].candidate, Some(2));
        assert_eq!(manifest.required_rule_sets, vec!["elarni-rules-1"]);

        // Direct manifest validator guard: tampering a required rule set with duplicate `ruleTag`s
        // must fail validation.
        let mut tampered = cfg;
        let set_rules = tampered["elarniRuleSets"]["sets"][0]["routing"]["rules"]
            .as_array_mut()
            .unwrap();
        set_rules.push(json!({
            "type": "field",
            "domain": ["full:x1.dup.test"],
            "outboundTag": "direct",
            "ruleTag": "dup"
        }));
        set_rules.push(json!({
            "type": "field",
            "domain": ["full:x2.dup.test"],
            "outboundTag": "direct",
            "ruleTag": "dup"
        }));
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        let mut tampered_manifest = manifest;
        tampered_manifest.config_digest = crate::catalog::sha256_hex(&tampered_bytes);
        assert_eq!(
            tampered_manifest.validate_against_config(&tampered_bytes),
            Err(PolicyManifestError::RuleTargetMismatch)
        );
    }

    // Round 1 Finding 4 (P1): Optional-only policy server targets referenced only by distinct
    // backups must NOT fail primary compilation when oversized or incompatible/ambiguous, must be
    // charged only once across multiple backups sharing the same slot, and must roll back cleanly
    // when a candidate referencing them is rejected.
    #[test]
    fn optional_only_policy_targets_do_not_break_primary_and_charge_shared_slot_once() {
        let primary = json!({"outbounds": [vless("proxy", "a.opt.test", "00000000-0000-4000-8000-000000000001")]});
        let s0 = vless("s0", "s0.opt.test", "00000000-0000-4000-8000-000000000010");
        let primary_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:zero.opt.test"],
                &[],
            )],
            &["1.1.1.1"],
            Some(RouteAction::Proxy),
            false,
        );
        let slot1_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 1 },
                &["full:one.opt.test"],
                &[],
            )],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );
        let slot2_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 2 },
                &["full:two.opt.test"],
                &[],
            )],
            &["9.9.9.9"],
            Some(RouteAction::Proxy),
            false,
        );

        let padded_vless = |tag: &str, host: &str, uuid: &str, pad_len: usize| {
            let mut ob = vless(tag, host, uuid);
            ob["streamSettings"]["network"] = json!("ws");
            ob["streamSettings"]["wsSettings"] =
                json!({"path": format!("/{}", "a".repeat(pad_len))});
            ob
        };

        // (a) Primary uses slot 0; distinct backup 0 uses oversized slot 1 (> 768 KiB on iOS) ->
        //     primary succeeds, backup 0 excluded with "budget", backup 1 admitted.
        let oversized_s1 = padded_vless(
            "s1-huge",
            "s1.opt.test",
            "00000000-0000-4000-8000-000000000011",
            800_000,
        );
        let rt_oversized = policy_runtime(
            DeviceClass::Ios,
            vec![
                server_target(0, s0.clone(), None, BTreeMap::new()),
                server_target(1, oversized_s1, None, BTreeMap::new()),
            ],
            vec![],
            vec![
                cand(
                    json!({"outbounds": [vless("b0", "b0.opt.test", "00000000-0000-4000-8000-000000000020")]}),
                    false,
                    Some(slot1_routes.clone()),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b1", "b1.opt.test", "00000000-0000-4000-8000-000000000021")]}),
                    true,
                    None,
                    None,
                    true,
                ),
            ],
        );
        let (comp_over, _, _) = compile_v2(primary.clone(), &primary_routes, &rt_oversized, None);
        assert_eq!(left_out_map(&comp_over), BTreeMap::from([(0, "budget")]));
        assert_eq!(comp_over.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_over.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );

        // (b) Primary uses slot 0; distinct backups use ambiguous/non-client slots 1 & 2 ->
        //     primary succeeds, backups 0 & 1 excluded with "policy", backup 2 admitted.
        let ambiguous_s1 = json!({
            "outbounds": [
                vless("x1", "x1.opt.test", "00000000-0000-4000-8000-000000000012"),
                vless("x2", "x2.opt.test", "00000000-0000-4000-8000-000000000013")
            ],
            "routing": {
                "balancers": [{"tag": "pick", "selector": ["x"]}],
                "rules": [{"type": "field", "domain": ["full:pick.opt.test"], "balancerTag": "pick"}]
            }
        });
        let non_client_s2 = json!({"tag": "direct", "protocol": "freedom", "settings": {}});
        let rt_bad_targets = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, s0.clone(), None, BTreeMap::new()),
                server_target(1, ambiguous_s1, None, BTreeMap::new()),
                server_target(2, non_client_s2, None, BTreeMap::new()),
            ],
            vec![],
            vec![
                cand(
                    json!({"outbounds": [vless("b0", "b0.opt.test", "00000000-0000-4000-8000-000000000022")]}),
                    false,
                    Some(slot1_routes.clone()),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b1", "b1.opt.test", "00000000-0000-4000-8000-000000000023")]}),
                    false,
                    Some(slot2_routes.clone()),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b2", "b2.opt.test", "00000000-0000-4000-8000-000000000024")]}),
                    true,
                    None,
                    None,
                    true,
                ),
            ],
        );
        let (comp_bad, _, _) = compile_v2(primary.clone(), &primary_routes, &rt_bad_targets, None);
        assert_eq!(
            left_out_map(&comp_bad),
            BTreeMap::from([(0, "policy"), (1, "policy")])
        );
        assert_eq!(comp_bad.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_bad.failover.as_ref().unwrap().members[1].candidate,
            Some(2)
        );

        // (c) Two distinct backups sharing a ~450 KiB slot 1 on iOS (768 KiB input cap) charge
        //     slot 1 ONLY ONCE so BOTH backups fit and are admitted.
        let medium_s1 = padded_vless(
            "s1-med",
            "s1m.opt.test",
            "00000000-0000-4000-8000-000000000014",
            450_000,
        );
        let rt_shared_once = policy_runtime(
            DeviceClass::Ios,
            vec![
                server_target(0, s0.clone(), None, BTreeMap::new()),
                server_target(1, medium_s1.clone(), None, BTreeMap::new()),
            ],
            vec![],
            vec![
                cand(
                    json!({"outbounds": [vless("b0", "b0.opt.test", "00000000-0000-4000-8000-000000000025")]}),
                    false,
                    Some(slot1_routes.clone()),
                    None,
                    true,
                ),
                cand(
                    json!({"outbounds": [vless("b1", "b1.opt.test", "00000000-0000-4000-8000-000000000026")]}),
                    false,
                    Some(slot1_routes),
                    None,
                    true,
                ),
            ],
        );
        let (comp_shared, _, _) =
            compile_v2(primary.clone(), &primary_routes, &rt_shared_once, None);
        assert!(
            comp_shared.left_out.is_empty(),
            "{:?}",
            comp_shared.left_out
        );
        assert_eq!(comp_shared.failover.as_ref().unwrap().members.len(), 3);

        // And when backup 0 referencing ~450 KiB slot 1 is rejected (e.g. "geofiles"), slot 1 is
        // rolled back so backup 1 referencing ~400 KiB slot 2 still fits inside the 768 KiB cap.
        let geo_slot1_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 1 },
                &["geosite:youtube"],
                &[],
            )],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );
        let medium_s2 = padded_vless(
            "s2-med",
            "s2m.opt.test",
            "00000000-0000-4000-8000-000000000015",
            400_000,
        );
        let rt_rollback = policy_runtime(
            DeviceClass::Ios,
            vec![
                server_target(0, s0, None, BTreeMap::new()),
                server_target(1, medium_s1, None, BTreeMap::new()),
                server_target(2, medium_s2, None, BTreeMap::new()),
            ],
            vec![],
            vec![
                cand(
                    json!({"outbounds": [vless("b0", "b0.opt.test", "00000000-0000-4000-8000-000000000027")]}),
                    false,
                    Some(geo_slot1_routes),
                    None,
                    false,
                ),
                cand(
                    json!({"outbounds": [vless("b1", "b1.opt.test", "00000000-0000-4000-8000-000000000028")]}),
                    false,
                    Some(slot2_routes),
                    None,
                    true,
                ),
            ],
        );
        let (comp_rb, _, _) = compile_v2(primary, &primary_routes, &rt_rollback, None);
        assert_eq!(left_out_map(&comp_rb), BTreeMap::from([(0, "geofiles")]));
        assert_eq!(comp_rb.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_rb.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );
    }

    #[test]
    fn optional_only_dns_hosts_failures_exclude_only_offending_backup() {
        let primary = json!({"outbounds": [vless("primary", "p.dns.test", "00000000-0000-4000-8000-0000000000a0")]});
        let s0 = json!({"outbounds": [vless("s0", "s0.dns.test", "00000000-0000-4000-8000-0000000000a1")]});
        let s1 = json!({"outbounds": [vless("s1", "s1.dns.test", "00000000-0000-4000-8000-0000000000a2")]});
        let primary_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 0 },
                &["full:s0.site.test"],
                &[],
            )],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );
        let slot1_routes = v2_routes(
            vec![custom_rule(
                0,
                EffectiveTarget::Server { slot: 1 },
                &["full:s1.site.test"],
                &[],
            )],
            &["8.8.8.8"],
            Some(RouteAction::Proxy),
            false,
        );
        let b0 = json!({"outbounds": [vless("b0", "b0.dns.test", "00000000-0000-4000-8000-0000000000a3")]});
        let b1 = json!({"outbounds": [vless("b1", "b1.dns.test", "00000000-0000-4000-8000-0000000000a4")]});

        // Case A: optional-only slot 1 has conflicting `s1.test` and `full:s1.test` DNS host mappings.
        // Primary (using only slot 0) MUST succeed and subsequent valid backup 1 MUST be admitted.
        let mut conflicting_hosts = BTreeMap::new();
        conflicting_hosts.insert("s1.test".to_owned(), vec!["198.51.100.1".to_owned()]);
        conflicting_hosts.insert("full:s1.test".to_owned(), vec!["198.51.100.2".to_owned()]);
        let rt_conflict = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, s0.clone(), None, BTreeMap::new()),
                server_target(1, s1.clone(), None, conflicting_hosts),
            ],
            vec![],
            vec![
                cand(b0.clone(), false, Some(slot1_routes.clone()), None, true),
                cand(b1.clone(), true, None, None, true),
            ],
        );
        let (comp_conflict, _, _) =
            compile_v2(primary.clone(), &primary_routes, &rt_conflict, None);
        assert_eq!(
            left_out_map(&comp_conflict),
            BTreeMap::from([(0, "policy")])
        );
        assert_eq!(comp_conflict.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_conflict.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );

        // Case B: optional-only slot 1 has 4,097 DNS hosts (> 4,096 per-target cap).
        // Primary MUST succeed, backup 0 MUST be excluded with "budget", and backup 1 MUST be admitted.
        let mut oversized_hosts = BTreeMap::new();
        for i in 0..4097 {
            oversized_hosts.insert(format!("h{i}.s1.test"), vec!["198.51.100.9".to_owned()]);
        }
        let rt_oversized = policy_runtime(
            DeviceClass::Desktop,
            vec![
                server_target(0, s0, None, BTreeMap::new()),
                server_target(1, s1, None, oversized_hosts),
            ],
            vec![],
            vec![
                cand(b0, false, Some(slot1_routes), None, true),
                cand(b1, true, None, None, true),
            ],
        );
        let (comp_oversized, _, _) = compile_v2(primary, &primary_routes, &rt_oversized, None);
        assert_eq!(
            left_out_map(&comp_oversized),
            BTreeMap::from([(0, "budget")])
        );
        assert_eq!(comp_oversized.failover.as_ref().unwrap().members.len(), 2);
        assert_eq!(
            comp_oversized.failover.as_ref().unwrap().members[1].candidate,
            Some(1)
        );
    }
}
