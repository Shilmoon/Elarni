//! A server that stands behind the selected one under rules of its own (rule_sets.rs).
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::model::{PacketBackend, RouteModel, RuntimeOptions};
use crate::profile::{ProfileEndpoint, compile_profile, prepare_config, profile_endpoints};
use crate::profile_tests::node;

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

fn outbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
    let found: Vec<&Value> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| outbound["tag"] == tag)
        .collect();
    assert_eq!(found.len(), 1, "outbounds tagged {tag}");
    found[0]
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
