//! `directSources`: each answer is checked against the config the same payload compiles to.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::direct_sources::{
    Certainty, Source, Sources, classified, extract_profile_manual_alternatives,
};
use crate::ffi::{
    ELARNI_STATUS_COMPILE_ERROR, ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK,
    ELARNI_STATUS_RESPONSE_TOO_LARGE,
};
use crate::geodata_tests::{TempDir, networks_file};
use crate::profile_tests::node;
use crate::test_support::{WorkClock, ffi, ffi_json};

/// The compile operation [payload] is for: compileProfile with a "profile", else compileOutbound.
fn operation(payload: &Value) -> &'static str {
    match payload.get("profile") {
        Some(_) => "compileProfile",
        None => "compileOutbound",
    }
}

/// The config [payload] compiles to, without its "files".
fn compiled(payload: &Value) -> Value {
    let mut payload = payload.clone();
    payload.as_object_mut().unwrap().remove("files");
    let (status, response) = ffi(operation(&payload), payload);
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    serde_json::from_str(response["configUtf8"].as_str().unwrap()).unwrap()
}

/// That the sources of [payload] are [expected] ("rules:certain dns:possible"), and that every
/// rule of its config that may send Direct is classified.
fn check(payload: &Value, expected: &str) {
    let (status, response) = ffi("directSources", payload.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    let profile = payload.get("profile").is_some();
    for (rule, source) in classified(&compiled(payload), "elarni-", profile) {
        assert!(source.is_some(), "unclassified Direct rule {rule}");
    }
    let expected: Vec<Value> = expected
        .split_whitespace()
        .map(|pair| {
            let (id, certainty) = pair.split_once(':').unwrap();
            json!({"id": id, "certainty": certainty})
        })
        .collect();
    assert_eq!(
        response,
        json!({"schemaVersion": 1, "sources": expected}),
        "{payload}"
    );
}

/// The first resolver pinned to the server, the second a DoH server by name, which the server
/// resolves and reaches (compile_owned_config): no DNS goes Direct unless a test says so.
fn routes(rules: Value, fallback: &str) -> Value {
    json!({"rules": rules, "dnsServers": ["1.1.1.1"], "fallbackAction": fallback,
        "dnsPolicy": {"remote": {"address": "1.1.1.1"},
            "domestic": {"address": "https://dns.example/dns-query"}}})
}

fn direct(domains: &[&str], ips: &[&str]) -> Value {
    json!({"action": "direct", "domains": domains, "ips": ips})
}

fn outbound(server: Value, routes: Value, runtime: Value) -> Value {
    json!({"outbound": server, "routes": routes, "socksPort": 10808,
        "packetBackend": "xrayTun", "runtime": runtime})
}

fn vless() -> Value {
    node("proxy", "edge.example.com")
}

/// Whether a rule of [config] has every field of [wanted].
fn has_rule(config: &Value, wanted: Value) -> bool {
    config["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| {
            let wanted = wanted.as_object().unwrap();
            wanted.iter().all(|(key, value)| &rule[key] == value)
        })
}

#[test]
fn outbound_rules_and_fallback_say_whether_they_send_direct() {
    let none = outbound(vless(), routes(json!([]), "proxy"), json!({}));
    assert!(!has_rule(
        &compiled(&none),
        json!({"outboundTag": "elarni-direct"})
    ));
    check(&none, "");

    let ru = json!([direct(&["domain:example.ru"], &[])]);
    let rule = outbound(vless(), routes(ru.clone(), "proxy"), json!({}));
    let wanted = json!({"outboundTag": "elarni-direct", "domain": ["domain:example.ru"]});
    assert!(has_rule(&compiled(&rule), wanted));
    check(&rule, "rules:certain");

    let fallback = outbound(vless(), routes(json!([]), "direct"), json!({}));
    let wanted = json!({"outboundTag": "elarni-direct", "fallback": true});
    assert!(has_rule(&compiled(&fallback), wanted));
    check(&fallback, "defaultRoute:certain");

    let both = outbound(vless(), routes(ru, "direct"), json!({}));
    check(&both, "rules:certain defaultRoute:certain");
}

#[test]
fn resolvers_pinned_to_the_server_stay_off_direct_others_follow_the_fallback() {
    // The remote resolver is pinned, the named DoH resolver goes through its bootstrap outbound,
    // which the server dials: neither is Direct though the fallback is.
    let pinned = outbound(vless(), routes(json!([]), "direct"), json!({}));
    let config = compiled(&pinned);
    let pin = json!({"inboundTag": ["elarni-dns-client"], "ip": ["1.1.1.1"],
        "outboundTag": "elarni-proxy"});
    assert!(has_rule(&config, pin));
    let outbounds = config["outbounds"].as_array().unwrap();
    let bootstrap = outbounds
        .iter()
        .find(|outbound| outbound["tag"] == "elarni-dns-bootstrap-1")
        .unwrap();
    assert_eq!(bootstrap["protocol"], "freedom");
    let dialer = &bootstrap["streamSettings"]["sockopt"]["dialerProxy"];
    assert_eq!(dialer, "elarni-proxy");
    check(&pinned, "defaultRoute:certain");

    let mut named = routes(json!([]), "direct");
    named["dnsPolicy"]["remote"]["address"] = json!("https://doh.example/dns-query");
    check(&outbound(vless(), named, json!({})), "defaultRoute:certain");

    // Resolvers without a DNS policy are not pinned: their queries take the fallback.
    let plain = json!({"rules": [], "dnsServers": ["1.1.1.1"], "fallbackAction": "direct"});
    let plain = outbound(vless(), plain, json!({}));
    let any_pin = json!({"inboundTag": ["elarni-dns-client"]});
    assert!(!has_rule(&compiled(&plain), any_pin));
    check(&plain, "defaultRoute:certain dns:certain");
}

/// The domestic resolver at [domestic] under one Direct rule for [ips], with what no rule takes
/// going to the server.
fn domestic(domestic: &str, ips: &[&str], runtime: Value) -> Value {
    let mut routes = routes(json!([direct(&[], ips)]), "proxy");
    routes["dnsPolicy"]["domestic"]["address"] = json!(domestic);
    outbound(vless(), routes, runtime)
}

#[test]
fn a_resolver_a_direct_rule_takes_by_its_address_is_dns_as_far_as_its_list_is_read() {
    let by_network = domestic("203.0.113.53", &["203.0.113.0/24"], json!({}));
    let wanted = json!({"outboundTag": "elarni-direct", "ip": ["203.0.113.0/24"]});
    assert!(has_rule(&compiled(&by_network), wanted));
    check(&by_network, "rules:certain dns:certain");

    // An unread list may hold the address, and what the rule takes is all in it.
    let by_list = domestic("203.0.113.53", &["geoip:ru"], json!({}));
    check(&by_list, "rules:possible dns:possible");

    // An unread list of an earlier rule may take the query before the Direct fallback does.
    let to_server = json!([{"action": "proxy", "domains": [], "ips": ["geoip:ru"]}]);
    let mut before = routes(to_server, "direct");
    before["dnsPolicy"]["domestic"]["address"] = json!("203.0.113.53");
    check(
        &outbound(vless(), before, json!({})),
        "defaultRoute:certain dns:possible",
    );

    // The fixture's geoip:ru holds 203.0.113.0/24 and not 192.0.2.53.
    let directory = TempDir::new("direct-sources");
    let files = json!({"networks": directory.write("geoip.dat", &networks_file())});
    let mut read = by_list;
    read["files"] = files.clone();
    check(&read, "rules:certain dns:certain");
    let mut outside = domestic("192.0.2.53", &["geoip:ru"], json!({}));
    outside["files"] = files;
    check(&outside, "rules:certain");
}

#[test]
fn the_answer_follows_the_resolvers_the_config_runs() {
    // Without the routing profile's DNS the tunnel asks 1.1.1.1, which goes to the server.
    let runtime = json!({"useDnsFromJson": false});
    let default_dns = domestic("203.0.113.53", &["203.0.113.0/24"], runtime);
    assert_eq!(compiled(&default_dns)["dns"]["servers"], json!(["1.1.1.1"]));
    check(&default_dns, "rules:certain");

    // An HTTP proxy carries no UDP, so the remote resolver is not pinned and its queries take
    // the fallback.
    let http =
        json!({"protocol": "http", "settings": {"address": "proxy.example.com", "port": 8080}});
    let http = outbound(http, routes(json!([]), "direct"), json!({}));
    let pin = json!({"inboundTag": ["elarni-dns-client"], "ip": ["1.1.1.1"]});
    assert!(!has_rule(&compiled(&http), pin));
    check(&http, "defaultRoute:certain dns:certain");
}

fn per_app(runtime: Value) -> Value {
    outbound(vless(), routes(json!([]), "proxy"), runtime)
}

#[test]
fn per_app_routing_is_direct_for_the_modes_default_and_direct_targets() {
    let proxy_only =
        per_app(json!({"perAppMode": "proxyOnly", "perAppProcesses": ["com.example.app"]}));
    let other = json!({"ruleTag": "elarni-per-app-other", "outboundTag": "elarni-direct"});
    assert!(has_rule(&compiled(&proxy_only), other));
    check(&proxy_only, "perApp:certain");

    // No routing profile assigned: no rules, and the rest goes to the server.
    let bypass = per_app(json!({"perAppMode": "bypass", "perAppProcesses": ["com.example.app"]}));
    let listed = json!({"process": ["com.example.app"], "outboundTag": "elarni-direct"});
    assert!(has_rule(&compiled(&bypass), listed));
    check(&bypass, "perApp:certain");

    let targeted = per_app(
        json!({"perAppMode": "bypass", "perAppProcesses": ["a", "b"],
        "perAppTargets": [{"process": "a", "target": "direct"}, {"process": "b", "target": "routing"}]}),
    );
    check(&targeted, "perApp:certain");

    let trojan = json!({"protocol": "trojan", "settings": {"address": "trojan.example.com",
        "port": 443, "password": "fixture-secret"}});
    let elsewhere = per_app(
        json!({"perAppMode": "bypass", "perAppProcesses": ["a", "b", "c", "d"],
        "perAppTargets": [
            {"process": "a", "target": "server", "server": trojan},
            {"process": "b", "target": "proxy", "proxy": "socks://127.0.0.1:1080"},
            {"process": "c", "target": "block"},
            {"process": "d", "target": "routing"}]}),
    );
    let direct = json!({"outboundTag": "elarni-direct"});
    assert!(!has_rule(&compiled(&elsewhere), direct));
    check(&elsewhere, "");
}

fn freedom(tag: &str) -> Value {
    json!({"tag": tag, "protocol": "freedom", "settings": {}})
}

fn profile(profile: Value, routes: Option<Value>) -> Value {
    let mut payload = json!({"profile": profile, "socksPort": 10808});
    if let Some(routes) = routes {
        payload["routes"] = routes;
    }
    payload
}

#[test]
fn a_profiles_first_outbound_rules_and_balancers_are_its_own() {
    let first_direct = json!({"outbounds": [freedom("direct"), node("proxy", "edge.example.com")],
        "routing": {"rules": [{"domain": ["domain:example.com"], "outboundTag": "proxy"}]}});
    // What no rule takes goes to the first outbound, the resolver 1.1.1.1 too.
    let alone = profile(first_direct.clone(), None);
    let fallback = json!({"outboundTag": "direct", "fallback": true});
    assert!(has_rule(&compiled(&alone), fallback));
    check(
        &alone,
        "defaultRoute:certain dns:certain profileOwn:certain",
    );
    // With a routing profile what no rule takes goes to the server, that is the profile's own
    // rules, which send it to the first outbound; the resolvers are pinned to its server.
    let routed = profile(first_direct, Some(routes(json!([]), "proxy")));
    check(&routed, "profileOwn:certain");

    let one_rule = json!({"outbounds": [node("proxy", "edge.example.com"), freedom("direct")],
        "routing": {"rules": [{"domain": ["domain:example.cn"], "outboundTag": "direct"}]}});
    check(&profile(one_rule, None), "profileOwn:certain");

    let balancer = json!({"outbounds": [node("proxy", "edge.example.com"), freedom("direct")],
        "routing": {"balancers": [{"tag": "auto", "selector": ["proxy", "direct"]}],
            "rules": [{"domain": ["domain:example.cn"], "balancerTag": "auto"}]}});
    check(&profile(balancer, None), "profileOwn:possible");

    // A freedom only dialled through and one no rule names send nothing Direct.
    let mut chained = node("proxy", "edge.example.com");
    chained["streamSettings"]["sockopt"] = json!({"dialerProxy": "fragment"});
    let helpers = json!({"outbounds": [chained, {"tag": "fragment", "protocol": "freedom",
        "settings": {"fragment": {"packets": "tlshello", "length": "100-200"}}}, freedom("spare")]});
    for routes in [None, Some(routes(json!([]), "proxy"))] {
        check(&profile(helpers.clone(), routes), "");
    }
}

#[test]
fn a_routing_profiles_dns_overrides_a_profiles_direct_resolver() {
    let own_dns = json!({"outbounds": [node("proxy", "edge.example.com"), freedom("direct")],
        "dns": {"servers": ["203.0.113.53"]},
        "routing": {"rules": [{"ip": ["203.0.113.0/24"], "outboundTag": "direct"}]}});
    let inherited = profile(own_dns.clone(), None);
    let servers = &compiled(&inherited)["dns"]["servers"];
    assert_eq!(servers, &json!(["203.0.113.53"]));
    check(&inherited, "dns:certain profileOwn:certain");

    let overridden = profile(own_dns, Some(routes(json!([]), "proxy")));
    let first = &compiled(&overridden)["dns"]["servers"][0]["address"];
    assert_eq!(first, "1.1.1.1");
    check(&overridden, "profileOwn:certain");

    // DoH queries take TCP to the server; the lookups the DNS outbound forwards to port 53 of the
    // same address may take UDP, which the profile sends Direct.
    let udp_direct = json!({"outbounds": [node("proxy", "edge.example.com"), freedom("direct")],
        "dns": {"servers": ["https://9.9.9.9/dns-query"]},
        "routing": {"rules": [{"network": "udp", "outboundTag": "direct"}]}});
    let config = compiled(&profile(udp_direct.clone(), None));
    let forward = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["protocol"] == "dns");
    assert_eq!(forward.unwrap()["settings"]["address"], "9.9.9.9");
    check(&profile(udp_direct, None), "dns:certain profileOwn:certain");
}

#[test]
fn a_failover_candidates_own_rules_may_send_direct() {
    let selected = json!({"outbounds": [node("proxy", "a.example.com")]});
    let mut payload = profile(selected, Some(routes(json!([]), "proxy")));
    let its = routes(json!([direct(&["domain:example.ru"], &[])]), "proxy");
    payload["runtime"] = json!({"failoverCandidates": [
        {"server": node("b", "b.example.com"), "routes": its}]});
    let config = compiled(&payload);
    assert!(!has_rule(&config, json!({"outboundTag": "elarni-direct"})));
    let set = config["elarniRuleSets"]["sets"][0]["routing"]["rules"].as_array();
    let to_direct = |rule: &&Value| {
        rule["outboundTag"] == "elarni-direct" && rule["domain"] == json!(["domain:example.ru"])
    };
    assert!(set.unwrap().iter().any(|rule| to_direct(&rule)));
    // Its rules apply only once the core moves to its server.
    check(&payload, "rules:possible");
}

#[test]
fn ids_come_once_in_a_fixed_order_and_certain_wins() {
    let mut found = Sources::default();
    found.add(Source::ProfileOwn, Certainty::Possible);
    found.add(Source::Dns, Certainty::Possible);
    found.add(Source::Dns, Certainty::Certain);
    found.add(Source::Dns, Certainty::Possible);
    found.add(Source::Rules, Certainty::Certain);
    let expected = json!([{"id": "rules", "certainty": "certain"},
        {"id": "dns", "certainty": "certain"}, {"id": "profileOwn", "certainty": "possible"}]);
    assert_eq!(found.json(), expected);

    // Every id at once: the provider's first outbound is Direct and the routing profile has no
    // fallback, so what no rule takes and the resolver both go there.
    let every = json!({
        "profile": {"outbounds": [freedom("direct"), node("proxy", "edge.example.com")],
            "routing": {"rules": [{"domain": ["domain:example.cn"], "outboundTag": "direct"}]}},
        "routes": {"rules": [direct(&["domain:example.ru"], &[])], "dnsServers": ["1.1.1.1"]},
        "socksPort": 10808, "packetBackend": "xrayTun",
        "runtime": {"perAppMode": "proxyOnly", "perAppProcesses": ["com.example.app"]}});
    check(
        &every,
        "rules:certain defaultRoute:certain dns:certain perApp:certain profileOwn:certain",
    );

    // An unread list may take the resolver; the network rule after it surely does.
    let mut both = domestic("203.0.113.53", &["geoip:ru"], json!({}));
    let rules = both["routes"]["rules"].as_array_mut().unwrap();
    rules.push(direct(&[], &["203.0.113.0/24"]));
    check(&both, "rules:certain dns:certain");
}

#[test]
fn what_a_compile_refuses_is_refused_alike() {
    let good = outbound(vless(), routes(json!([]), "proxy"), json!({}));
    let mut unknown = good.clone();
    unknown["bogus"] = json!(true);
    let mut bad_protocol = good.clone();
    bad_protocol["outbound"]["protocol"] = json!("freedom");
    // A per-app mode without apps is refused, so it sends nothing anywhere.
    let no_apps = per_app(json!({"perAppMode": "bypass"}));
    let bad_profile = profile(json!({"outbounds": []}), None);
    let mut both_kinds = profile(json!({"outbounds": [vless()]}), None);
    both_kinds["outbound"] = vless();
    for payload in [
        unknown,
        bad_protocol,
        no_apps,
        bad_profile,
        both_kinds,
        json!("text"),
    ] {
        let answer = ffi("directSources", payload.clone());
        assert_ne!(answer.0, ELARNI_STATUS_OK, "{payload}");
        assert_eq!(
            answer,
            ffi(operation(&payload), payload.clone()),
            "{payload}"
        );
        if payload.is_object() {
            let mut with_files = payload.clone();
            with_files["files"] = json!({});
            assert_eq!(ffi("directSources", with_files), answer, "{payload}");
        }
    }
    let no_apps = ffi("directSources", per_app(json!({"perAppMode": "bypass"})));
    assert_eq!(no_apps.0, ELARNI_STATUS_COMPILE_ERROR);
    let mut bad_files = good;
    bad_files["files"] = json!({"geoip": "/x"});
    let answer = ffi("directSources", bad_files);
    assert_eq!(answer.0, ELARNI_STATUS_INVALID_ARGUMENT);
}

#[test]
fn every_direct_rule_the_compiler_writes_has_one_source() {
    let trojan = json!({"protocol": "trojan", "settings": {"address": "trojan.example.com",
        "port": 443, "password": "fixture-secret"}});
    let runtime = json!({"perAppMode": "bypass", "perAppProcesses": ["a", "b", "c"],
        "perAppTargets": [{"process": "a", "target": "direct"},
            {"process": "b", "target": "server", "server": trojan}]});
    let route_rules = json!([direct(&["domain:example.ru", "geosite:cn"], &["203.0.113.0/24"]),
        {"action": "proxy", "domains": ["domain:example.com"], "ips": []}]);
    let provider = json!({"outbounds": [freedom("direct"), node("proxy", "edge.example.com")],
        "routing": {"balancers": [{"tag": "auto", "selector": ["proxy", "direct"]}],
            "rules": [{"domain": ["domain:example.cn"], "outboundTag": "direct"},
                {"ip": ["198.51.100.0/24"], "balancerTag": "auto"}]}});
    let mut seen = Vec::new();
    for fallback in ["direct", "proxy"] {
        let routes = routes(route_rules.clone(), fallback);
        let mut with_profile = profile(provider.clone(), Some(routes.clone()));
        with_profile["packetBackend"] = json!("xrayTun");
        with_profile["runtime"] = runtime.clone();
        let from_outbound = outbound(vless(), routes, runtime.clone());
        for (payload, is_profile) in [(from_outbound, false), (with_profile, true)] {
            for (rule, source) in classified(&compiled(&payload), "elarni-", is_profile) {
                seen.push(source.unwrap_or_else(|| panic!("unclassified Direct rule {rule}")));
            }
        }
    }
    for source in [
        Source::Rules,
        Source::DefaultRoute,
        Source::PerApp,
        Source::ProfileOwn,
    ] {
        assert!(seen.contains(&source), "{source:?} not exercised");
    }
}

/// The sources of a hand-written config, as a provider's profile could compile to.
fn sources(config: &Value) -> Value {
    let files = crate::routing_explain::GeoFiles::default();
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    crate::direct_sources::direct_sources(config, "elarni-", true, &lists)
}

#[test]
fn loopbacks_that_lead_back_to_themselves_end_the_walk() {
    // Each of the balancer's loopbacks re-enters the rule that picks among them: followed
    // without memory, a resolver's query would be walked 20^16 times.
    let looped = |count: usize| {
        let outbounds: Vec<Value> = (0..count)
            .map(|index| {
                json!({"tag": format!("loop-{index}"), "protocol": "loopback",
                    "settings": {"inboundTag": format!("in-{index}")}})
            })
            .chain([freedom("direct")])
            .collect();
        json!({"inbounds": [{"tag": "in-0"}], "outbounds": outbounds,
            "dns": {"servers": ["203.0.113.53"]},
            "routing": {"balancers": [{"tag": "all", "selector": ["loop-"]}],
                "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "all"}]}})
    };
    // Nothing on the way is Direct, and the whole of it is seen.
    assert_eq!(sources(&looped(20)), json!([]));
    // More than a walk follows: what it did not see may be Direct.
    assert_eq!(
        sources(&looped(200)),
        json!([{"id": "dns", "certainty": "possible"},
            {"id": "profileOwn", "certainty": "possible"}])
    );
}

#[test]
fn a_long_chain_of_dialers_is_read_once() {
    // Each freedom dials through the next in four ways: asked again for each, the last of a
    // chain of 40 would be read 4^16 times, and a chain longer than 16 would not be Direct.
    let chain = |last: Value| {
        let mut outbounds: Vec<Value> = (0..40)
            .map(|index| {
                let next = json!({"dialerProxy": format!("hop-{}", index + 1)});
                let tls = json!({"echSockopt": next});
                json!({"tag": format!("hop-{index}"), "protocol": "freedom",
                    "streamSettings": {"network": "xhttp", "sockopt": next, "tlsSettings": tls,
                        "xhttpSettings": {"downloadSettings": {"sockopt": next,
                            "tlsSettings": tls}}}})
            })
            .collect();
        outbounds.push(last);
        json!({"inbounds": [{"tag": "in"}], "outbounds": outbounds,
            "routing": {"rules": [{"type": "field", "network": "tcp,udp",
                "outboundTag": "hop-0"}]}})
    };
    assert_eq!(
        crate::profile::outbound_dependencies(&chain(freedom("hop-40"))["outbounds"][0]).len(),
        4
    );
    assert_eq!(
        sources(&chain(freedom("hop-40"))),
        json!([{"id": "profileOwn", "certainty": "certain"}])
    );
    // Through a server at the end of the chain none of it dials from the device.
    assert_eq!(
        sources(&chain(node("hop-40", "edge.example.com"))),
        json!([])
    );
    // Nor does a chain whose end dials back into it.
    let back = json!({"tag": "hop-40", "protocol": "freedom",
        "streamSettings": {"sockopt": {"dialerProxy": "hop-0"}}});
    assert_eq!(sources(&chain(back)), json!([]));
}

/// That the sources of hand-written [config] are [expected] ("dns:certain profileOwn:possible").
fn sees(config: &Value, expected: &str) {
    let pair = |pair: &str| {
        let (id, certainty) = pair.split_once(':').unwrap();
        json!({"id": id, "certainty": certainty})
    };
    let listed: Vec<Value> = expected.split_whitespace().map(pair).collect();
    assert_eq!(sources(config), json!(listed), "{config}");
}

/// A hand-written config with one listener, [outbounds], [rules] and resolvers [servers].
fn hand(outbounds: Value, rules: Value, servers: Value) -> Value {
    json!({"inbounds": [{"tag": "in"}], "outbounds": outbounds, "dns": {"servers": servers},
        "routing": {"rules": rules}})
}

#[test]
fn null_and_empty_conditions_are_left_out_as_the_core_leaves_them() {
    // Per-app routing writes "inboundTag": null on the rules it does not tie to a listener.
    let per_app = json!({"perAppMode": "bypass", "perAppProcesses": ["a"],
        "perAppTargets": [{"process": "a", "target": "routing"}]});
    let plain = json!({"rules": [], "dnsServers": ["1.1.1.1"], "fallbackAction": "direct"});
    let fallback = outbound(vless(), plain, per_app.clone());
    let untied = json!({"fallback": true, "inboundTag": null, "outboundTag": "elarni-direct"});
    assert!(has_rule(&compiled(&fallback), untied));
    check(&fallback, "defaultRoute:certain dns:certain");
    let ru = routes(json!([direct(&["domain:example.ru"], &[])]), "proxy");
    check(&outbound(vless(), ru, per_app), "rules:certain");

    // A provider's empty lists: the Direct rule takes the resolver's queries to port 53.
    let outbounds = json!([node("proxy", "edge.example.com"), freedom("direct")]);
    let fields = "inboundTag network ip domain protocol process attrs".split(' ');
    let empty = fields.map(|field| (field, json!([])));
    for (field, empty) in empty.chain([("inboundTag", Value::Null), ("attrs", json!({}))]) {
        let mut rule = json!({"port": "53", "outboundTag": "direct"});
        rule[field] = empty;
        let config = hand(outbounds.clone(), json!([rule]), json!(["203.0.113.53"]));
        sees(&config, "dns:certain profileOwn:certain");
    }
}

#[test]
fn rule_fields_are_read_as_the_core_reads_them() {
    // Networks are split only in one string, and not trimmed: UDP is left to the first outbound.
    let first_direct = json!([freedom("direct"), node("proxy", "edge.example.com")]);
    for network in [json!("tcp, udp"), json!(["tcp,udp"])] {
        let rules = json!([{"network": network, "outboundTag": "proxy"}]);
        let config = hand(first_direct.clone(), rules, json!([]));
        sees(&config, "defaultRoute:certain profileOwn:certain");
    }

    // Sites are split in one string; "domains" stands in for "domain", empty or not.
    let doh = json!(["https://dns.example/dns-query"]);
    let outbounds = json!([node("proxy", "edge.example.com"), freedom("direct")]);
    for mut rule in [
        json!({"domain": "domain:a.example,domain:dns.example"}),
        json!({"domain": ["domain:a.example"], "domains": ["domain:dns.example"]}),
        json!({"domain": ["domain:a.example"], "domains": [], "network": "tcp"}),
    ] {
        rule["outboundTag"] = json!("direct");
        let config = hand(outbounds.clone(), json!([rule]), doh.clone());
        sees(&config, "dns:certain profileOwn:certain");
    }

    // The core dials an h2c resolver on port 443 too when its URL names none.
    for address in [
        "https://dns.example/dns-query",
        "h2c://dns.example/dns-query",
        "h2c://dns.M\u{dc}nchen.example/dns-query",
    ] {
        let names = ["full:dns.example", "full:dns.xn--mnchen-3ya.example"];
        let rules = json!([{"domain": names, "port": "443", "outboundTag": "direct"}]);
        let config = hand(outbounds.clone(), rules, json!([address]));
        sees(&config, "dns:certain profileOwn:certain");
    }

    // The core keeps a site's spaces, so " dns.example" takes no name; not read alike, it may.
    let rules = json!([{"domain": [" dns.example"], "outboundTag": "proxy"}]);
    let config = hand(first_direct.clone(), rules, doh);
    let all = "defaultRoute:certain dns:possible profileOwn:certain";
    sees(&config, all);
    // A field this does not read may take every connection.
    let rules = json!([{"localOS": ["darwin"], "outboundTag": "proxy"}]);
    let config = hand(first_direct, rules, json!([]));
    sees(&config, "defaultRoute:possible profileOwn:possible");
}

#[test]
fn a_freedom_dials_through_its_socket_dialer() {
    let proxy = node("proxy", "edge.example.com");
    let to = |tag: &str| json!({"inboundTag": ["in"], "network": "tcp,udp", "outboundTag": tag});
    // TLS settings without TLS are not read: the socket is dialled from the device.
    let ech = json!({"tag": "out", "protocol": "freedom", "streamSettings": {"security": "none",
        "tlsSettings": {"echSockopt": {"dialerProxy": "proxy"}}}});
    let config = hand(json!([proxy, ech]), json!([to("out")]), json!([]));
    sees(&config, "profileOwn:certain");
    // Through a server, with another dialer from the device: possibly Direct.
    let mixed = json!({"tag": "out", "protocol": "freedom", "streamSettings": {"security": "tls",
        "sockopt": {"dialerProxy": "proxy"}, "tlsSettings": {"echSockopt": {"dialerProxy": "direct"}}}});
    let config = hand(
        json!([proxy, mixed, freedom("direct")]),
        json!([to("out")]),
        json!([]),
    );
    sees(&config, "profileOwn:possible");

    // A loopback dialer re-enters the router, here to a rule that sends it Direct.
    let looped = json!({"tag": "out", "protocol": "freedom",
        "streamSettings": {"sockopt": {"dialerProxy": "hop"}}});
    let hop = json!({"tag": "hop", "protocol": "loopback", "settings": {"inboundTag": "hop-in"}});
    let rules = json!([to("out"),
        {"inboundTag": ["hop-in"], "network": "tcp,udp", "outboundTag": "direct"}]);
    let config = hand(
        json!([proxy, looped, hop, freedom("direct")]),
        rules,
        json!([]),
    );
    sees(&config, "profileOwn:certain");

    // A loopback without an inbound tag re-enters with an empty one, which only rules not tied to
    // a listener take.
    let bare = json!({"tag": "loop", "protocol": "loopback", "settings": {}});
    let rules = json!([to("loop"), {"network": "tcp,udp", "outboundTag": "direct"}]);
    let config = hand(json!([proxy, bare, freedom("direct")]), rules, json!([]));
    sees(&config, "profileOwn:certain");
}

#[test]
fn a_balancer_that_can_fail_leaves_it_to_the_first_outbound() {
    let balanced = |balancer: Value, expected: &str| {
        let outbounds = json!([freedom("direct"), node("proxy", "edge.example.com")]);
        let rules = json!([{"network": "tcp,udp", "balancerTag": "auto"}]);
        let mut config = hand(outbounds, rules, json!([]));
        config["routing"]["balancers"] = json!([balancer]);
        sees(&config, expected);
    };
    // Without a fallback, a strategy that picks by observations picks nothing until there are
    // some, and the core takes the first outbound.
    for strategy in ["leastPing", "leastLoad"] {
        let mut balancer =
            json!({"tag": "auto", "selector": ["proxy"], "strategy": {"type": strategy}});
        balanced(balancer.clone(), "profileOwn:possible");
        balancer["fallbackTag"] = json!("proxy");
        balanced(balancer, "");
    }
    balanced(json!({"tag": "auto", "selector": ["proxy"]}), "");
    // One that selects no outbound always fails.
    balanced(
        json!({"tag": "auto", "selector": ["none"]}),
        "profileOwn:certain",
    );
    // With an observatory any strategy picks nothing once every selected outbound is found dead
    // (strategy_random.go, balancing.go RoundRobinStrategy).
    for key in ["observatory", "burstObservatory"] {
        let outbounds = json!([freedom("direct"), node("proxy", "edge.example.com")]);
        let rules = json!([{"network": "tcp,udp", "balancerTag": "auto"}]);
        let mut config = hand(outbounds, rules, json!([]));
        config["routing"]["balancers"] = json!([{"tag": "auto", "selector": ["proxy"]}]);
        config[key] = json!({"subjectSelector": ["proxy"]});
        sees(&config, "profileOwn:possible");
    }

    // The walk ends before the last of 65 loopbacks, which alone reaches the first outbound:
    // whatever it could still have found may be Direct.
    let tags: Vec<String> = (0..65).map(|index| format!("loop-{index:02}")).collect();
    let loopback = |tag: &String| json!({"tag": tag, "protocol": "loopback", "settings": {"inboundTag": format!("{tag}-in")}});
    let mut outbounds = vec![
        freedom("direct"),
        json!({"tag": "block", "protocol": "blackhole"}),
    ];
    outbounds.extend(tags.iter().map(loopback));
    let blocked: Vec<String> = tags[..64].iter().map(|tag| format!("{tag}-in")).collect();
    let rules = json!([{"inboundTag": ["in"], "network": "tcp,udp", "balancerTag": "all"},
        {"inboundTag": blocked, "network": "tcp,udp", "outboundTag": "block"}]);
    let mut config = hand(json!(outbounds), rules, json!([]));
    config["routing"]["balancers"] = json!([{"tag": "all", "selector": ["loop-"]}]);
    sees(&config, "defaultRoute:possible profileOwn:possible");
}

#[test]
fn a_backup_servers_dns_outbound_asks_its_own_resolver() {
    let backup = json!({"outbounds": [node("proxy", "b.example.com"), freedom("direct")],
        "dns": {"servers": ["https://9.9.9.9/dns-query"]},
        "routing": {"rules": [{"ip": ["9.9.9.9"], "port": 53, "outboundTag": "direct"}]}});
    check(
        &profile(backup.clone(), None),
        "dns:certain profileOwn:certain",
    );
    let mut payload = profile(json!({"outbounds": [node("proxy", "a.example.com")]}), None);
    payload["runtime"] = json!({"failoverCandidates": [{"server": backup}]});
    let set = &compiled(&payload)["elarniRuleSets"]["sets"][0];
    assert_eq!(set["dnsOutbounds"]["elarni-dns"]["address"], "9.9.9.9");
    check(&payload, "dns:possible profileOwn:possible");
}

#[test]
fn a_resolver_for_some_names_is_asked_over_tcp_too() {
    // The DNS outbound sends a TCP query for example.cn to 9.9.9.9 over TCP.
    let scoped = json!({"outbounds": [node("proxy", "a.example.com"), freedom("direct")],
        "dns": {"servers": ["1.1.1.1", {"address": "9.9.9.9", "domains": ["domain:example.cn"]}]},
        "routing": {"rules": [{"network": "tcp", "ip": ["9.9.9.9"], "outboundTag": "direct"}]}});
    check(&profile(scoped, None), "dns:possible profileOwn:certain");
}

#[test]
fn a_direct_rule_after_one_that_takes_the_same_is_never_reached() {
    let same = json!([{"action": "proxy", "domains": ["domain:example.ru"], "ips": []},
        direct(&["domain:example.ru"], &[])]);
    check(&outbound(vless(), routes(same, "proxy"), json!({})), "");
}

#[test]
fn a_compile_too_large_to_answer_is_refused_alike() {
    let note = "x".repeat(12 * 1024 * 1024);
    let spare = json!({"tag": "spare", "protocol": "freedom", "settings": {"note": note}});
    let payload = profile(json!({"outbounds": [vless(), spare]}), None);
    let refused = (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null);
    assert_eq!(ffi("compileProfile", payload.clone()), refused);
    assert_eq!(ffi("directSources", payload), refused);
}

/// A DNS outbound that sends on to 1.1.1.1, with [dialer] as its socket dialer.
fn dns_out(tag: &str, dialer: Option<&str>) -> Value {
    let mut outbound = json!({"tag": tag, "protocol": "dns", "settings": {"address": "1.1.1.1"}});
    if let Some(dialer) = dialer {
        outbound["streamSettings"] = json!({"sockopt": {"dialerProxy": dialer}});
    }
    outbound
}

fn loopback(tag: &str, inbound: &str) -> Value {
    json!({"tag": tag, "protocol": "loopback", "settings": {"inboundTag": inbound}})
}

#[test]
fn a_dns_outbound_sends_a_resolvers_names_on_by_its_own_dialer() {
    let proxy = node("proxy", "edge.example.com");
    let outbounds = json!([
        proxy,
        dns_out("dns-out", Some("hop")),
        loopback("hop", "hop-in"),
        freedom("direct")
    ]);
    let to = |network: &str| {
        json!({"inboundTag": ["hop-in"], "network": network,
        "ip": ["9.9.9.9"], "outboundTag": "direct"})
    };
    // To the resolver's address on the network the query came by, from the dialer's listener;
    // over TCP alone to a tcp:// one. The key is read in any case, as Xray reads it.
    let own = json!({"address": "9.9.9.9", "domains": ["domain:example.cn"]});
    let cased = json!({"address": "9.9.9.9", "Domains": ["domain:example.cn"]});
    let tcp = json!({"address": "tcp://9.9.9.9", "domains": ["domain:example.cn"]});
    for (server, network, expected) in [
        (&own, "udp", "dns:possible"),
        (&own, "tcp", "dns:possible"),
        (&cased, "udp", "dns:possible"),
        (&tcp, "tcp", "dns:possible"),
        (&tcp, "udp", ""),
    ] {
        let servers = json!(["1.1.1.1", server]);
        sees(
            &hand(outbounds.clone(), json!([to(network)]), servers),
            expected,
        );
    }
    // What is sent on to a tcp:// one with port 0 goes to port 53 (plainEndpoint).
    let zero = json!({"address": "tcp://9.9.9.9:0", "domains": ["domain:example.cn"]});
    let mut rule = to("tcp");
    rule["port"] = json!(53);
    let servers = json!(["1.1.1.1", zero]);
    sees(
        &hand(outbounds.clone(), json!([rule]), servers),
        "dns:possible",
    );
    // A resolver written as its address alone has no names of its own.
    let config = hand(outbounds, json!([to("udp")]), json!(["1.1.1.1", "9.9.9.9"]));
    sees(&config, "");
}

#[test]
fn a_dns_outbound_that_dials_from_the_device_may_send_direct() {
    let proxy = node("proxy", "edge.example.com");
    let with = |dialer: Option<&str>, expected: &str| {
        let outbounds = json!([proxy, dns_out("dns-out", dialer), freedom("direct")]);
        sees(&hand(outbounds, json!([]), json!(["1.1.1.1"])), expected);
    };
    with(None, "dns:possible");
    with(Some("direct"), "dns:possible");
    with(Some("proxy"), "");
}

#[test]
fn resolver_queries_are_followed_once_each_and_only_so_many() {
    // 1,000 DNS outbounds, dialling through [hops] loopbacks with a listener each.
    let outbounds = |hops: usize| {
        let mut outbounds = vec![node("proxy", "edge.example.com")];
        for index in 0..1000 {
            let hop = format!("hop-{}", index % hops);
            outbounds.push(dns_out(&format!("dns-{index}"), Some(&hop)));
        }
        outbounds.extend(
            (0..hops).map(|index| loopback(&format!("hop-{index}"), &format!("in-{index}"))),
        );
        json!(outbounds)
    };
    let servers = |count: usize| -> Vec<Value> {
        (0..count)
            .map(|index| {
                json!({"address": format!("10.1.{}.{}", index / 250, index % 250),
                "domains": ["domain:example.cn"]})
            })
            .collect()
    };
    // 2,000 resolvers with names of their own, sent on from 20 listeners over UDP and TCP: 80,000
    // different queries, and each resolver's own. Past 256 the rest may go anywhere.
    let config = hand(outbounds(20), json!([]), json!(servers(2000)));
    assert_eq!(
        crate::direct_sources::asked(&config, "elarni-", true),
        [257]
    );
    sees(&config, "dns:possible");
    // The same query of many outbounds is one: 3 resolvers, each asked over UDP and sent on over
    // both, and what the outbounds send on to 1.1.1.1 over both.
    let config = hand(outbounds(1), json!([]), json!(servers(3)));
    assert_eq!(crate::direct_sources::asked(&config, "elarni-", true), [11]);
    sees(&config, "");
}

// ---------------------------------------------------------------------------
// PR 23 · Policy- and manifest-aware directSources tests
// ---------------------------------------------------------------------------

use crate::direct_sources::{
    DirectSourcesContext, DirectSourcesGroupState, DirectSourcesLiveState, LiveGroupSelectionState,
    classified_with_context, direct_sources_with_context,
};
use crate::ffi::ELARNI_STATUS_UNSUPPORTED_VERSION;
use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};
use crate::policy_manifest::{
    POLICY_MANIFEST_VERSION, PolicyGroupManifest, PolicyManifest, PolicyMemberManifest,
    PolicyOwnerManifest, PolicyRuleManifest,
};

fn expected_sources(expected: &str) -> Vec<Value> {
    expected
        .split_whitespace()
        .map(|pair| {
            let (id, certainty) = pair.split_once(':').unwrap();
            json!({"id": id, "certainty": certainty})
        })
        .collect()
}

fn check_v2(payload: &Value, expected: &str) {
    let (status, response) = ffi("directSources", payload.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response,
        json!({
            "schemaVersion": 1,
            "policyVersion": ROUTING_POLICY_VERSION,
            "sources": expected_sources(expected),
        }),
        "{payload}"
    );
}

fn v2_dns_policy(system_domains: &[&str]) -> Value {
    let mut policy = json!({
        "remote": {"address": "https://1.1.1.1/dns-query"},
        "domestic": {"address": "https://9.9.9.9/dns-query"},
    });
    if !system_domains.is_empty() {
        policy["systemDomains"] = json!(system_domains);
    }
    policy
}

fn v2_rule(id: &str, idx: u32, target: Value, domains: &[&str], ips: &[&str]) -> Value {
    json!({
        "id": id,
        "target": target,
        "domains": domains,
        "ips": ips,
        "origin": {"kind": "custom", "index": idx},
    })
}

fn v2_routes(rules: Value, fallback: &str, system_domains: &[&str]) -> Value {
    json!({
        "version": 2,
        "rules": rules,
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": fallback,
        "dnsPolicy": v2_dns_policy(system_domains),
    })
}

fn v2_policy_runtime(servers: Value, groups: Value) -> Value {
    json!({
        "version": ROUTING_POLICY_VERSION,
        "revision": 7,
        "budgetClass": "desktop",
        "servers": servers,
        "groups": groups,
    })
}

fn v2_server_slot(slot: u32, host: &str) -> Value {
    json!({"slot": slot, "server": node(&format!("s-{slot}"), host)})
}

fn v2_outbound_payload(routes_v2: Value, runtime: Value) -> Value {
    json!({
        "policyVersion": ROUTING_POLICY_VERSION,
        "outbound": vless(),
        "routesV2": routes_v2,
        "socksPort": 10808,
        "packetBackend": "xrayTun",
        "runtime": runtime,
    })
}

fn v2_profile_payload(profile: Value, routes_v2: Value, runtime: Value) -> Value {
    json!({
        "policyVersion": ROUTING_POLICY_VERSION,
        "profile": profile,
        "routesV2": routes_v2,
        "socksPort": 10808,
        "packetBackend": "xrayTun",
        "runtime": runtime,
    })
}

#[test]
fn v2_explicit_direct_fallback_shadowing_and_geodata_certainty() {
    let direct_rule = v2_rule(
        "r-direct",
        0,
        json!({"kind": "direct"}),
        &["domain:example.ru"],
        &[],
    );
    let payload = v2_outbound_payload(v2_routes(json!([direct_rule]), "proxy", &[]), json!({}));
    check_v2(&payload, "rules:certain");

    // Verify classified_with_context classifies every v2 compiled Direct rule cleanly.
    let (status, compiled_resp) = ffi("compileOutbound", payload.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{compiled_resp}");
    let cfg: Value = serde_json::from_str(compiled_resp["configUtf8"].as_str().unwrap()).unwrap();
    let manifest: PolicyManifest =
        serde_json::from_value(compiled_resp["policyManifest"].clone()).unwrap();
    let ctx = DirectSourcesContext {
        policy_manifest: Some(&manifest),
        ..DirectSourcesContext::default()
    };
    let rules_found = classified_with_context(&cfg, "elarni-", false, &ctx);
    assert!(!rules_found.is_empty());
    for (rule, source) in rules_found {
        assert!(source.is_some(), "unclassified v2 Direct rule {rule}");
    }

    // Shadowed by an earlier unavailable (forced blackhole) rule with identical matcher -> no Direct.
    let shadowed = v2_outbound_payload(
        v2_routes(
            json!([
                v2_rule(
                    "r-unavail",
                    0,
                    json!({"kind": "unavailable", "reason": "missing"}),
                    &["domain:example.ru"],
                    &[]
                ),
                v2_rule(
                    "r-direct",
                    1,
                    json!({"kind": "direct"}),
                    &["domain:example.ru"],
                    &[]
                ),
            ]),
            "proxy",
            &[],
        ),
        json!({}),
    );
    check_v2(&shadowed, "");

    // Direct default fallback in v2.
    let fb = v2_outbound_payload(v2_routes(json!([]), "direct", &[]), json!({}));
    check_v2(&fb, "defaultRoute:certain");

    // Unread geoip/!geoip/ext list -> conservative possible; loaded geofile -> certain.
    let unread_geo = v2_outbound_payload(
        v2_routes(
            json!([v2_rule(
                "r-geo",
                0,
                json!({"kind": "direct"}),
                &[],
                &["!geoip:ru"]
            )]),
            "proxy",
            &[],
        ),
        json!({}),
    );
    check_v2(&unread_geo, "rules:possible");

    let dir = TempDir::new("direct-sources-v2-geo");
    let mut loaded_geo = unread_geo;
    loaded_geo["files"] = json!({"networks": dir.write("geoip.dat", &networks_file())});
    check_v2(&loaded_geo, "rules:certain");
}

#[test]
fn v2_server_only_policy_groups_and_observatory_never_emit_false_direct() {
    let servers = json!([
        v2_server_slot(0, "g0.example.com"),
        v2_server_slot(1, "g1.example.com")
    ]);
    for (strategy, selected) in [
        ("select", Some(json!(0))),
        ("select", None),
        ("fallback", None),
        ("url-test", None),
    ] {
        let mut group = json!({"slot": 0, "strategy": strategy, "members": [0, 1]});
        if let Some(sel) = selected {
            group["selected"] = sel;
        }
        let pr = v2_policy_runtime(servers.clone(), json!([group]));
        let rules = json!([v2_rule(
            "r-grp",
            0,
            json!({"kind": "group", "slot": 0}),
            &["domain:media.example"],
            &[]
        )]);

        // Outbound compile + every liveState variant must never report Direct.
        for live in [
            None,
            Some(json!({"groups": [{"slot": 0, "state": "active", "activeMember": 1}]})),
            Some(json!({"groups": [{"slot": 0, "state": "blocked"}]})),
            Some(json!({"groups": [{"slot": 0, "state": "unknown"}]})),
        ] {
            let mut payload = v2_outbound_payload(
                v2_routes(rules.clone(), "proxy", &[]),
                json!({"policyRouting": pr}),
            );
            if let Some(live) = live {
                payload["liveState"] = live;
            }
            check_v2(&payload, "");
        }

        // Provider profile whose outbounds[0] is freedom("direct") WITH observatory:
        // managed policy balancer MUST fail closed to policy-block, never fall back to outbounds[0]!
        let provider = json!({
            "outbounds": [freedom("direct"), node("p-srv", "prov.example.com")],
            "observatory": {"subjectSelector": ["p-srv"]},
            "routing": {"rules": [{"domain": ["domain:prov.example"], "outboundTag": "p-srv"}]}
        });
        let payload = v2_profile_payload(
            provider,
            v2_routes(rules, "block", &[]),
            json!({"policyRouting": pr}),
        );
        check_v2(&payload, "");
    }
}

#[test]
fn v2_blocked_member_unavailable_target_and_prepared_blackhole_never_false_direct() {
    // 1. Unavailable target & HTTP proxy UDP drop -> forced blackhole, never Direct.
    let http_server = json!({
        "slot": 0,
        "server": {"protocol": "http", "settings": {"address": "http.example.com", "port": 8080}}
    });
    let pr_http = v2_policy_runtime(
        json!([http_server]),
        json!([{"slot": 0, "strategy": "select", "members": [0], "selected": 0}]),
    );
    let payload_http = v2_outbound_payload(
        v2_routes(
            json!([
                v2_rule(
                    "r-unavail",
                    0,
                    json!({"kind": "unavailable", "reason": "excluded"}),
                    &["domain:dead.example"],
                    &[]
                ),
                v2_rule(
                    "r-http-grp",
                    1,
                    json!({"kind": "group", "slot": 0}),
                    &["domain:web.example"],
                    &[]
                ),
            ]),
            "proxy",
            &[],
        ),
        json!({"policyRouting": pr_http}),
    );
    check_v2(&payload_http, "");

    // 2. Full compile -> prepareConfig with failed group members (partial and total blackout)
    //    analyzed via prepared-config directSources with re-prepared PolicyManifest.
    let pr = v2_policy_runtime(
        json!([
            v2_server_slot(0, "m0.example.com"),
            v2_server_slot(1, "m1.example.com")
        ]),
        json!([{"slot": 0, "strategy": "select", "members": [0, 1], "selected": 0}]),
    );
    let compile_req = v2_outbound_payload(
        v2_routes(
            json!([v2_rule(
                "r-grp",
                0,
                json!({"kind": "group", "slot": 0}),
                &["domain:media.example"],
                &[]
            )]),
            "proxy",
            &[],
        ),
        json!({"policyRouting": pr}),
    );
    // Compile-payload with unpreparedMembers marking both members unprepared -> no Direct.
    let mut with_unprepared = compile_req.clone();
    with_unprepared["unpreparedMembers"] =
        json!([{"group": 0, "member": 0}, {"group": 0, "member": 1}]);
    check_v2(&with_unprepared, "");

    let (status, compiled_resp) = ffi("compileOutbound", compile_req.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{compiled_resp}");
    let (status, prep_resp) = ffi(
        "prepareConfig",
        json!({
            "configUtf8": compiled_resp["configUtf8"],
            "policyManifest": compiled_resp["policyManifest"],
            "resolved": {"edge.example.com": "198.51.100.1"},
            "unavailable": ["m0.example.com", "m1.example.com"],
            "pin": true
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{prep_resp}");
    assert_eq!(prep_resp["closedGroups"], json!([0]));
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": prep_resp["configUtf8"],
            "policyManifest": prep_resp["policyManifest"],
        }),
        "",
    );

    // 3. Even if a manifest group references a freedom member that is unprepared, blackholed,
    //    or in failed_outbounds, it is NEVER Direct.
    let config = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("elarni-proxy", "edge.example.com"),
            {"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {}},
            freedom("elarni-policy-group-direct"),
            {"tag": "elarni-policy-group-dead", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "balancers": [{"tag": "elarni-policy-group-0", "selector": ["elarni-exact:elarni-policy-block"]}],
            "rules": [
                {"type": "field", "domain": ["domain:x.example"], "balancerTag": "elarni-policy-group-0", "ruleTag": "elarni-policy-group-rule-0-domain"},
                {"type": "field", "network": "tcp,udp", "fallback": true, "outboundTag": "elarni-proxy"}
            ]
        }
    });
    let manifest_unprepared = PolicyManifest {
        version: POLICY_MANIFEST_VERSION,
        revision: 1,
        config_digest: "0".repeat(64),
        block_tag: "elarni-policy-block".into(),
        requires_default_proxy: true,
        required_rule_sets: vec![],
        groups: vec![PolicyGroupManifest {
            slot: 0,
            balancer: "elarni-policy-group-0".into(),
            strategy: PolicyGroupStrategy::Select,
            members: vec![
                PolicyMemberManifest {
                    slot: 0,
                    tag: "elarni-policy-group-direct".into(),
                    prepared: false,
                },
                PolicyMemberManifest {
                    slot: 1,
                    tag: "elarni-policy-group-dead".into(),
                    prepared: true,
                },
            ],
            selected: None,
            interval_seconds: None,
            tolerance_ms: None,
        }],
        rules: vec![PolicyRuleManifest {
            slot: 0,
            tags: vec!["elarni-policy-group-rule-0-domain".into()],
            group: 0,
        }],
        owners: vec![PolicyOwnerManifest {
            tag: "elarni-policy-group-dead".into(),
            group: 0,
            member: 1,
        }],
    };
    let files = crate::routing_explain::GeoFiles::default();
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    let ctx = DirectSourcesContext {
        policy_manifest: Some(&manifest_unprepared),
        ..DirectSourcesContext::default()
    };
    assert_eq!(
        direct_sources_with_context(&config, "elarni-", false, &lists, &ctx),
        json!([])
    );

    // Same member marked prepared:true, but listed in failed_outbounds -> still NEVER Direct.
    let mut manifest_failed = manifest_unprepared;
    manifest_failed.groups[0].members[0].prepared = true;
    manifest_failed.groups[0].selected = Some(0);
    let ctx_failed = DirectSourcesContext {
        policy_manifest: Some(&manifest_failed),
        failed_outbounds: std::collections::BTreeSet::from(["elarni-policy-group-direct".into()]),
        ..DirectSourcesContext::default()
    };
    assert_eq!(
        direct_sources_with_context(&config, "elarni-", false, &lists, &ctx_failed),
        json!([])
    );
}

#[test]
fn imported_manual_direct_is_certain_when_active_and_possible_when_inactive() {
    // 1. Provider profile elarniGroups manual select: active DIRECT -> certain, inactive -> possible.
    let make_profile = |selected: &str| {
        json!({
            "outbounds": [
                node("p1", "p1.example.com"),
                {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
                freedom("DIRECT"),
                {"tag": "REJECT", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "CHOICE", "type": "select", "options": ["p1", "DIRECT", "REJECT"], "selected": selected}
            ],
            "routing": {
                "rules": [{"domain": ["domain:site.example"], "outboundTag": "CHOICE"}]
            }
        })
    };
    // Active manual DIRECT (v1 & v2).
    check(&profile(make_profile("DIRECT"), None), "profileOwn:certain");
    check_v2(
        &v2_profile_payload(
            make_profile("DIRECT"),
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "profileOwn:certain",
    );
    // Inactive manual DIRECT alternative (selected = p1): possible, never lost and never certain!
    check(&profile(make_profile("p1"), None), "profileOwn:possible");
    check_v2(
        &v2_profile_payload(
            make_profile("p1"),
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "profileOwn:possible",
    );
    // Active REJECT (blackhole) with inactive manual DIRECT -> possible (from DIRECT, not REJECT).
    check(
        &profile(make_profile("REJECT"), None),
        "profileOwn:possible",
    );

    // Manual select with only proxy + REJECT (no DIRECT option) -> never Direct.
    let no_direct_group = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
            {"tag": "REJECT", "protocol": "blackhole", "settings": {}}
        ],
        "elarniGroups": [
            {"name": "CHOICE", "type": "select", "options": ["p1", "REJECT"], "selected": "p1"}
        ],
        "routing": {"rules": [{"domain": ["domain:site.example"], "outboundTag": "CHOICE"}]}
    });
    check(&profile(no_direct_group, None), "");

    // Nested elarniGroups (MAIN -> SUB -> DIRECT) inactive -> possible.
    let nested = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            {"tag": "MAIN", "protocol": "blackhole", "settings": {}},
            {"tag": "SUB", "protocol": "blackhole", "settings": {}},
            freedom("DIRECT")
        ],
        "elarniGroups": [
            {"name": "MAIN", "type": "select", "options": ["p1", "SUB"], "selected": "p1"},
            {"name": "SUB", "type": "select", "options": ["p1", "DIRECT"], "selected": "p1"}
        ],
        "routing": {"rules": [{"domain": ["domain:nested.example"], "outboundTag": "MAIN"}]}
    });
    check(&profile(nested, None), "profileOwn:possible");

    // Unused/unreachable manual group with DIRECT -> not Direct.
    let unused = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            {"tag": "UNUSED", "protocol": "blackhole", "settings": {}},
            freedom("DIRECT")
        ],
        "elarniGroups": [
            {"name": "UNUSED", "type": "select", "options": ["p1", "DIRECT"], "selected": "p1"}
        ],
        "routing": {"rules": [{"domain": ["domain:site.example"], "outboundTag": "p1"}]}
    });
    check(&profile(unused, None), "");

    // Manual group as outbounds[0] (default route): active DIRECT -> certain, inactive -> possible.
    let first_group = |selected: &str| {
        json!({
            "outbounds": [
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                node("p1", "p1.example.com"),
                freedom("DIRECT")
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["p1", "DIRECT"], "selected": selected}
            ]
        })
    };
    check(
        &profile(first_group("DIRECT"), None),
        "defaultRoute:certain dns:certain profileOwn:certain",
    );
    check(
        &profile(first_group("p1"), None),
        "defaultRoute:possible dns:possible profileOwn:possible",
    );

    // Prepared-config mode with manualGroups recovers inactive manual DIRECT.
    let compiled_inactive = compiled(&profile(make_profile("p1"), None));
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": compiled_inactive,
            "isProfile": true,
            "manualGroups": [
                {"name": "CHOICE", "options": ["p1", "DIRECT", "REJECT"], "selected": "p1"}
            ]
        }),
        "profileOwn:possible",
    );

    // 2. PolicyManifest manual `select` group with [proxy, freedom]: active -> certain,
    //    inactive / closed / unknown -> possible.
    let manifest_config = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("elarni-proxy", "edge.example.com"),
            {"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {}},
            node("elarni-policy-group-p0", "m0.example.com"),
            freedom("elarni-policy-group-d1")
        ],
        "routing": {
            "balancers": [{"tag": "elarni-policy-group-0", "selector": ["elarni-exact:elarni-policy-block"]}],
            "rules": [
                {"type": "field", "domain": ["domain:m.example"], "balancerTag": "elarni-policy-group-0", "ruleTag": "elarni-policy-group-rule-0-domain"},
                {"type": "field", "network": "tcp,udp", "fallback": true, "outboundTag": "elarni-proxy"}
            ]
        }
    });
    let mut manifest = PolicyManifest {
        version: POLICY_MANIFEST_VERSION,
        revision: 1,
        config_digest: "0".repeat(64),
        block_tag: "elarni-policy-block".into(),
        requires_default_proxy: true,
        required_rule_sets: vec![],
        groups: vec![PolicyGroupManifest {
            slot: 0,
            balancer: "elarni-policy-group-0".into(),
            strategy: PolicyGroupStrategy::Select,
            members: vec![
                PolicyMemberManifest {
                    slot: 0,
                    tag: "elarni-policy-group-p0".into(),
                    prepared: true,
                },
                PolicyMemberManifest {
                    slot: 1,
                    tag: "elarni-policy-group-d1".into(),
                    prepared: true,
                },
            ],
            selected: Some(1),
            interval_seconds: None,
            tolerance_ms: None,
        }],
        rules: vec![PolicyRuleManifest {
            slot: 0,
            tags: vec!["elarni-policy-group-rule-0-domain".into()],
            group: 0,
        }],
        owners: vec![
            PolicyOwnerManifest {
                tag: "elarni-policy-group-p0".into(),
                group: 0,
                member: 0,
            },
            PolicyOwnerManifest {
                tag: "elarni-policy-group-d1".into(),
                group: 0,
                member: 1,
            },
        ],
    };
    let files = crate::routing_explain::GeoFiles::default();
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    // Static selected=1 (DIRECT) -> certain.
    assert_eq!(
        direct_sources_with_context(
            &manifest_config,
            "elarni-",
            false,
            &lists,
            &DirectSourcesContext {
                policy_manifest: Some(&manifest),
                ..DirectSourcesContext::default()
            }
        ),
        json!([{"id": "rules", "certainty": "certain"}])
    );
    // Static selected=0 (proxy), DIRECT is inactive manual alternative -> possible.
    manifest.groups[0].selected = Some(0);
    assert_eq!(
        direct_sources_with_context(
            &manifest_config,
            "elarni-",
            false,
            &lists,
            &DirectSourcesContext {
                policy_manifest: Some(&manifest),
                ..DirectSourcesContext::default()
            }
        ),
        json!([{"id": "rules", "certainty": "possible"}])
    );
    // Static selected=None (closed on block), DIRECT still prepared alternative -> possible.
    manifest.groups[0].selected = None;
    assert_eq!(
        direct_sources_with_context(
            &manifest_config,
            "elarni-",
            false,
            &lists,
            &DirectSourcesContext {
                policy_manifest: Some(&manifest),
                ..DirectSourcesContext::default()
            }
        ),
        json!([{"id": "rules", "certainty": "possible"}])
    );
    // Live override Active(1) -> certain; Active(0) / Blocked / Unknown -> possible.
    for (state, member, expected) in [
        (LiveGroupSelectionState::Active, Some(1), "certain"),
        (LiveGroupSelectionState::Active, Some(0), "possible"),
        (LiveGroupSelectionState::Blocked, None, "possible"),
        (LiveGroupSelectionState::Unknown, None, "possible"),
    ] {
        let live = DirectSourcesLiveState {
            groups: vec![DirectSourcesGroupState {
                slot: 0,
                state,
                active_member: member,
            }],
            active_rule_set: None,
            recovery_state_unknown: false,
        };
        assert_eq!(
            direct_sources_with_context(
                &manifest_config,
                "elarni-",
                false,
                &lists,
                &DirectSourcesContext {
                    policy_manifest: Some(&manifest),
                    live_state: Some(&live),
                    ..DirectSourcesContext::default()
                }
            ),
            json!([{"id": "rules", "certainty": expected}])
        );
    }
}

#[test]
fn v2_inactive_backup_direct_and_promoted_recovery_rule_sets() {
    let pr = v2_policy_runtime(
        json!([v2_server_slot(0, "g0.example.com")]),
        json!([{"slot": 0, "strategy": "select", "members": [0], "selected": 0}]),
    );
    let grp_rule = v2_rule(
        "r-grp",
        0,
        json!({"kind": "group", "slot": 0}),
        &["domain:media.example"],
        &[],
    );
    let primary_routes = v2_routes(json!([grp_rule]), "proxy", &[]);
    let backup_routes = v2_routes(
        json!([
            v2_rule(
                "r-grp",
                0,
                json!({"kind": "group", "slot": 0}),
                &["domain:media.example"],
                &[]
            ),
            v2_rule(
                "r-direct-bak",
                1,
                json!({"kind": "direct"}),
                &["domain:backup.ru"],
                &[]
            ),
        ]),
        "proxy",
        &[],
    );
    let primary_prof = json!({"outbounds": [node("primary", "a.example.com")]});
    let payload = v2_profile_payload(
        primary_prof.clone(),
        primary_routes,
        json!({
            "policyRouting": pr,
            "failoverCandidates": [{
                "server": node("backup", "b.example.com"),
                "routesV2": backup_routes,
                "sameGeofiles": true
            }]
        }),
    );
    // Inactive Recovery backup's Direct rule -> rules:possible (never certain while inactive).
    check_v2(&payload, "rules:possible");

    // Live activeRuleSet switches to backup set -> backup Direct becomes rules:certain!
    let (status, comp) = ffi("compileProfile", payload.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp}");
    let set_name = comp["policyManifest"]["requiredRuleSets"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let mut active_backup = payload.clone();
    active_backup["liveState"] = json!({"activeRuleSet": set_name});
    check_v2(&active_backup, "rules:certain");

    // Promoted Recovery via prepareConfig when primary fails:
    // backup is promoted into elarniRuleSets.start.set -> its Direct rule is now rules:certain!
    let (status, prep) = ffi(
        "prepareConfig",
        json!({
            "configUtf8": comp["configUtf8"],
            "policyManifest": comp["policyManifest"],
            "failover": comp["failover"],
            "resolved": {"b.example.com": "198.51.100.2", "g0.example.com": "198.51.100.3"},
            "unavailable": ["a.example.com"],
            "pin": true
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{prep}");
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": prep["configUtf8"],
            "policyManifest": prep["policyManifest"],
            "isProfile": true,
        }),
        "rules:certain",
    );

    // Conversely: primary had Direct, backup has NO Direct; when primary fails and backup is
    // promoted into elarniRuleSets.start, dead primary's Direct does NOT emit a false warning!
    let primary_with_direct = v2_routes(
        json!([
            v2_rule(
                "r-grp",
                0,
                json!({"kind": "group", "slot": 0}),
                &["domain:media.example"],
                &[]
            ),
            v2_rule(
                "r-direct-pri",
                1,
                json!({"kind": "direct"}),
                &["domain:primary.ru"],
                &[]
            ),
        ]),
        "proxy",
        &[],
    );
    let backup_no_direct = v2_routes(
        json!([v2_rule(
            "r-grp",
            0,
            json!({"kind": "group", "slot": 0}),
            &["domain:media.example"],
            &[]
        )]),
        "proxy",
        &[],
    );
    let reverse_payload = v2_profile_payload(
        primary_prof.clone(),
        primary_with_direct,
        json!({
            "policyRouting": pr,
            "failoverCandidates": [{
                "server": node("backup", "b.example.com"),
                "routesV2": backup_no_direct,
                "sameGeofiles": true
            }]
        }),
    );
    check_v2(&reverse_payload, "rules:certain");
    let (status, rev_comp) = ffi("compileProfile", reverse_payload.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{rev_comp}");
    let (status, rev_prep) = ffi(
        "prepareConfig",
        json!({
            "configUtf8": rev_comp["configUtf8"],
            "policyManifest": rev_comp["policyManifest"],
            "failover": rev_comp["failover"],
            "resolved": {"b.example.com": "198.51.100.2", "g0.example.com": "198.51.100.3"},
            "unavailable": ["a.example.com"],
            "pin": true
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{rev_prep}");
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": rev_prep["configUtf8"],
            "policyManifest": rev_prep["policyManifest"],
            "isProfile": true,
        }),
        "",
    );

    // Backup failover candidate with elarniGroups inactive manual DIRECT -> profileOwn:possible.
    let backup_with_manual_direct = json!({
        "outbounds": [
            {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
            node("b-node", "b.example.com"),
            freedom("DIRECT")
        ],
        "elarniGroups": [
            {"name": "PROXY", "type": "select", "options": ["b-node", "DIRECT"], "selected": "b-node"}
        ]
    });
    let mut with_backup_manual = profile(primary_prof, Some(routes(json!([]), "proxy")));
    with_backup_manual["runtime"] = json!({
        "failoverCandidates": [{"server": backup_with_manual_direct, "sameRoutes": true}]
    });
    // Both traffic routed via failover and DNS pinned to failover may go Direct if switched.
    check(&with_backup_manual, "dns:possible profileOwn:possible");
}

#[test]
fn v2_loopback_reentry_and_per_app_direct() {
    let pr = v2_policy_runtime(
        json!([v2_server_slot(0, "g0.example.com")]),
        json!([{"slot": 0, "strategy": "select", "members": [0], "selected": 0}]),
    );
    let grp_routes = v2_routes(
        json!([v2_rule(
            "r-grp",
            0,
            json!({"kind": "group", "slot": 0}),
            &["domain:media.example"],
            &[]
        )]),
        "proxy",
        &[],
    );
    // Per-App bypass with explicit Direct target alongside v2 server-only group -> perApp:certain.
    let per_app_direct = v2_outbound_payload(
        grp_routes.clone(),
        json!({
            "policyRouting": pr,
            "perAppMode": "bypass",
            "perAppProcesses": ["com.example.direct", "com.example.routed"],
            "perAppTargets": [
                {"process": "com.example.direct", "target": "direct"},
                {"process": "com.example.routed", "target": "routing"}
            ]
        }),
    );
    check_v2(&per_app_direct, "perApp:certain");

    // Per-App target:"routing" re-entering v2 rules with no Direct rules -> empty.
    let per_app_routed_clean = v2_outbound_payload(
        grp_routes,
        json!({
            "policyRouting": pr,
            "perAppMode": "bypass",
            "perAppProcesses": ["com.example.routed"],
            "perAppTargets": [{"process": "com.example.routed", "target": "routing"}]
        }),
    );
    check_v2(&per_app_routed_clean, "");

    // Per-App target:"routing" re-entering v2 rules with an explicit Direct rule -> rules:certain.
    let per_app_routed_direct = v2_outbound_payload(
        v2_routes(
            json!([
                v2_rule(
                    "r-grp",
                    0,
                    json!({"kind": "group", "slot": 0}),
                    &["domain:media.example"],
                    &[]
                ),
                v2_rule(
                    "r-direct",
                    1,
                    json!({"kind": "direct"}),
                    &["domain:example.ru"],
                    &[]
                ),
            ]),
            "proxy",
            &[],
        ),
        json!({
            "policyRouting": pr,
            "perAppMode": "bypass",
            "perAppProcesses": ["com.example.routed"],
            "perAppTargets": [{"process": "com.example.routed", "target": "routing"}]
        }),
    );
    check_v2(&per_app_routed_direct, "rules:certain");

    // Manual group inactive loopback option re-entering Direct -> profileOwn:possible;
    // re-entering proxy -> empty.
    let loopback_group = |target: &str| {
        json!({
            "outbounds": [
                node("p1", "p1.example.com"),
                {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
                loopback("hop", "hop-in"),
                freedom("DIRECT")
            ],
            "elarniGroups": [
                {"name": "CHOICE", "type": "select", "options": ["p1", "hop"], "selected": "p1"}
            ],
            "routing": {
                "rules": [
                    {"domain": ["domain:site.example"], "outboundTag": "CHOICE"},
                    {"inboundTag": ["hop-in"], "network": "tcp,udp", "outboundTag": target}
                ]
            }
        })
    };
    check(
        &profile(loopback_group("DIRECT"), None),
        "profileOwn:possible",
    );
    check(&profile(loopback_group("p1"), None), "");

    // Freedom outbound dialing through a manual group whose inactive option is DIRECT -> possible.
    let chained_manual = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
            freedom("DIRECT"),
            {
                "tag": "helper",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"dialerProxy": "CHOICE"}}
            }
        ],
        "elarniGroups": [
            {"name": "CHOICE", "type": "select", "options": ["p1", "DIRECT"], "selected": "p1"}
        ],
        "routing": {"rules": [{"domain": ["domain:site.example"], "outboundTag": "helper"}]}
    });
    check(&profile(chained_manual, None), "profileOwn:possible");
}

#[test]
fn system_dns_active_vs_suppressed_under_strict() {
    // 1. Active unsuppressed SystemDomains (v1 and v2) -> dns:certain.
    let mut v1_routes = routes(json!([]), "proxy");
    v1_routes["dnsPolicy"]["systemDomains"] = json!(["*.internal.lan"]);
    check(
        &outbound(vless(), v1_routes.clone(), json!({})),
        "dns:certain",
    );
    // Suppressed via runtime.systemDnsUnavailable: true -> NO false dns Direct!
    check(
        &outbound(vless(), v1_routes, json!({"systemDnsUnavailable": true})),
        "",
    );

    let v2_sys = v2_outbound_payload(
        v2_routes(json!([]), "proxy", &["*.internal.lan"]),
        json!({}),
    );
    check_v2(&v2_sys, "dns:certain");

    // Suppressed via v2 strictKillSwitch: true or systemDnsUnavailable: true -> NO dns Direct.
    let mut strict = v2_sys.clone();
    strict["strictKillSwitch"] = json!(true);
    check_v2(&strict, "");
    let mut sys_unavail = v2_sys.clone();
    sys_unavail["systemDnsUnavailable"] = json!(true);
    check_v2(&sys_unavail, "");

    // Strict cleanly disables systemLookup even alongside an opaque geosite protected rule.
    let pr = v2_policy_runtime(json!([v2_server_slot(0, "corp.example.com")]), json!([]));
    let mut opaque_strict = v2_outbound_payload(
        v2_routes(
            json!([v2_rule(
                "r-corp",
                0,
                json!({"kind": "server", "slot": 0}),
                &["geosite:corp"],
                &[]
            )]),
            "proxy",
            &["*.corp.lan"],
        ),
        json!({"policyRouting": pr}),
    );
    // Without Strict, opaque protected rule overlapping SystemDomains is refused.
    assert_ne!(
        ffi("directSources", opaque_strict.clone()).0,
        ELARNI_STATUS_OK
    );
    opaque_strict["strictKillSwitch"] = json!(true);
    check_v2(&opaque_strict, "");

    // All SystemDomains suppressed by definite protected rule overlap -> NO dns Direct even without Strict.
    let overlap_suppressed = v2_outbound_payload(
        v2_routes(
            json!([v2_rule(
                "r-corp",
                0,
                json!({"kind": "server", "slot": 0}),
                &["domain:corp.lan"],
                &[]
            )]),
            "proxy",
            &["*.corp.lan"],
        ),
        json!({"policyRouting": pr}),
    );
    check_v2(&overlap_suppressed, "");

    // Prepared config containing dns.systemLookup: active when strictKillSwitch=false,
    // suppressed when strictKillSwitch=true!
    let (status, comp) = ffi("compileOutbound", v2_sys.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp}");
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": comp["configUtf8"],
            "policyManifest": comp["policyManifest"],
            "strictKillSwitch": false
        }),
        "dns:certain",
    );
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": comp["configUtf8"],
            "policyManifest": comp["policyManifest"],
            "strictKillSwitch": true
        }),
        "",
    );

    // Explicit localhost / +local DNS resolver or Direct-routed resolver STILL warns under Strict!
    let local_resolver_cfg = hand(
        json!([node("proxy", "edge.example.com")]),
        json!([]),
        json!(["https+local://1.1.1.1/dns-query"]),
    );
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": local_resolver_cfg,
            "isProfile": true,
            "strictKillSwitch": true
        }),
        "dns:certain",
    );
}

#[test]
fn conservative_unknown_evidence_and_v2_ffi_validation() {
    // 1. Opaque rule matcher (attrs / localOS) on a Direct rule -> possible (never false certain).
    let outbounds = json!([node("proxy", "edge.example.com"), freedom("direct")]);
    for opaque in [
        json!({"attrs": {":authority": "secret"}, "outboundTag": "direct"}),
        json!({"localOS": ["darwin"], "outboundTag": "direct"}),
    ] {
        sees(
            &hand(outbounds.clone(), json!([opaque]), json!([])),
            "profileOwn:possible",
        );
    }

    // 2. Managed policy balancer `elarni-policy-*` WITHOUT PolicyManifest -> conservative possible.
    let orphan_policy_balancer = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("elarni-proxy", "edge.example.com"),
            {"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "balancers": [{"tag": "elarni-policy-group-0", "selector": ["elarni-exact:elarni-policy-block"]}],
            "rules": [
                {"type": "field", "domain": ["domain:media.example"], "balancerTag": "elarni-policy-group-0", "ruleTag": "elarni-policy-group-rule-0-domain"},
                {"type": "field", "network": "tcp,udp", "fallback": true, "outboundTag": "elarni-proxy"}
            ]
        }
    });
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": orphan_policy_balancer
        }),
        "rules:possible",
    );

    // 3. Unreadable balancer selector -> conservative possible.
    let bad_sel_cfg = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [node("proxy", "edge.example.com")],
        "routing": {
            "balancers": [{"tag": "auto", "selector": 123}],
            "rules": [{"domain": ["domain:x.example"], "balancerTag": "auto"}]
        }
    });
    sees(&bad_sel_cfg, "profileOwn:possible");

    // 4. liveState.recoveryStateUnknown: true -> conservative possible.
    let payload_direct = v2_outbound_payload(
        v2_routes(
            json!([v2_rule(
                "r-d",
                0,
                json!({"kind": "direct"}),
                &["domain:example.ru"],
                &[]
            )]),
            "proxy",
            &[],
        ),
        json!({}),
    );
    let mut rec_unknown = payload_direct.clone();
    rec_unknown["liveState"] = json!({"recoveryStateUnknown": true});
    check_v2(&rec_unknown, "rules:possible");

    // 5. Unsupported policyVersion -> ELARNI_STATUS_UNSUPPORTED_VERSION with bounds.
    let mut bad_ver = payload_direct.clone();
    bad_ver["policyVersion"] = json!(99);
    let (status, resp) = ffi("directSources", bad_ver.clone());
    assert_eq!(status, ELARNI_STATUS_UNSUPPORTED_VERSION, "{resp}");
    assert_eq!(resp["policyVersionMin"], json!(ROUTING_POLICY_VERSION));
    assert_eq!(resp["policyVersionMax"], json!(ROUTING_POLICY_VERSION));

    // Missing policyVersion on v2 field -> rejected.
    let mut no_ver = payload_direct.clone();
    no_ver.as_object_mut().unwrap().remove("policyVersion");
    let (status, resp) = ffi("directSources", no_ver.clone());
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    assert_eq!(resp["code"], json!("policy_invalid"));

    // Tampered PolicyManifest configDigest -> rejected; unsupported manifest version -> UNSUPPORTED_VERSION.
    let (status, comp) = ffi("compileOutbound", payload_direct.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp}");
    let mut bad_digest = comp["policyManifest"].clone();
    bad_digest["configDigest"] = json!("a".repeat(64));
    assert_eq!(
        ffi(
            "directSources",
            json!({
                "policyVersion": ROUTING_POLICY_VERSION,
                "configUtf8": comp["configUtf8"],
                "policyManifest": bad_digest
            })
        )
        .0,
        ELARNI_STATUS_INVALID_ARGUMENT
    );
    let mut bad_mver = comp["policyManifest"].clone();
    bad_mver["version"] = json!(2);
    assert_eq!(
        ffi(
            "directSources",
            json!({
                "policyVersion": ROUTING_POLICY_VERSION,
                "configUtf8": comp["configUtf8"],
                "policyManifest": bad_mver
            })
        )
        .0,
        ELARNI_STATUS_UNSUPPORTED_VERSION
    );

    // Duplicate JSON keys in v2 request -> rejected.
    let dup = r#"{"schemaVersion":1,"operation":"directSources","payload":{"policyVersion":1,"policyVersion":1,"config":{}}}"#;
    assert_eq!(ffi_json(dup.as_bytes()).0, ELARNI_STATUS_INVALID_ARGUMENT);

    // Invalid liveState shapes -> rejected.
    for bad_live in [
        json!({"groups": [{"slot": 0, "state": "active"}]}),
        json!({"groups": [{"slot": 0, "state": "blocked", "activeMember": 0}]}),
        json!({"groups": [{"slot": 0, "state": "unknown"}, {"slot": 0, "state": "blocked"}]}),
        json!({"activeRuleSet": "nonexistent-set"}),
        json!({"activeRuleSet": "x", "recoveryStateUnknown": true}),
    ] {
        let mut req = payload_direct.clone();
        req["liveState"] = bad_live;
        assert_eq!(
            ffi("directSources", req.clone()).0,
            ELARNI_STATUS_INVALID_ARGUMENT
        );
    }

    // Oversized v2 compile response -> ELARNI_STATUS_RESPONSE_TOO_LARGE without buffer.
    let huge = "x".repeat(12 * 1024 * 1024);
    let huge_profile = json!({
        "outbounds": [vless(), {"tag": "spare", "protocol": "freedom", "settings": {"note": huge}}]
    });
    let huge_req = v2_profile_payload(huge_profile, v2_routes(json!([]), "proxy", &[]), json!({}));
    assert_eq!(
        ffi("directSources", huge_req),
        (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null)
    );
}

#[test]
fn inactive_manual_loopback_through_dialer_preserves_direct_evidence() {
    // Finding 1 (P1): freedom helper dialing manual select group CHOICE whose inactive option is
    // a loopback re-entering a rule that sends Direct -> profileOwn:possible (certain when active).
    let make_dialed_loopback = |selected: &str, reentry_target: &str| {
        json!({
            "outbounds": [
                node("p1", "p1.example.com"),
                {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
                loopback("hop", "hop-in"),
                freedom("DIRECT"),
                {
                    "tag": "helper",
                    "protocol": "freedom",
                    "streamSettings": {"sockopt": {"dialerProxy": "CHOICE"}}
                }
            ],
            "elarniGroups": [
                {"name": "CHOICE", "type": "select", "options": ["p1", "hop"], "selected": selected}
            ],
            "routing": {
                "rules": [
                    {"domain": ["domain:site.example"], "outboundTag": "helper"},
                    {"inboundTag": ["hop-in"], "network": "tcp,udp", "outboundTag": reentry_target}
                ]
            }
        })
    };

    // Active loopback -> certain (v1 & v2).
    check(
        &profile(make_dialed_loopback("hop", "DIRECT"), None),
        "profileOwn:certain",
    );
    check_v2(
        &v2_profile_payload(
            make_dialed_loopback("hop", "DIRECT"),
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "profileOwn:certain",
    );

    // Selected proxy with inactive loopback -> Direct must report profileOwn:possible (v1 & v2).
    check(
        &profile(make_dialed_loopback("p1", "DIRECT"), None),
        "profileOwn:possible",
    );
    check_v2(
        &v2_profile_payload(
            make_dialed_loopback("p1", "DIRECT"),
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "profileOwn:possible",
    );

    // Prepared-config mode with manualGroups also recovers profileOwn:possible.
    let compiled_inactive = compiled(&profile(make_dialed_loopback("p1", "DIRECT"), None));
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": compiled_inactive,
            "isProfile": true,
            "manualGroups": [
                {"name": "CHOICE", "options": ["p1", "hop"], "selected": "p1"}
            ]
        }),
        "profileOwn:possible",
    );

    // Inactive loopback re-entering a proxy (no Direct) -> empty (no false positive).
    check(&profile(make_dialed_loopback("p1", "p1"), None), "");
    check_v2(
        &v2_profile_payload(
            make_dialed_loopback("p1", "p1"),
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "",
    );

    // Sibling: unmigrated proxySettings.tag in prepared config -> profileOwn:possible.
    let proxy_settings_cfg = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("p1", "p1.example.com"),
            node("CHOICE", "p1.example.com"),
            loopback("hop", "hop-in"),
            freedom("DIRECT"),
            {
                "tag": "helper",
                "protocol": "freedom",
                "proxySettings": {"tag": "CHOICE"}
            }
        ],
        "routing": {
            "rules": [
                {"domain": ["domain:site.example"], "outboundTag": "helper"},
                {"inboundTag": ["hop-in"], "network": "tcp,udp", "outboundTag": "DIRECT"}
            ]
        }
    });
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": proxy_settings_cfg,
            "isProfile": true,
            "manualGroups": [
                {"name": "CHOICE", "options": ["p1", "hop"], "selected": "p1"}
            ]
        }),
        "profileOwn:possible",
    );

    // Sibling: multi-hop dialer + nested manual group (f2 -> OUTER -> inactive f1 -> CHOICE -> inactive hop -> DIRECT).
    let chained_nested = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
            {"tag": "OUTER", "protocol": "blackhole", "settings": {}},
            loopback("hop", "hop-in"),
            freedom("DIRECT"),
            {
                "tag": "f1",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"dialerProxy": "CHOICE"}}
            },
            {
                "tag": "f2",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"dialerProxy": "OUTER"}}
            }
        ],
        "elarniGroups": [
            {"name": "CHOICE", "type": "select", "options": ["p1", "hop"], "selected": "p1"},
            {"name": "OUTER", "type": "select", "options": ["p1", "f1"], "selected": "p1"}
        ],
        "routing": {
            "rules": [
                {"domain": ["domain:site.example"], "outboundTag": "f2"},
                {"inboundTag": ["hop-in"], "network": "tcp,udp", "outboundTag": "DIRECT"}
            ]
        }
    });
    check(&profile(chained_nested, None), "profileOwn:possible");

    // Sibling: DNS outbound dialing through helper -> CHOICE -> inactive hop -> hop-in -> DIRECT.
    let dns_dialed_cfg = |reentry_target: &str| {
        json!({
            "inbounds": [{"tag": "in"}],
            "outbounds": [
                node("p1", "p1.example.com"),
                node("CHOICE", "p1.example.com"),
                loopback("hop", "hop-in"),
                freedom("DIRECT"),
                {
                    "tag": "helper",
                    "protocol": "freedom",
                    "streamSettings": {"sockopt": {"dialerProxy": "CHOICE"}}
                },
                {
                    "tag": "dns-out",
                    "protocol": "dns",
                    "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"},
                    "streamSettings": {"sockopt": {"dialerProxy": "helper"}}
                }
            ],
            "routing": {
                "rules": [
                    {"inboundTag": ["hop-in"], "ip": ["8.8.8.8"], "outboundTag": reentry_target},
                    {"network": "tcp,udp", "outboundTag": "p1"}
                ]
            }
        })
    };
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": dns_dialed_cfg("DIRECT"),
            "isProfile": true,
            "manualGroups": [
                {"name": "CHOICE", "options": ["p1", "hop"], "selected": "p1"}
            ]
        }),
        "dns:possible",
    );
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": dns_dialed_cfg("p1"),
            "isProfile": true,
            "manualGroups": [
                {"name": "CHOICE", "options": ["p1", "hop"], "selected": "p1"}
            ]
        }),
        "",
    );

    // Sibling: cyclic inactive loopback through dialer terminates cleanly without false Direct.
    let cyclic = make_dialed_loopback("p1", "helper");
    check(&profile(cyclic, None), "");
}

#[test]
fn prepared_config_rejects_malformed_structure_and_duplicate_folded_keys() {
    // Finding 2 (P1): malformed prepared configs without policyManifest must be rejected for both
    // `config` and `configUtf8`, never returning OK with empty sources.
    let invalid_configs: Vec<Value> = vec![
        // Reported structurally invalid config:
        json!({"outbounds": false, "inbounds": 1}),
        // Reported duplicate case-folded keys:
        json!({
            "inbounds": [{"tag": "in"}],
            "outbounds": [{"tag": "elarni-direct", "protocol": "blackhole", "Protocol": "freedom"}]
        }),
        // Missing / empty outbounds and missing outbound/inbound tags:
        json!({}),
        json!({"inbounds": [{"tag": "in"}], "outbounds": []}),
        json!({"inbounds": [{"tag": "in"}], "outbounds": [{"protocol": "freedom"}]}),
        json!({"inbounds": [{}], "outbounds": [{"tag": "d", "protocol": "freedom"}]}),
        // Non-canonical structural keys:
        json!({"Outbounds": [{"tag": "d", "protocol": "freedom"}], "inbounds": [{"tag": "in"}]}),
        json!({"outbounds": [{"tag": "d", "Protocol": "freedom"}], "inbounds": [{"tag": "in"}]}),
        json!({
            "outbounds": [{"tag": "d", "protocol": "freedom"}],
            "inbounds": [{"tag": "in"}],
            "Routing": {"rules": []}
        }),
        json!({
            "outbounds": [{"tag": "d", "protocol": "freedom"}],
            "inbounds": [{"tag": "in"}],
            "routing": {"Rules": []}
        }),
        json!({
            "outbounds": [{
                "tag": "d",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"DialerProxy": "x"}}
            }],
            "inbounds": [{"tag": "in"}]
        }),
        // Duplicate outbound / balancer tags:
        json!({
            "outbounds": [
                {"tag": "dup", "protocol": "blackhole"},
                {"tag": "dup", "protocol": "freedom"}
            ]
        }),
        json!({
            "outbounds": [{"tag": "p", "protocol": "blackhole"}],
            "routing": {
                "balancers": [
                    {"tag": "b", "selector": ["p"]},
                    {"tag": "b", "selector": ["p"]}
                ]
            }
        }),
        // Malformed routing / balancer / dns / elarniRuleSets types:
        json!({"outbounds": [{"tag": "p", "protocol": "blackhole"}], "routing": false}),
        json!({"outbounds": [{"tag": "p", "protocol": "blackhole"}], "routing": {"rules": 1}}),
        json!({
            "outbounds": [{"tag": "p", "protocol": "blackhole"}],
            "routing": {"balancers": [{"tag": "b", "selector": 123}]}
        }),
        json!({"outbounds": [{"tag": "p", "protocol": "blackhole"}], "dns": []}),
        json!({"outbounds": [{"tag": "p", "protocol": "blackhole"}], "dns": {"servers": [123]}}),
        json!({"outbounds": [{"tag": "p", "protocol": "blackhole"}], "dns": {"systemLookup": true}}),
        json!({"outbounds": [{"tag": "p", "protocol": "blackhole"}], "elarniRuleSets": 1}),
        json!({
            "outbounds": [{"tag": "p", "protocol": "blackhole"}],
            "elarniRuleSets": {"sets": [{"name": "s1", "routing": false}]}
        }),
        // Unicode case-fold collision (`ſ` folds to `s`):
        json!({
            "inbounds": [{"tag": "in"}],
            "outbounds": [{"tag": "d", "protocol": "blackhole", "settings": {}, "\u{017f}ettings": {}}]
        }),
    ];

    for bad in &invalid_configs {
        for req in [
            json!({"policyVersion": ROUTING_POLICY_VERSION, "config": bad}),
            json!({"policyVersion": ROUTING_POLICY_VERSION, "configUtf8": bad.to_string()}),
        ] {
            let (status, resp) = ffi("directSources", req.clone());
            assert_eq!(
                status, ELARNI_STATUS_INVALID_ARGUMENT,
                "expected INVALID_ARGUMENT for {req}, got {resp}"
            );
            assert_eq!(resp["code"], json!("policy_invalid"), "{resp}");
        }
    }
}

#[test]
fn recovery_backup_manual_alternatives_preserve_reachability_and_provenance() {
    // Finding 3 (P2): an admitted Recovery backup has (1) unconditional tcp,udp -> proxy followed
    // by (2) unreachable domain rule -> manual group CHOICE (selected REJECT, inactive DIRECT).
    // Selecting DIRECT directly returns empty, so selecting REJECT with inactive DIRECT must also
    // return empty (no false dns:possible or profileOwn:possible).
    let primary_prof = json!({"outbounds": [node("primary", "a.example.com")]});
    let make_backup = |selected: &str, shadow_all: bool| {
        let mut rules = Vec::new();
        if shadow_all {
            rules.push(json!({"network": "tcp,udp", "outboundTag": "b-node"}));
        }
        rules.push(json!({"domain": ["domain:unreachable.example"], "outboundTag": "CHOICE"}));
        json!({
            "outbounds": [
                node("b-node", "b.example.com"),
                {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
                freedom("DIRECT"),
                {"tag": "REJECT", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "CHOICE", "type": "select", "options": ["REJECT", "DIRECT"], "selected": selected}
            ],
            "routing": {"rules": rules}
        })
    };

    // Confirm the backup candidate is actually admitted in compileProfile.
    let mut v1_unreachable = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_unreachable["runtime"] = json!({
        "failoverCandidates": [{"server": make_backup("REJECT", true), "sameRoutes": true}]
    });
    let (status, comp) = ffi("compileProfile", v1_unreachable.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp}");
    assert!(
        comp["failover"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["candidate"] == json!(0)),
        "backup candidate must be admitted: {comp}"
    );

    // Unreachable rule with selected DIRECT vs selected REJECT + inactive DIRECT: both empty (v1 & v2).
    let mut v1_unreachable_direct = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_unreachable_direct["runtime"] = json!({
        "failoverCandidates": [{"server": make_backup("DIRECT", true), "sameRoutes": true}]
    });
    check(&v1_unreachable_direct, "");
    check(&v1_unreachable, "");

    let v2_unreachable = v2_profile_payload(
        primary_prof.clone(),
        v2_routes(json!([]), "proxy", &[]),
        json!({
            "failoverCandidates": [{"server": make_backup("REJECT", true), "sameRoutes": true}]
        }),
    );
    check_v2(&v2_unreachable, "");

    // When the domain rule IS reachable (not shadowed), only profileOwn:possible is reported
    // (NO false dns:possible since DNS queries do not match domain:unreachable.example).
    let mut v1_reachable = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_reachable["runtime"] = json!({
        "failoverCandidates": [{"server": make_backup("REJECT", false), "sameRoutes": true}]
    });
    check(&v1_reachable, "profileOwn:possible");

    let v2_reachable = v2_profile_payload(
        primary_prof.clone(),
        v2_routes(json!([]), "proxy", &[]),
        json!({
            "failoverCandidates": [{"server": make_backup("REJECT", false), "sameRoutes": true}]
        }),
    );
    check_v2(&v2_reachable, "profileOwn:possible");

    // Sibling: dead Recovery backup listed in failedOutbounds produces no warning in v2.
    let (status, comp_reach) = ffi("compileProfile", v2_reachable.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp_reach}");
    let backup_tag = comp_reach["failover"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["candidate"] == json!(0))
        .unwrap()["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut v2_dead_backup = v2_reachable.clone();
    v2_dead_backup["failedOutbounds"] = json!([backup_tag]);
    check_v2(&v2_dead_backup, "");

    // Sibling: Recovery backup with inactive manual loopback through a dialer preserves both
    // reachability and Finding 1 dialer propagation (CHOICE selects REJECT so candidate is
    // admitted rather than refused as choosesAmongServers).
    let backup_dialed_loopback = |selected: &str, shadow_all: bool| {
        let mut rules = Vec::new();
        if shadow_all {
            rules.push(json!({"network": "tcp,udp", "outboundTag": "b-node"}));
        }
        rules.push(json!({"domain": ["domain:hop.example"], "outboundTag": "helper"}));
        rules
            .push(json!({"inboundTag": ["hop-in"], "network": "tcp,udp", "outboundTag": "DIRECT"}));
        json!({
            "outbounds": [
                node("b-node", "b.example.com"),
                {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
                {"tag": "REJECT", "protocol": "blackhole", "settings": {}},
                loopback("hop", "hop-in"),
                freedom("DIRECT"),
                {
                    "tag": "helper",
                    "protocol": "freedom",
                    "streamSettings": {"sockopt": {"dialerProxy": "CHOICE"}}
                }
            ],
            "elarniGroups": [
                {"name": "CHOICE", "type": "select", "options": ["REJECT", "b-node", "hop"], "selected": selected}
            ],
            "routing": {"rules": rules}
        })
    };
    let mut v1_bak_hop_reach = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_bak_hop_reach["runtime"] = json!({
        "failoverCandidates": [{"server": backup_dialed_loopback("REJECT", false), "sameRoutes": true}]
    });
    let (status, comp_hop) = ffi("compileProfile", v1_bak_hop_reach.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp_hop}");
    assert!(
        comp_hop["failover"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["candidate"] == json!(0)),
        "dialed-loopback backup candidate must be admitted: {comp_hop}"
    );
    check(&v1_bak_hop_reach, "profileOwn:possible");
    let mut v1_bak_hop_shadowed = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_bak_hop_shadowed["runtime"] = json!({
        "failoverCandidates": [{"server": backup_dialed_loopback("REJECT", true), "sameRoutes": true}]
    });
    check(&v1_bak_hop_shadowed, "");
    // Unadmitted candidate (selected: b-node -> choosesAmongServers) must not emit warnings.
    let mut v1_bak_unadmitted = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_bak_unadmitted["runtime"] = json!({
        "failoverCandidates": [{"server": backup_dialed_loopback("b-node", false), "sameRoutes": true}]
    });
    check(&v1_bak_unadmitted, "");

    // Sibling: failoverServers only installs outbounds[0], never routing.rules; a manual group
    // only on an unused outbound (not outbounds[0]) must not produce warnings, while one on
    // outbounds[0] still reports dns:possible profileOwn:possible.
    let server_unused_group = json!({
        "outbounds": [
            node("b-node", "b.example.com"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
            freedom("DIRECT"),
            {"tag": "REJECT", "protocol": "blackhole", "settings": {}}
        ],
        "elarniGroups": [
            {"name": "CHOICE", "type": "select", "options": ["REJECT", "DIRECT"], "selected": "REJECT"}
        ]
    });
    let mut v1_srv_clean = profile(primary_prof.clone(), Some(routes(json!([]), "proxy")));
    v1_srv_clean["runtime"] = json!({"failoverServers": [server_unused_group]});
    check(&v1_srv_clean, "");

    let server_first_group = json!({
        "outbounds": [
            {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
            node("b-node", "b.example.com"),
            freedom("DIRECT")
        ],
        "elarniGroups": [
            {"name": "PROXY", "type": "select", "options": ["b-node", "DIRECT"], "selected": "b-node"}
        ]
    });
    let mut v1_srv_first = profile(primary_prof, Some(routes(json!([]), "proxy")));
    v1_srv_first["runtime"] = json!({"failoverServers": [server_first_group]});
    check(&v1_srv_first, "dns:possible profileOwn:possible");
}

#[test]
fn manual_groups_reject_reserved_policy_and_helper_tags_and_block_tag_stays_terminal() {
    // Finding 4 (P2): on a real compileOutbound config + matching manifest whose sole policy
    // member is unprepared (baseline empty), manualGroups referencing elarni-policy-block or
    // reserved helper tags must be rejected, and block_tag must remain strictly terminal even
    // when ManualAlternatives is passed directly.
    let pr = v2_policy_runtime(
        json!([v2_server_slot(0, "m0.example.com")]),
        json!([{"slot": 0, "strategy": "select", "members": [0], "selected": 0}]),
    );
    let compile_req = v2_outbound_payload(
        v2_routes(
            json!([v2_rule(
                "r-grp",
                0,
                json!({"kind": "group", "slot": 0}),
                &["domain:blocked.example"],
                &[]
            )]),
            "proxy",
            &[],
        ),
        json!({"policyRouting": pr}),
    );
    let (status, comp) = ffi("compileOutbound", compile_req.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{comp}");
    let (status, prep) = ffi(
        "prepareConfig",
        json!({
            "configUtf8": comp["configUtf8"],
            "policyManifest": comp["policyManifest"],
            "resolved": {"edge.example.com": "198.51.100.1"},
            "unavailable": ["m0.example.com"],
            "pin": true
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{prep}");
    assert_eq!(prep["closedGroups"], json!([0]));

    // Baseline: unprepared sole policy member -> empty.
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": prep["configUtf8"],
            "policyManifest": prep["policyManifest"],
        }),
        "",
    );

    // Reported attack and siblings: reserved policy / helper tags in manualGroups are rejected.
    for bad_manual_groups in [
        json!([{"name": "elarni-policy-block", "options": ["elarni-direct", "elarni-block"], "selected": "elarni-block"}]),
        json!([{"name": "elarni-block", "options": ["elarni-direct", "elarni-block"], "selected": "elarni-block"}]),
        json!([{"name": "elarni-proxy", "options": ["elarni-proxy", "elarni-direct"], "selected": "elarni-proxy"}]),
    ] {
        for prefix_override in [None, Some("custom-")] {
            let mut req = json!({
                "policyVersion": ROUTING_POLICY_VERSION,
                "configUtf8": prep["configUtf8"],
                "policyManifest": prep["policyManifest"],
                "manualGroups": bad_manual_groups,
            });
            if let Some(prefix) = prefix_override {
                req["prefix"] = json!(prefix);
            }
            let (status, resp) = ffi("directSources", req.clone());
            assert_eq!(
                status, ELARNI_STATUS_INVALID_ARGUMENT,
                "expected INVALID_ARGUMENT for {req}, got {resp}"
            );
            assert_eq!(resp["code"], json!("policy_invalid"), "{resp}");
        }
    }

    // Sibling: case-folded `ELARNI-POLICY-*`, custom `elarniPolicy.blockTag`, and reserved helper
    // tag smuggled into `options` of a non-reserved provider group name are all rejected.
    let custom_block_cfg = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("p1", "p1.example.com"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}},
            {"tag": "ELARNI-POLICY-BLOCK", "protocol": "blackhole", "settings": {}},
            {"tag": "custom-block", "protocol": "blackhole", "settings": {}},
            freedom("DIRECT"),
            freedom("elarni-direct")
        ],
        "elarniPolicy": {"version": 1, "revision": 1, "blockTag": "custom-block"}
    });
    for bad_manual_groups in [
        json!([{"name": "ELARNI-POLICY-BLOCK", "options": ["DIRECT", "ELARNI-POLICY-BLOCK"], "selected": "ELARNI-POLICY-BLOCK"}]),
        json!([{"name": "custom-block", "options": ["DIRECT", "custom-block"], "selected": "custom-block"}]),
        json!([{"name": "CHOICE", "options": ["p1", "elarni-direct"], "selected": "p1"}]),
        json!([{"name": "CHOICE", "options": ["p1", "ELARNI-POLICY-BLOCK"], "selected": "p1"}]),
    ] {
        let (status, resp) = ffi(
            "directSources",
            json!({
                "policyVersion": ROUTING_POLICY_VERSION,
                "config": custom_block_cfg,
                "isProfile": true,
                "manualGroups": bad_manual_groups,
            }),
        );
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {bad_manual_groups}, got {resp}"
        );
        assert_eq!(resp["code"], json!("policy_invalid"), "{resp}");
    }

    // Defense-in-depth unit test: even if ManualAlternatives is constructed directly in Rust
    // targeting `elarni-policy-block`, forced blackhole stays strictly terminal -> empty [].
    let prep_cfg: Value = serde_json::from_str(prep["configUtf8"].as_str().unwrap()).unwrap();
    let prep_manifest: PolicyManifest =
        serde_json::from_value(prep["policyManifest"].clone()).unwrap();
    let files = crate::routing_explain::GeoFiles::default();
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    let mut forged_manual = crate::direct_sources::ManualAlternatives::default();
    forged_manual.group_alt_tags.insert(
        prep_manifest.block_tag.clone(),
        vec!["elarni-direct".into()],
    );
    forged_manual
        .direct_alt_tags
        .insert(prep_manifest.block_tag.clone());
    let ctx = DirectSourcesContext {
        policy_manifest: Some(&prep_manifest),
        manual_alternatives: forged_manual.clone(),
        ..DirectSourcesContext::default()
    };
    assert_eq!(
        direct_sources_with_context(&prep_cfg, "elarni-", false, &lists, &ctx),
        json!([])
    );

    // Same defense-in-depth when a rule targets `outboundTag: block_tag` directly or a freedom
    // dials `block_tag`.
    let direct_block_cfg = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("elarni-proxy", "edge.example.com"),
            {"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {}},
            freedom("elarni-direct"),
            {
                "tag": "dialer-to-block",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"dialerProxy": "elarni-policy-block"}}
            }
        ],
        "elarniPolicy": {"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
        "routing": {
            "rules": [
                {"domain": ["domain:a.example"], "outboundTag": "elarni-policy-block"},
                {"domain": ["domain:b.example"], "outboundTag": "dialer-to-block"},
                {"network": "tcp,udp", "fallback": true, "outboundTag": "elarni-proxy"}
            ]
        }
    });
    let ctx_no_manifest = DirectSourcesContext {
        manual_alternatives: forged_manual,
        ..DirectSourcesContext::default()
    };
    assert_eq!(
        direct_sources_with_context(
            &direct_block_cfg,
            "elarni-",
            false,
            &lists,
            &ctx_no_manifest
        ),
        json!([])
    );
}

#[test]
fn round2_regressions_imported_group_filtering_unverified_marker_and_generated_prefix_helpers() {
    // R2 P1 #1: Imported manual group containing a reserved option ("elarni-failover") alongside
    // legitimate alternatives ("p1", "DIRECT") must keep "DIRECT" as an inactive alternative
    // instead of discarding the entire group.
    let imported_with_reserved_opt = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            node("elarni-failover", "fo.example.com"),
            freedom("DIRECT"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "rules": [{"domain": ["domain:a.example"], "outboundTag": "CHOICE"}]
        },
        "elarniGroups": [{
            "name": "CHOICE",
            "type": "select",
            "options": ["p1", "DIRECT", "elarni-failover"],
            "selected": "p1"
        }]
    });
    check(
        &profile(
            imported_with_reserved_opt.clone(),
            Some(routes(json!([]), "proxy")),
        ),
        "profileOwn:possible",
    );
    check_v2(
        &v2_profile_payload(
            imported_with_reserved_opt.clone(),
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "profileOwn:possible",
    );
    let mut selected_direct = imported_with_reserved_opt;
    selected_direct["elarniGroups"][0]["selected"] = json!("DIRECT");
    check(
        &profile(selected_direct.clone(), Some(routes(json!([]), "proxy"))),
        "profileOwn:certain",
    );
    check_v2(
        &v2_profile_payload(
            selected_direct,
            v2_routes(json!([]), "proxy", &[]),
            json!({}),
        ),
        "profileOwn:certain",
    );

    // R2 P1 #2: An unverified elarniPolicy.blockTag pointing to a freedom outbound ("DIRECT")
    // without a PolicyManifest must NOT hide active Direct traffic in either `config` or `configUtf8`.
    let forged_marker_cfg = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": [
            node("p1", "p1.example.com"),
            freedom("DIRECT")
        ],
        "routing": {
            "rules": [
                {"domain": ["domain:direct.example"], "outboundTag": "DIRECT"},
                {"network": "tcp,udp", "outboundTag": "p1"}
            ]
        },
        "elarniPolicy": {"version": 1, "revision": 1, "blockTag": "DIRECT"}
    });
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": forged_marker_cfg,
            "isProfile": true,
        }),
        "profileOwn:certain",
    );
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": serde_json::to_string(&forged_marker_cfg).unwrap(),
            "isProfile": true,
        }),
        "profileOwn:certain",
    );

    // R2 P2 #3: Dynamically generated helper prefixes (e.g. `elarni1-direct` when provider owns
    // `elarni-collision`) must be rejected in `manualGroups` regardless of omitted or overridden
    // caller `prefix`.
    let collision_profile = json!({
        "outbounds": [
            node("p1", "p1.example.com"),
            node("elarni-collision", "col.example.com"),
            {"tag": "CHOICE", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "rules": [{"domain": ["domain:choice.example"], "outboundTag": "CHOICE"}]
        }
    });
    let pr = v2_policy_runtime(
        json!([v2_server_slot(0, "m0.example.com")]),
        json!([{"slot": 0, "strategy": "select", "members": [0], "selected": 0}]),
    );
    let (status, comp) = ffi(
        "compileProfile",
        v2_profile_payload(
            collision_profile,
            v2_routes(
                json!([v2_rule(
                    "r-grp",
                    0,
                    json!({"kind": "group", "slot": 0}),
                    &["domain:grp.example"],
                    &[]
                )]),
                "proxy",
                &[],
            ),
            json!({"policyRouting": pr}),
        ),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{comp}");
    let comp_cfg: Value = serde_json::from_str(comp["configUtf8"].as_str().unwrap()).unwrap();
    assert!(
        comp_cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "elarni1-direct"),
        "expected compiler to allocate elarni1-direct when elarni-collision exists: {comp_cfg}"
    );
    // Baseline without manualGroups has no Direct sources.
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": comp["configUtf8"],
            "policyManifest": comp["policyManifest"],
            "isProfile": true,
        }),
        "",
    );
    // Smuggling generated `elarni1-direct` into `manualGroups` must be rejected whether `prefix`
    // is omitted, overridden to `custom-`, or explicitly `elarni1-`.
    for prefix_override in [None, Some("custom-"), Some("elarni1-")] {
        let mut req = json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "configUtf8": comp["configUtf8"],
            "policyManifest": comp["policyManifest"],
            "isProfile": true,
            "manualGroups": [{"name": "CHOICE", "options": ["p1", "elarni1-direct"], "selected": "p1"}],
        });
        if let Some(p) = prefix_override {
            req["prefix"] = json!(p);
        }
        let (status, resp) = ffi("directSources", req.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for prefix={prefix_override:?}, got {resp}"
        );
        assert_eq!(resp["code"], json!("policy_invalid"), "{resp}");
    }

    // Verify-2 Perf (P1): 4,000 blackhole outbounds with a matching elarniPolicy marker,
    // manualGroups, and two live recovery rule sets must verify blockTag once per config (O(N)).
    let mut many_outbounds = Vec::with_capacity(4_000);
    many_outbounds
        .push(json!({"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {}}));
    many_outbounds.push(node("p1", "p1.example.com"));
    many_outbounds.push(node("p2", "p2.example.com"));
    many_outbounds.push(json!({"tag": "CHOICE", "protocol": "blackhole", "settings": {}}));
    for i in 4..4_000 {
        many_outbounds
            .push(json!({"tag": format!("bh-{i}"), "protocol": "blackhole", "settings": {}}));
    }
    let big_prepared = json!({
        "inbounds": [{"tag": "in"}],
        "outbounds": many_outbounds,
        "routing": {"rules": [{"domain": ["domain:a.example"], "outboundTag": "elarni-policy-block"}]},
        "elarniPolicy": {"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
        "elarniRuleSets": {
            "sets": [
                {"name": "rs-1", "members": ["p1"], "routing": {"rules": [{"domain": ["domain:b.example"], "outboundTag": "elarni-policy-block"}]}},
                {"name": "rs-2", "members": ["p2"], "routing": {"rules": [{"domain": ["domain:c.example"], "outboundTag": "elarni-policy-block"}]}},
            ]
        },
    });
    let started = WorkClock::start();
    check_v2(
        &json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "config": big_prepared,
            "isProfile": true,
            "manualGroups": [{"name": "CHOICE", "options": ["p1", "p2"], "selected": "p1"}],
        }),
        "",
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "4,000-outbound prepared config with manualGroups + 2 recovery sets took {:?}",
        elapsed
    );
}

#[test]
fn manual_alternatives_follow_nested_groups() {
    let select = |name: &str, options: Value, selected: &str| json!({"name": name, "type": "select", "options": options, "selected": selected});
    let alternatives = |groups: Value| {
        extract_profile_manual_alternatives(&json!({"elarniGroups": groups})).group_alt_tags
    };
    let found = alternatives(json!([
        select("top", json!(["mid", "z", "low"]), "mid"),
        select("mid", json!(["low", "b"]), "low"),
        select("low", json!(["c", "a", "c"]), "a"),
        select("only", json!(["a"]), "a"),
        select("loop", json!(["back", "d"]), "back"),
        select("back", json!(["loop", "e"]), "loop"),
    ]));
    let want = [
        ("back", vec!["d", "e"]),
        ("loop", vec!["d", "e"]),
        ("low", vec!["c"]),
        ("mid", vec!["b", "c"]),
        ("top", vec!["b", "c", "z"]),
    ];
    assert_eq!(json!(found), json!(BTreeMap::from(want)));

    // Each group names all later ones: 2 MB took five seconds when each group walked them all.
    let count = 1000;
    let groups: Vec<Value> = (0..count)
        .map(|index| {
            let mut options: Vec<String> = (index + 1..count).map(|i| format!("g{i}")).collect();
            options.push(format!("leaf{index}"));
            let selected = options[0].clone();
            select(&format!("g{index}"), json!(options), &selected)
        })
        .collect();
    let started = WorkClock::start();
    let found = alternatives(json!(groups));
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    assert_eq!(found["g0"].len(), 999);
    assert_eq!(found["g998"], ["leaf998"]);
    assert!(!found.contains_key("g999"));
}
