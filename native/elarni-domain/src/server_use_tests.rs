//! `serverUse` of the compile operations, `serverDefault` and `subscriptionMove`.

use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK};
use crate::profile_tests::node;
use crate::test_support::ffi;

fn freedom(tag: &str) -> Value {
    json!({"tag": tag, "protocol": "freedom", "settings": {}})
}

fn dialled(mut outbound: Value, through: &str) -> Value {
    outbound["streamSettings"]["sockopt"] = json!({"dialerProxy": through});
    outbound
}

fn server(tag: &str) -> Value {
    node(tag, &format!("{tag}.example.com"))
}

fn config(outbounds: Value, rules: Value) -> Value {
    json!({"outbounds": outbounds, "routing": {"rules": rules}})
}

fn routes(rules: Value, fallback: &str) -> Value {
    json!({"rules": rules, "dnsServers": ["1.1.1.1"], "fallbackAction": fallback,
        "dnsPolicy": {"remote": {"address": "1.1.1.1"}, "domestic": {"address": "9.9.9.9"}}})
}

fn takes(action: &str, domain: &str) -> Value {
    json!({"action": action, "domains": [domain], "ips": []})
}

/// Nothing of the routing is the user's.
fn none() -> Value {
    json!({"routing": false, "groups": {}})
}

/// The routing profile is the user's.
fn own_routing() -> Value {
    json!({"routing": true, "groups": {}})
}

fn picked(group: &str, option: &str) -> Value {
    json!({"routing": false, "groups": {group: option}})
}

fn ok(operation: &str, payload: Value) -> Value {
    let (status, response) = ffi(operation, payload.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{response} for {payload}");
    response
}

fn answer(operation: &str, payload: Value) -> Option<String> {
    let answer = ok(operation, payload).get("serverUse")?.clone();
    Some(answer.as_str().unwrap().to_owned())
}

#[track_caller]
fn check(profile: &Value, routes: Option<Value>, choices: Value, expected: Option<&str>) {
    check_with(profile, routes, json!({}), choices, expected);
}

#[track_caller]
fn check_with(
    profile: &Value,
    routes: Option<Value>,
    runtime: Value,
    choices: Value,
    expected: Option<&str>,
) {
    let mut payload = json!({"profile": profile, "socksPort": 10808, "packetBackend": "xrayTun",
        "runtime": runtime, "choices": choices});
    if let Some(routes) = routes {
        payload["routes"] = routes;
    }
    assert_eq!(answer("compileProfile", payload).as_deref(), expected);
}

#[track_caller]
fn check_lone(routes: Value, runtime: Value, choices: Value, expected: Option<&str>) {
    let payload = json!({"outbound": server("proxy"), "routes": routes, "socksPort": 10808,
        "packetBackend": "xrayTun", "runtime": runtime, "choices": choices});
    assert_eq!(answer("compileOutbound", payload).as_deref(), expected);
}

/// A server's config whose first outbound is Direct and that names no site for its server.
fn all_direct() -> Value {
    config(json!([freedom("direct"), server("proxy")]), json!([]))
}

#[test]
fn a_config_whose_first_outbound_is_direct_uses_no_server() {
    for routes in [
        None,
        Some(routes(json!([]), "proxy")),
        Some(routes(
            json!([takes("direct", "domain:example.ru")]),
            "proxy",
        )),
    ] {
        check(&all_direct(), routes.clone(), none(), Some("unused"));
        // The user's own routing sends the rest to the server: the config is what does not.
        check(&all_direct(), routes, own_routing(), Some("unused"));
    }
    // Direct by a rule that takes everything, though a server comes first.
    let last_rule = config(
        json!([server("proxy"), freedom("direct")]),
        json!([{"network": "tcp,udp", "outboundTag": "direct"}]),
    );
    check(&last_rule, None, none(), Some("unused"));
    for rules in [
        json!([{"port": "0-65535", "outboundTag": "direct"}]),
        json!([{"network": "tcp,udp", "port": "1025-65535,1-1024", "outboundTag": "direct"}]),
        json!([{"port": "1-1024,1025-65535", "outboundTag": "direct"}]),
        json!([{"network": "udp", "outboundTag": "direct"},
            {"network": "tcp", "outboundTag": "direct"}]),
    ] {
        let config = config(json!([server("proxy"), freedom("direct")]), rules);
        check(&config, None, none(), Some("unused"));
    }
    // Rules the last one leaves nothing for, and what is only blocked.
    let shadowed = config(
        json!([freedom("direct"), server("proxy"), {"tag": "block", "protocol": "blackhole"}]),
        json!([{"domain": ["domain:ads.example"], "outboundTag": "block"},
            {"network": "tcp,udp", "outboundTag": "direct"},
            {"domain": ["domain:example.com"], "outboundTag": "proxy"}]),
    );
    check(&shadowed, None, none(), Some("unused"));
}

#[test]
fn a_config_that_sends_some_sites_to_a_server_is_no_warning() {
    let some = config(
        json!([freedom("direct"), server("proxy")]),
        json!([{"domain": ["domain:example.com"], "outboundTag": "proxy"}]),
    );
    for routes in [None, Some(routes(json!([]), "proxy"))] {
        check(&some, routes.clone(), none(), None);
        check(&some, routes, own_routing(), None);
    }
    let udp = config(
        json!([server("proxy"), freedom("direct")]),
        json!([{"network": "tcp", "outboundTag": "direct"}]),
    );
    check(&udp, None, none(), None);
    // Every port but one.
    let ports = config(
        json!([server("proxy"), freedom("direct")]),
        json!([{"port": "1025-65535,1-1023", "outboundTag": "direct"}]),
    );
    check(&ports, None, none(), None);
    // An ordinary server, and one that blocks everything.
    let plain = config(json!([server("proxy"), freedom("direct")]), json!([]));
    check(&plain, None, none(), None);
    let blocked = config(
        json!([server("proxy"), {"tag": "block", "protocol": "blackhole"}]),
        json!([{"network": "tcp,udp", "outboundTag": "block"}]),
    );
    check(&blocked, None, none(), None);
}

#[test]
fn only_dns_through_the_server_is_no_use_of_it() {
    let dns = config(
        json!([freedom("direct"), server("proxy")]),
        json!([{"port": 53, "outboundTag": "proxy"}]),
    );
    check(&dns, None, none(), Some("unused"));
    let some = config(
        json!([freedom("direct"), server("proxy")]),
        json!([{"port": "53,443", "outboundTag": "proxy"}]),
    );
    check(&some, None, none(), None);
    // A lone server's resolvers are pinned to it though everything else goes Direct.
    check_lone(
        routes(json!([]), "direct"),
        json!({}),
        own_routing(),
        Some("chosen"),
    );
}

#[test]
fn a_routing_profile_that_sends_everything_direct_is_the_users_when_they_assigned_it() {
    let plain = config(json!([server("proxy"), freedom("direct")]), json!([]));
    let direct = routes(json!([takes("direct", "domain:example.ru")]), "direct");
    check(&plain, Some(direct.clone()), own_routing(), Some("chosen"));
    check(&plain, Some(direct.clone()), none(), Some("unused"));
    check(
        &all_direct(),
        Some(direct.clone()),
        own_routing(),
        Some("chosen"),
    );
    check_lone(direct.clone(), json!({}), own_routing(), Some("chosen"));
    check_lone(direct, json!({}), none(), Some("unused"));

    let some = routes(json!([takes("proxy", "domain:example.com")]), "direct");
    check(&plain, Some(some.clone()), own_routing(), None);
    check_lone(some.clone(), json!({}), own_routing(), None);
    // The user sends a site to the server, whose config sends it Direct.
    check(&all_direct(), Some(some), own_routing(), Some("unused"));
}

fn grouped(options: Value, selected: &str) -> Value {
    json!({
        "outbounds": [
            {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
            server("one"), freedom("DIRECT"),
            {"tag": "REJECT", "protocol": "blackhole", "settings": {}}],
        "elarniGroups": [
            {"name": "PROXY", "type": "select", "options": options, "selected": selected}],
        "routing": {"rules": [{"domain": ["domain:example.ru"], "outboundTag": "DIRECT"},
            {"network": "tcp,udp", "outboundTag": "PROXY"}]}})
}

#[test]
fn direct_picked_in_a_providers_group_is_the_users_choice() {
    let options = json!(["one", "DIRECT", "REJECT"]);
    let direct = grouped(options.clone(), "DIRECT");
    for routes in [None, Some(routes(json!([]), "proxy"))] {
        let choice = picked("PROXY", "DIRECT");
        check(&direct, routes.clone(), choice, Some("chosen"));
        // The provider's own default, and a choice that is no longer the one in force.
        check(&direct, routes.clone(), none(), Some("unused"));
        check(
            &direct,
            routes.clone(),
            picked("PROXY", "one"),
            Some("unused"),
        );
        check(
            &direct,
            routes.clone(),
            picked("OTHER", "DIRECT"),
            Some("unused"),
        );
        check(&grouped(options.clone(), "one"), routes, none(), None);
    }
    // Their block is not what sends the provider's own site Direct.
    let reject = grouped(options, "REJECT");
    check(&reject, None, picked("PROXY", "REJECT"), Some("unused"));
    // A group without a server leaves no choice of one.
    let no_server = grouped(json!(["DIRECT", "REJECT"]), "DIRECT");
    check(&no_server, None, picked("PROXY", "DIRECT"), Some("unused"));

    // A group inside the group: the user's is the choice that names Direct.
    let nested = json!({
        "outbounds": [
            {"tag": "MAIN", "protocol": "blackhole", "settings": {}},
            {"tag": "SUB", "protocol": "blackhole", "settings": {}},
            server("one"), freedom("DIRECT")],
        "elarniGroups": [
            {"name": "MAIN", "type": "select", "options": ["one", "SUB"], "selected": "SUB"},
            {"name": "SUB", "type": "select", "options": ["DIRECT", "one"], "selected": "DIRECT"}]});
    check(&nested, None, picked("SUB", "DIRECT"), Some("chosen"));
    check(&nested, None, picked("MAIN", "SUB"), Some("unused"));
}

#[test]
fn per_app_modes_count_as_the_users_only_when_they_decide_alone() {
    let listed = json!({"perAppMode": "proxyOnly", "perAppProcesses": ["com.example.app"]});
    let bypass = json!({"perAppMode": "bypass", "perAppProcesses": ["com.example.app"]});
    let plain = config(json!([server("proxy"), freedom("direct")]), json!([]));
    for runtime in [&listed, &bypass] {
        let to_server = routes(json!([]), "proxy");
        check_lone(to_server.clone(), runtime.clone(), none(), None);
        check_with(
            &plain,
            Some(to_server.clone()),
            runtime.clone(),
            none(),
            None,
        );
        // The apps that take the server meet its config, which sends them Direct.
        for routes in [None, Some(to_server)] {
            check_with(
                &all_direct(),
                routes,
                runtime.clone(),
                none(),
                Some("unused"),
            );
        }
        // They follow a routing profile that sends everything Direct.
        let direct = routes(json!([]), "direct");
        check_lone(
            direct.clone(),
            runtime.clone(),
            own_routing(),
            Some("chosen"),
        );
        check_lone(direct, runtime.clone(), none(), Some("unused"));
    }
    // The only listed app goes Direct by its own target, so no app is left for the server.
    let own_target = json!({"perAppMode": "proxyOnly", "perAppProcesses": ["com.example.app"],
        "perAppTargets": [{"process": "com.example.app", "target": "direct"}]});
    check_lone(
        routes(json!([]), "proxy"),
        own_target.clone(),
        none(),
        Some("chosen"),
    );
    check_with(&all_direct(), None, own_target, none(), Some("chosen"));
    // One app has a server of its own, or the traffic whose app is not found has.
    for (mode, process) in [
        ("bypass", "com.example.app"),
        ("bypass", "-1"),
        ("proxyOnly", "-1"),
    ] {
        let other = json!({"perAppMode": mode, "perAppProcesses": [process],
            "perAppTargets": [{"process": process, "target": "server",
                "server": {"protocol": "trojan", "settings": {"address": "trojan.example.com",
                    "port": 443, "password": "fixture-secret"}}}]});
        let to_server = Some(routes(json!([]), "proxy"));
        check_with(&all_direct(), to_server, other, none(), None);
    }
}

#[test]
fn a_balancer_that_may_pick_a_server_uses_it() {
    let balanced = |selector: Value, balancer: Value| {
        let mut config = config(
            json!([freedom("direct"), freedom("spare"), server("proxy")]),
            json!([{"network": "tcp,udp", "balancerTag": "auto"}]),
        );
        let mut own = json!({"tag": "auto", "selector": selector});
        for (key, value) in balancer.as_object().unwrap() {
            own[key] = value.clone();
        }
        config["routing"]["balancers"] = json!([own]);
        config
    };
    let mixed = balanced(json!(["proxy", "direct"]), json!({}));
    check(&mixed, None, none(), None);
    let direct = balanced(json!(["direct", "spare"]), json!({}));
    check(&direct, None, none(), Some("unused"));
    let fallback = balanced(json!(["direct"]), json!({"fallbackTag": "proxy"}));
    check(&fallback, None, none(), None);
    // One that finds nothing leaves it to the first outbound, here a server.
    let mut empty = balanced(
        json!(["direct"]),
        json!({"strategy": {"type": "leastPing"}}),
    );
    empty["outbounds"].as_array_mut().unwrap().rotate_right(1);
    check(&empty, None, none(), None);
}

#[test]
fn a_chain_ends_at_the_server_or_at_the_device() {
    let detour = config(
        json!([dialled(freedom("detour"), "proxy"), server("proxy")]),
        json!([]),
    );
    check(&detour, None, none(), None);
    let fragment = config(
        json!([dialled(server("proxy"), "fragment"), freedom("fragment")]),
        json!([]),
    );
    check(&fragment, None, none(), None);
    let direct = config(
        json!([
            dialled(freedom("detour"), "direct"),
            freedom("direct"),
            server("proxy")
        ]),
        json!([]),
    );
    check(&direct, None, none(), Some("unused"));
    let loopback = |rules: Value| {
        config(
            json!([{"tag": "again", "protocol": "loopback", "settings": {"inboundTag": "again"}},
                freedom("direct"), server("proxy")]),
            rules,
        )
    };
    let to_server = loopback(json!([{"inboundTag": ["again"], "outboundTag": "proxy"}]));
    check(&to_server, None, none(), None);
    let to_device = loopback(json!([{"inboundTag": ["again"], "outboundTag": "direct"}]));
    check(&to_device, None, none(), Some("unused"));
}

#[test]
fn a_compile_answers_only_what_it_is_asked() {
    let payload = json!({"profile": all_direct(), "socksPort": 10808});
    assert_eq!(answer("compileProfile", payload.clone()), None);
    let mut unknown = payload.clone();
    unknown["choices"] = json!({"routing": false, "groups": {}, "apps": true});
    assert_eq!(
        ffi("compileProfile", unknown).0,
        ELARNI_STATUS_INVALID_ARGUMENT
    );
    let mut asked = payload;
    asked["choices"] = none();
    let (_, mut with) = ffi("compileProfile", asked.clone());
    assert_eq!(
        with.as_object_mut().unwrap().remove("serverUse"),
        Some(json!("unused"))
    );
    asked.as_object_mut().unwrap().remove("choices");
    assert_eq!(ffi("compileProfile", asked).1, with);
    // A hysteria2 link compiles from its text.
    let link = json!({"uri": "hy2://fixture-auth@proxy.example.com:443",
        "authenticationRef": {"id": "profile.auth"}, "socksPort": 10808,
        "routes": routes(json!([]), "direct"), "choices": own_routing()});
    assert_eq!(ok("compileHy2Uri", link)["serverUse"], "chosen");
}

#[test]
fn a_backup_server_that_sends_everything_direct_waits_for_a_restart() {
    let backup = |rules: Value| json!({"server": config(json!([server("backup"), freedom("direct")]), rules)});
    let compile = |candidate: Value| {
        ok(
            "compileProfile",
            json!({
            "profile": config(json!([server("proxy"), freedom("direct")]), json!([])),
            "socksPort": 10808, "runtime": {"failoverCandidates": [candidate]}, "choices": none()}),
        )
    };
    let direct = compile(backup(
        json!([{"network": "tcp,udp", "outboundTag": "direct"}]),
    ));
    assert_eq!(
        direct["failoverLeftOut"],
        json!([{"candidate": 0, "reason": "direct"}])
    );
    let ordinary = compile(backup(
        json!([{"domain": ["domain:example.ru"], "outboundTag": "direct"}]),
    ));
    assert_eq!(ordinary["failoverLeftOut"], json!([]));
}

#[test]
fn a_servers_config_says_whether_the_rest_goes_direct() {
    let direct =
        |profile: Value| ok("serverDefault", json!({"profile": profile}))["direct"].clone();
    assert_eq!(direct(all_direct()), true);
    // Some sites have a server, the rest goes Direct.
    let some = json!([{"domain": ["domain:example.com"], "outboundTag": "proxy"}]);
    assert_eq!(
        direct(config(
            json!([freedom("direct"), server("proxy")]),
            some.clone()
        )),
        true
    );
    assert_eq!(
        direct(config(json!([server("proxy"), freedom("direct")]), some)),
        false
    );
    let by_network = json!([{"network": "tcp", "outboundTag": "direct"},
        {"domain": ["domain:example.com"], "outboundTag": "proxy"},
        {"network": "udp", "outboundTag": "direct"}]);
    let outbounds = json!([server("proxy"), freedom("direct")]);
    assert_eq!(direct(config(outbounds.clone(), by_network)), true);
    let tcp = json!([{"network": "tcp", "outboundTag": "direct"}]);
    assert_eq!(direct(config(outbounds.clone(), tcp)), false);
    for (ports, expected) in [
        ("1025-65535,1-1024", true),
        ("1-1024,1025-65535", true),
        ("1025-65535,1-1023", false),
    ] {
        let by_port = json!([{"port": ports, "outboundTag": "direct"}]);
        assert_eq!(
            direct(config(outbounds.clone(), by_port)),
            expected,
            "{ports}"
        );
    }
    let inside = json!([
        {"inboundTag": ["again"], "domain": ["domain:example.com"], "outboundTag": "proxy"},
        {"inboundTag": ["again"], "port": "0-65535", "outboundTag": "direct"},
        {"network": "tcp,udp", "outboundTag": "again"}]);
    let mut looped = config(outbounds, inside);
    looped["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"tag": "again", "protocol": "loopback", "settings": {"inboundTag": "again"}}));
    assert_eq!(direct(looped), true);
    assert_eq!(direct(grouped(json!(["one", "DIRECT"]), "DIRECT")), true);
    assert_eq!(direct(grouped(json!(["one", "DIRECT"]), "one")), false);
    // What does not compile says nothing.
    assert_eq!(direct(json!({"outbounds": []})), false);
    assert_eq!(
        ffi("serverDefault", json!({})).0,
        ELARNI_STATUS_INVALID_ARGUMENT
    );
}

#[test]
fn a_subscription_has_moved_when_its_host_has_changed() {
    let moved = |from: &str, to: &str| {
        ok("subscriptionMove", json!({"from": from, "to": to}))
            .get("moved")
            .cloned()
    };
    assert_eq!(
        moved(
            "https://sub.one.example/s/secret",
            "https://sub.two.example/s/secret"
        ),
        Some(json!({"from": "sub.one.example", "to": "sub.two.example"}))
    );
    // Another path, key, port or scheme is the same place, however the host is written.
    assert_eq!(
        moved(
            "http://sub.one.example/a?key=1",
            "https://SUB.one.example:8443/b"
        ),
        None
    );
    assert_eq!(
        moved("https://sub.one.example/s", "https://пример.example/s"),
        Some(json!({"from": "sub.one.example", "to": "xn--e1afmkfd.example"}))
    );
    assert_eq!(
        moved("https://xn--e1afmkfd.example/s", "https://пример.example/s"),
        None
    );
    assert_eq!(
        moved("https://203.0.113.5/s", "https://[2001:db8::5]/s"),
        Some(json!({"from": "203.0.113.5", "to": "[2001:db8::5]"}))
    );
    assert_eq!(moved("not a link", "https://sub.two.example/s"), None);
}
