//! Ported from the desktop app's test/rule_check_test.dart, and the parse, label, DNS, network
//! route and describe cases of test/routing_overview_test.dart and
//! test/routing_rules_editor_test.dart.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_PARSE_ERROR,
    ELARNI_STATUS_RESPONSE_TOO_LARGE, ELARNI_STATUS_UNSUPPORTED_VERSION, ElarniStatus,
};
use crate::geodata::{
    Addr, GeoEntries, GeoIndex, GeoListInfo, ListKind, Network, SiteEntry, SiteMatch,
};
use crate::geodata_tests::{TempDir, cidr, domain, file, ip, networks_file, site, sites_file};
use crate::routing::DomainStrategy;
use crate::routing_explain::{
    CheckNote, ListState, NetworkRoutes, Overlap, ProfileLists, ResolverAnswers, RoutingRules,
    RuleAction, RuleField, RuleGroup, RuleHit, RuleLabel, RuleMeaning, Target, check, check_route,
    check_target, describe_rule, find_overlaps, is_inverted_rule, is_plain_rule, list_items,
    overview, rule_label,
};
use crate::test_support::{WorkClock, assert_golden, ffi, ffi_json, ffi_raw, fixture_text};

use RuleAction::{Block, Direct, Proxy};

fn rules(profile: &Value) -> RoutingRules {
    RoutingRules::parse(&profile.to_string()).unwrap()
}

/// [profile] with [changes] over it.
fn with(profile: &Value, changes: Value) -> Value {
    let mut profile = profile.clone();
    for (key, value) in changes.as_object().unwrap() {
        profile[key] = value.clone();
    }
    profile
}

fn hit(action: RuleAction, rule: &str) -> RuleHit {
    RuleHit::new(action, rule)
}

fn domains(names: &[&str]) -> GeoEntries {
    GeoEntries::sites(
        names
            .iter()
            .map(|name| SiteEntry::new(SiteMatch::Domain, name))
            .collect(),
    )
}

fn network(address: &str, prefix: u32) -> Network {
    Network {
        address: Addr::raw(address.parse().unwrap()),
        prefix,
    }
}

/// Lists by kind and code; a code it does not have is unread.
struct Lists(HashMap<(ListKind, String), Arc<GeoEntries>>);

impl Lists {
    fn new(lists: Vec<(ListKind, &str, GeoEntries)>) -> Self {
        Self(
            lists
                .into_iter()
                .map(|(kind, code, entries)| ((kind, code.to_owned()), Arc::new(entries)))
                .collect(),
        )
    }

    fn get(&self, kind: ListKind, code: &str) -> Option<Arc<GeoEntries>> {
        self.0.get(&(kind, code.to_owned())).cloned()
    }
}

/// youtube.com and youtube.ru, Yandex's 77.88.0.0/18, and a read file without "missing".
fn fixture_lists() -> Lists {
    Lists::new(vec![
        (
            ListKind::Sites,
            "youtube",
            domains(&["youtube.com", "youtube.ru"]),
        ),
        (
            ListKind::Networks,
            "ru",
            GeoEntries::networks(vec![network("77.88.0.0", 18)]),
        ),
        // Read, but the file has no such list.
        (ListKind::Sites, "missing", GeoEntries::empty()),
    ])
}

fn profile() -> Value {
    json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["geosite:unread", "keyword:tracker"],
        "DirectSites": ["domain:ru", "lkfl2.nalog.ru", "geosite:missing"],
        "DirectIp": ["geoip:ru", "192.0.2.0/24"],
        "ProxySites": ["geosite:youtube", "full:example.com", r"regexp:^cdn\d+\."],
        "ProxyIp": ["!198.51.100.0/24"],
    })
}

fn run(input: &str, rules: &RoutingRules, lists: &Lists) -> crate::routing_explain::RuleCheck {
    check_route(input, rules, &|kind, code| lists.get(kind, code)).unwrap()
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

// rule_check_test.dart

#[test]
fn the_first_group_that_matches_decides_later_ones_are_named() {
    let check = run("youtube.ru", &rules(&profile()), &fixture_lists());
    assert_eq!(check.action, Direct);
    assert_eq!(check.hit, Some(hit(Direct, "domain:ru")));
    assert_eq!(check.also_match, [hit(Proxy, "geosite:youtube")]);
    // Block's list is not read: it could still take the name.
    assert_eq!(check.unchecked, ["geosite:unread"]);
    assert_eq!(check.note, None);
}

#[test]
fn each_kind_of_site_rule_matches_as_xray_reads_it() {
    let rules = rules(&profile());
    let lists = fixture_lists();
    let rule = |name: &str| run(name, &rules, &lists).hit.map(|hit| hit.rule);
    assert_eq!(rule("www.youtube.com").as_deref(), Some("geosite:youtube"));
    assert_eq!(rule("example.com").as_deref(), Some("full:example.com"));
    assert_eq!(rule("www.example.com"), None);
    assert_eq!(
        rule("cdn42.example.net").as_deref(),
        Some(r"regexp:^cdn\d+\.")
    );
    assert_eq!(
        rule("ads.tracker.example").as_deref(),
        Some("keyword:tracker")
    );
    // A rule without a prefix matches any name that contains it.
    assert_eq!(
        rule("lkfl2.nalog.ru.example.net").as_deref(),
        Some("lkfl2.nalog.ru")
    );
    // A Happ suffix rule, domain:.ru, is the same as domain:ru.
    let happ = self::rules(&json!({"DirectSites": ["domain:.ru"]}));
    assert_eq!(
        run("mail.ru", &happ, &lists).hit,
        Some(hit(Direct, "domain:.ru"))
    );
    assert_eq!(run("ru.com", &happ, &lists).hit, None);
}

#[test]
fn an_address_matches_only_network_rules() {
    let rules = rules(&profile());
    let lists = fixture_lists();
    let check = |address: &str| run(address, &rules, &lists);
    assert_eq!(check("77.88.8.8").hit, Some(hit(Direct, "geoip:ru")));
    assert_eq!(
        check("192.0.2.9").hit.map(|hit| hit.rule).as_deref(),
        Some("192.0.2.0/24")
    );
    // !198.51.100.0/24 takes every address outside that network.
    assert_eq!(
        check("203.0.113.1").hit,
        Some(hit(Proxy, "!198.51.100.0/24"))
    );
    assert_eq!(check("198.51.100.1").hit, None);
    assert_eq!(check("198.51.100.1").action, Proxy);
    // Site lists are not read for an address.
    assert!(check("77.88.8.8").unchecked.is_empty());
}

#[test]
fn what_no_rule_takes_goes_where_everything_else_goes() {
    let lists = fixture_lists();
    let direct = rules(&with(&profile(), json!({"GlobalProxy": "false"})));
    let check = run("example.org", &direct, &lists);
    assert_eq!(check.hit, None);
    assert_eq!(check.action, Direct);
    // Network rules exist: the resolved address is checked next.
    assert_eq!(check.note, Some(CheckNote::AddressNext));
    let as_is = rules(&with(&profile(), json!({"DomainStrategy": "AsIs"})));
    assert_eq!(run("example.org", &as_is, &lists).note, None);
}

#[test]
fn on_demand_a_network_rule_before_the_match_is_checked_first() {
    let on_demand = rules(&json!({
        "RouteOrder": "direct-proxy-block",
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"],
        "DomainStrategy": "IPOnDemand",
    }));
    assert_eq!(
        run("youtube.com", &on_demand, &fixture_lists()).note,
        Some(CheckNote::AddressFirst)
    );
}

#[test]
fn downloaded_domain_lists_come_after_every_rule_unchecked() {
    // The crate's decoder needs each source's id, which the Dart test leaves out.
    let managed = rules(&json!({
        "RouteOrder": "block-proxy-direct",
        "ManagedSources": [{
            "id": "block",
            "url": "https://lists.example/block.txt",
            "destination": "block",
            "matchMode": "subdomains",
        }],
        "ProxySites": ["geosite:youtube"],
    }));
    let lists = fixture_lists();
    // The core checks the Block list after the Proxy rule: the rule decides.
    let rule = run("youtube.com", &managed, &lists);
    assert_eq!(rule.action, Proxy);
    assert!(rule.unchecked.is_empty());
    assert!(!rule.uncertain);
    // What no rule takes may be in the list, which only the core reads.
    let fallback = run("example.org", &managed, &lists);
    assert_eq!(fallback.unchecked, ["https://lists.example/block.txt"]);
    assert!(fallback.uncertain);
}

#[test]
fn unread_rule_in_a_matching_group_does_not_mark_check_unchecked() {
    let lists = fixture_lists();
    let same_group = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["geosite:unread", "domain:example.com"],
        "BlockIp": ["ext:custom.dat:foo", "192.0.2.0/24"],
    }));
    let site_hit = run("example.com", &same_group, &lists);
    assert_eq!(site_hit.action, Block);
    assert_eq!(site_hit.hit, Some(hit(Block, "domain:example.com")));
    assert!(site_hit.unchecked.is_empty());
    assert!(!site_hit.uncertain);
    let ip_hit = run("192.0.2.1", &same_group, &lists);
    assert_eq!(ip_hit.action, Block);
    assert_eq!(ip_hit.hit, Some(hit(Block, "192.0.2.0/24")));
    assert!(ip_hit.unchecked.is_empty());
    assert!(!ip_hit.uncertain);
}

#[test]
fn only_earlier_unread_stages_with_another_action_make_a_check_uncertain() {
    let lists = fixture_lists();

    // An unread earlier Block rule can change a later Direct match.
    let earlier_diff = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["geosite:unread"],
        "DirectSites": ["domain:ru"],
    }));
    let uncertain = run("youtube.ru", &earlier_diff, &lists);
    assert_eq!(uncertain.action, Direct);
    assert_eq!(uncertain.unchecked, ["geosite:unread"]);
    assert!(uncertain.uncertain);

    // An unread Proxy rule cannot change a Proxy fallback.
    let same_as_fallback = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "ProxySites": ["geosite:unread"],
        "GlobalProxy": "true",
    }));
    let definite = run("example.org", &same_as_fallback, &lists);
    assert_eq!(definite.action, Proxy);
    assert_eq!(definite.unchecked, ["geosite:unread"]);
    assert!(!definite.uncertain);

    // IPOnDemand with an earlier network rule makes a site match uncertain.
    let on_demand = rules(&json!({
        "RouteOrder": "direct-proxy-block",
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"],
        "DomainStrategy": "IPOnDemand",
    }));
    let on_demand_check = run("youtube.com", &on_demand, &lists);
    assert_eq!(on_demand_check.note, Some(CheckNote::AddressFirst));
    assert!(on_demand_check.uncertain);

    // IPIfNonMatch fallback is uncertain when any network rule has another action.
    let if_non_match_other = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockIp": ["192.0.2.0/24"],
        "GlobalProxy": "true",
        "DomainStrategy": "IPIfNonMatch",
    }));
    let fallback_uncertain = run("example.org", &if_non_match_other, &lists);
    assert_eq!(fallback_uncertain.note, Some(CheckNote::AddressNext));
    assert!(fallback_uncertain.uncertain);

    // IPIfNonMatch fallback with only same-action network rules cannot change the outcome.
    let if_non_match_same = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "ProxyIp": ["192.0.2.0/24"],
        "GlobalProxy": "true",
        "DomainStrategy": "IPIfNonMatch",
    }));
    let fallback_definite = run("example.org", &if_non_match_same, &lists);
    assert_eq!(fallback_definite.note, Some(CheckNote::AddressNext));
    assert!(!fallback_definite.uncertain);
}

#[test]
fn idna_names_and_rules_normalize_unicode_nfc_and_uts46_before_matching() {
    // Decomposed cafe\u{0301} must match precomposed café.
    let decomposed = "cafe\u{0301}.example";
    let precomposed = "caf\u{00e9}.example";
    assert_eq!(check_target(decomposed), check_target(precomposed));
    assert_eq!(
        check_target("CAFE\u{0301}.example"),
        check_target(precomposed)
    );
    // Decomposed Cyrillic и + combining breve matches precomposed й.
    assert_eq!(check_target("и\u{0306}.example"), check_target("й.example"));
    // Fullwidth ASCII folds to lowercase ASCII.
    assert_eq!(check_target("ＡＢＣ.example"), name("abc.example"));
    // Halfwidth katakana maps to fullwidth katakana identically to url::Host::parse.
    assert_eq!(check_target("ｶﾀｶﾅ.example"), name("xn--lcka3d1b.example"));
    assert_eq!(
        check_target("カタカナ.example"),
        name("xn--lcka3d1b.example")
    );
    // Ligatures and ignored characters (soft hyphen) follow UTS #46.
    assert_eq!(check_target("ﬁle.example"), name("file.example"));
    assert_eq!(check_target("ex\u{00AD}ample.com"), name("example.com"));
    assert_eq!(check_target("\u{00AD}"), None);
    // Non-transitional IDNA2008 keeps ß distinct from ss and final sigma ς distinct from σ,
    // while UTS #46 maps Greek capital sigma Σ unconditionally to σ (matching punycode_site,
    // unlike str::to_lowercase() which turns Σ before ".1" into final sigma ς).
    assert_eq!(
        check_target("straße.example"),
        name("xn--strae-oqa.example")
    );
    assert_eq!(check_target("ΑΒΣ.1.example"), name("xn--mxac5c.1.example"));
    assert_eq!(check_target("αβς.1.example"), name("xn--mxac2c.1.example"));

    let lists = fixture_lists();
    let nfc_rules = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": [
            format!("full:{precomposed}"),
            "full:カタカナ.example",
            "full:ΑΒΣ.1.example",
        ],
        "DirectSites": ["domain:й.example"],
    }));
    assert_eq!(
        run(decomposed, &nfc_rules, &lists).hit,
        Some(hit(Block, &format!("full:{precomposed}")))
    );
    assert_eq!(
        run("ｶﾀｶﾅ.example", &nfc_rules, &lists).hit,
        Some(hit(Block, "full:カタカナ.example"))
    );
    assert_eq!(
        run("ΑΒΣ.1.example", &nfc_rules, &lists).hit,
        Some(hit(Block, "full:ΑΒΣ.1.example"))
    );
    assert_eq!(
        run("sub.и\u{0306}.example", &nfc_rules, &lists).hit,
        Some(hit(Direct, "domain:й.example"))
    );
}

#[test]
fn site_rules_with_trailing_dots_keep_them_as_punycode_site_compiles_them() {
    let lists = fixture_lists();
    let trailing_dot = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "DirectSites": [
            "domain:example.com.",
            "domain:пример.рф.",
            "full:пример.рф.",
            "domain:пример.рф。",
        ],
        "GlobalProxy": "true",
    }));
    // Compiled rules keep the trailing dot and therefore do not match wire hostnames.
    for target in [
        "example.com",
        "example.com.",
        "пример.рф",
        "пример.рф.",
        "www.пример.рф",
    ] {
        assert_eq!(run(target, &trailing_dot, &lists).hit, None, "{target}");
    }
}

fn name(text: &str) -> Option<Target> {
    Some(Target::Name(text.to_owned()))
}

fn at(text: &str) -> Option<Target> {
    Some(Target::Address(address(text)))
}

#[test]
fn a_pasted_link_or_address_is_checked_as_a_connection_names_it() {
    assert_eq!(
        check_target("https://WWW.Example.com:8443/path?q"),
        name("www.example.com")
    );
    assert_eq!(check_target("example.com:443"), name("example.com"));
    assert_eq!(check_target("example.com."), name("example.com"));
    assert_eq!(check_target("пример.рф."), name("xn--e1afmkfd.xn--p1ai"));
    assert_eq!(check_target("пример.рф。"), name("xn--e1afmkfd.xn--p1ai"));
    assert_eq!(check_target("[2001:db8::1]"), at("2001:db8::1"));
    assert_eq!(check_target("two words"), None);
    assert_eq!(check_target("  "), None);
}

#[test]
fn an_address_with_a_port_is_still_an_address() {
    assert_eq!(check_target("192.0.2.1:443"), at("192.0.2.1"));
    assert_eq!(check_target("[2001:db8::1]:443"), at("2001:db8::1"));
    assert_eq!(
        check_target("https://[2001:db8::1]:8443/path"),
        at("2001:db8::1")
    );
    assert_eq!(check_target("2001:db8::1"), at("2001:db8::1"));
    assert_eq!(check_target("http://192.0.2.1./x"), at("192.0.2.1"));
    assert_eq!(check_target("tcp://Example.com:25"), name("example.com"));
    // Brackets hold an IPv6 address only; a port is digits.
    assert_eq!(check_target("[example.com]:443"), None);
    assert_eq!(check_target("example.com:http"), None);
    let blocked = rules(&json!({"BlockIp": ["192.0.2.0/24"]}));
    assert_eq!(
        run("192.0.2.1:443", &blocked, &fixture_lists()).hit,
        Some(hit(Block, "192.0.2.0/24"))
    );
}

#[test]
fn names_and_site_rules_compare_in_the_wire_form_as_the_core_does() {
    // RFC 3492 sample strings, as each label goes on the wire.
    assert_eq!(
        check_target("www.пример.РФ"),
        name("www.xn--e1afmkfd.xn--p1ai")
    );
    assert_eq!(
        check_target("Bücher.example"),
        name("xn--bcher-kva.example")
    );
    assert_eq!(check_target("münchen.de."), name("xn--mnchen-3ya.de"));
    assert_eq!(check_target("example.com。"), name("example.com"));
    assert_eq!(check_target("example.com．"), name("example.com"));
    assert_eq!(check_target("example.com｡"), name("example.com"));
    assert_eq!(check_target("пример.рф。"), name("xn--e1afmkfd.xn--p1ai"));
    assert_eq!(check_target("。"), None);
    assert_eq!(check_target("example.com.."), name("example.com."));
    for stop in ['.', '。', '．', '｡'] {
        assert_eq!(
            check_target(&format!("192.0.2.1{stop}")),
            at("192.0.2.1"),
            "trailing stop {stop:?}"
        );
    }
    assert_eq!(
        check_target("他们为什么不说中文.example"),
        name("xn--ihqwcrb4cv8a8dqg056pqjye.example")
    );
    let idn = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["full:Пример.рф"],
        "DirectSites": ["domain:.рф", "keyword:испытание"],
        "ProxySites": ["bücher"],
    }));
    let lists = fixture_lists();
    assert_eq!(
        run("xn--e1afmkfd.xn--p1ai", &idn, &lists).hit,
        Some(hit(Block, "full:Пример.рф"))
    );
    assert_eq!(
        run("www.xn--p1ai", &idn, &lists).hit,
        Some(hit(Direct, "domain:.рф"))
    );
    assert_eq!(
        run("испытание.com", &idn, &lists).hit,
        Some(hit(Direct, "keyword:испытание"))
    );
    assert_eq!(
        run("xn--bcher-kva.example", &idn, &lists).hit,
        Some(hit(Proxy, "bücher"))
    );
}

#[test]
fn a_rules_inverted_networks_exclude_their_union_per_family() {
    let excluded = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockIp": ["!10.0.0.0/8", "!192.168.0.0/16"],
        "GlobalProxy": "false",
    }));
    let lists = fixture_lists();
    let first = |address: &str| run(address, &excluded, &lists).hit;
    assert_eq!(first("10.1.1.1"), None);
    assert_eq!(first("192.168.1.1"), None);
    assert_eq!(first("8.8.8.8"), Some(hit(Block, "!10.0.0.0/8")));
    // The rule holds no IPv6 network: an IPv6 address is outside it.
    assert_eq!(first("2001:db8::1"), None);
    // geoip:!ru and !geoip:ru are geoip:ru inverted, and two inverted lists exclude both.
    let mut with_cn = fixture_lists();
    with_cn.0.insert(
        (ListKind::Networks, "cn".to_owned()),
        Arc::new(GeoEntries::networks(vec![network("1.0.0.0", 8)])),
    );
    for rule in ["geoip:!ru", "!geoip:ru"] {
        let outside = rules(&json!({"ProxyIp": [rule], "GlobalProxy": "false"}));
        assert_eq!(
            run("8.8.8.8", &outside, &with_cn)
                .hit
                .map(|hit| hit.rule)
                .as_deref(),
            Some(rule)
        );
        assert_eq!(run("77.88.8.8", &outside, &with_cn).hit, None);
        assert_eq!(run("2001:db8::1", &outside, &with_cn).hit, None);
    }
    let both = rules(&json!({"ProxyIp": ["geoip:!ru", "geoip:!cn"], "GlobalProxy": "false"}));
    assert_eq!(run("1.1.1.1", &both, &with_cn).hit, None);
    assert_eq!(run("77.88.8.8", &both, &with_cn).hit, None);
    assert_eq!(
        run("8.8.8.8", &both, &with_cn)
            .hit
            .map(|hit| hit.rule)
            .as_deref(),
        Some("geoip:!ru")
    );
    // An IPv4-mapped address is matched as the IPv4 address it holds.
    assert_eq!(run("::ffff:192.168.1.1", &excluded, &lists).hit, None);
}

fn overlap_lists() -> Lists {
    Lists::new(vec![
        (
            ListKind::Sites,
            "video",
            GeoEntries::sites(vec![
                SiteEntry::new(SiteMatch::Domain, "video.com"),
                SiteEntry::new(SiteMatch::Domain, "video.ru"),
                SiteEntry::new(SiteMatch::Full, "cdn.video.ru"),
                SiteEntry::new(SiteMatch::Domain, "mail.org"),
            ]),
        ),
        (
            ListKind::Sites,
            "ruonly",
            GeoEntries::sites(vec![
                SiteEntry::new(SiteMatch::Domain, "shop.ru"),
                SiteEntry::new(SiteMatch::Regex, r"^x\d+\.ru$"),
            ]),
        ),
        (
            ListKind::Networks,
            "ru",
            GeoEntries::networks(vec![network("77.88.0.0", 18)]),
        ),
    ])
}

fn overlapping() -> Value {
    json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["full:mail.org"],
        "DirectSites": ["domain:ru"],
        "DirectIp": ["geoip:ru"],
        "ProxySites": [
            "geosite:video",
            "full:news.ru",
            "domain:example.com",
            "geosite:ruonly",
        ],
        "ProxyIp": ["77.88.8.0/24", "77.0.0.0/8", "!77.88.0.0/18"],
    })
}

fn overlaps(rules: &RoutingRules, lists: &Lists) -> Option<HashMap<RuleHit, Overlap>> {
    find_overlaps(rules, &|kind, code| lists.get(kind, code))
        .map(|found| found.into_iter().collect())
}

fn items(overlap: &Overlap) -> Vec<&str> {
    overlap
        .examples
        .iter()
        .map(|example| example.item.as_str())
        .collect()
}

#[test]
fn a_later_rule_whose_sites_an_earlier_group_takes_is_found() {
    let found = overlaps(&rules(&overlapping()), &overlap_lists()).unwrap();
    let video = &found[&hit(Proxy, "geosite:video")];
    // video.ru and cdn.video.ru go Direct first; video.com does not. Block takes mail.org by
    // its own name, not the names under it: the name counts, the site is not taken whole.
    assert_eq!(video.taken, 3);
    assert_eq!(video.whole, 2);
    assert_eq!(video.checked, 4);
    assert!(!video.never());
    assert_eq!(items(video), ["video.ru", "cdn.video.ru", "mail.org"]);
    assert_eq!(video.examples[2].hit, hit(Block, "full:mail.org"));
    assert_eq!(video.examples[0].hit, hit(Direct, "domain:ru"));
    assert!(!found.contains_key(&hit(Proxy, "domain:example.com")));
}

#[test]
fn a_rule_an_earlier_group_takes_whole_never_applies() {
    let found = overlaps(&rules(&overlapping()), &overlap_lists()).unwrap();
    assert!(found[&hit(Proxy, "full:news.ru")].never());
    // Its pattern cannot be listed, so the list may still take a name.
    let ru_only = &found[&hit(Proxy, "geosite:ruonly")];
    assert_eq!(
        (ru_only.taken, ru_only.complete, ru_only.never()),
        (1, false, false)
    );
}

#[test]
fn a_network_is_taken_only_when_an_earlier_one_holds_all_of_it() {
    let found = overlaps(&rules(&overlapping()), &overlap_lists()).unwrap();
    let inside = &found[&hit(Proxy, "77.88.8.0/24")];
    assert!(inside.never());
    assert_eq!(items(inside), ["77.88.8.0/24"]);
    assert_eq!(inside.examples[0].hit, hit(Direct, "geoip:ru"));
    // 77.0.0.0/8 holds geoip:ru, not the other way round: only that part goes elsewhere. An
    // inverted rule cannot be listed.
    assert_eq!(found.keys().filter(|key| key.action == Proxy).count(), 5);
    let wider = &found[&hit(Proxy, "77.0.0.0/8")];
    assert_eq!((wider.taken, wider.whole, wider.never()), (1, 0, false));
    assert_eq!(items(wider), ["77.88.0.0/18"]);
    assert_eq!(wider.examples[0].hit, hit(Direct, "geoip:ru"));
    assert!(!found.contains_key(&hit(Proxy, "!77.88.0.0/18")));
}

#[test]
fn never_applies_only_when_earlier_rules_cover_all_of_it() {
    let found = overlaps(
        &rules(&json!({
            "RouteOrder": "block-direct-proxy",
            "BlockSites": ["full:example.com", "full:www.example.com"],
            "BlockIp": ["192.0.2.0/32", "192.0.2.255/32", "198.51.100.0/25"],
            "DirectSites": ["keyword:tracker"],
            "DirectIp": ["198.51.100.128/25"],
            "ProxySites": ["domain:example.com", "domain:ads.tracker.net"],
            "ProxyIp": ["192.0.2.0/24", "198.51.100.0/24"],
        })),
        &overlap_lists(),
    )
    .unwrap();
    // api.example.com still goes Proxy.
    let site = &found[&hit(Proxy, "domain:example.com")];
    assert!(!site.never());
    assert_eq!(items(site), ["example.com", "www.example.com"]);
    assert_eq!(site.taken, 2);
    // Every name under ads.tracker.net holds "tracker".
    assert!(found[&hit(Proxy, "domain:ads.tracker.net")].never());
    // 192.0.2.1 to .254 still go Proxy.
    let network = &found[&hit(Proxy, "192.0.2.0/24")];
    assert!(!network.never());
    assert_eq!(items(network), ["192.0.2.0/32", "192.0.2.255/32"]);
    // Two halves in two groups cover the whole network.
    let halves = &found[&hit(Proxy, "198.51.100.0/24")];
    assert!(halves.never());
    assert_eq!(halves.examples.len(), 1);
    assert_eq!(halves.examples[0].hit, hit(Block, "198.51.100.0/25"));
}

#[test]
fn inverted_earlier_networks_take_only_what_is_outside_them_all() {
    let found = overlaps(
        &rules(&json!({
            "RouteOrder": "block-direct-proxy",
            "BlockIp": ["!10.0.0.0/8", "!192.168.0.0/16"],
            "DirectIp": ["10.1.0.0/16", "2001:db8::/32", "8.8.8.0/24"],
        })),
        &overlap_lists(),
    )
    .unwrap();
    assert!(!found.contains_key(&hit(Direct, "10.1.0.0/16")));
    assert!(!found.contains_key(&hit(Direct, "2001:db8::/32")));
    let outside = &found[&hit(Direct, "8.8.8.0/24")];
    assert!(outside.never());
    assert_eq!(outside.examples.len(), 1);
    assert_eq!(outside.examples[0].hit.rule, "!10.0.0.0/8");
}

#[test]
fn the_first_group_is_never_taken_and_an_unread_list_waits() {
    let lists = overlap_lists();
    let found = overlaps(&rules(&overlapping()), &lists).unwrap();
    assert!(!found.keys().any(|key| key.action == Block));
    let unread = with(&overlapping(), json!({"BlockSites": ["geosite:unread"]}));
    assert!(overlaps(&rules(&unread), &lists).is_none());
}

#[test]
fn a_range_that_is_no_network_shows_its_bounds() {
    let found = overlaps(
        &rules(&json!({
            "RouteOrder": "block-direct-proxy",
            "BlockIp": ["192.0.2.1/32", "192.0.2.2/31"],
            "DirectIp": ["192.0.2.0/24"],
        })),
        &overlap_lists(),
    )
    .unwrap();
    let taken = &found[&hit(Direct, "192.0.2.0/24")];
    assert_eq!(items(taken), ["192.0.2.1/32", "192.0.2.2/31"]);
    let joined = overlaps(
        &rules(&json!({
            "RouteOrder": "block-direct-proxy",
            "BlockIp": ["192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/32"],
            "DirectIp": ["192.0.2.0/24"],
        })),
        &overlap_lists(),
    )
    .unwrap();
    // Runs of different rules stay apart; a run inside one rule that is no network shows its
    // bounds.
    assert_eq!(
        items(&joined[&hit(Direct, "192.0.2.0/24")]),
        ["192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/32"]
    );
    let list = Lists::new(vec![(
        ListKind::Networks,
        "odd",
        GeoEntries::networks(vec![network("192.0.2.1", 32), network("192.0.2.2", 31)]),
    )]);
    let odd = overlaps(
        &rules(&json!({
            "RouteOrder": "block-direct-proxy",
            "BlockIp": ["geoip:odd"],
            "DirectIp": ["192.0.2.0/24"],
        })),
        &list,
    )
    .unwrap();
    assert_eq!(
        items(&odd[&hit(Direct, "192.0.2.0/24")]),
        ["192.0.2.1–192.0.2.3"]
    );
}

#[test]
fn overlaps_of_two_ten_thousand_rule_groups_are_fast() {
    // Two lanes of unrelated and overlapping exact rules: 5,000 sites and 5,000 networks each.
    let mut groups = Vec::new();
    for (action, shift) in [(Direct, 0u32), (Proxy, 2_500)] {
        let mut sites = Vec::new();
        let mut ips = Vec::new();
        for i in 0..5_000u32 {
            let n = i + shift;
            sites.push(if n % 2 == 0 {
                format!("domain:site{n}.example")
            } else {
                format!("full:www.site{n}.example")
            });
            ips.push(format!(
                "{}.{}.{}.0/24",
                10 + (n >> 16),
                (n >> 8) & 0xff,
                n & 0xff
            ));
        }
        groups.push(RuleGroup { action, sites, ips });
    }
    let rules = RoutingRules {
        groups,
        ..RoutingRules::empty()
    };
    let lists = Lists::new(Vec::new());
    let started = WorkClock::start();
    let found = find_overlaps(&rules, &|kind, code| lists.get(kind, code)).unwrap();
    let elapsed = started.elapsed();
    println!("overlaps of 2x10,000 rules: {elapsed:?}");
    // The second half of each kind in Proxy is taken: 2,500 sites and 2,500 networks.
    assert_eq!(found.len(), 5_000);
    assert!(
        found
            .iter()
            .all(|(key, overlap)| key.action == Proxy && overlap.never())
    );
    // Generous for an unoptimized build on a loaded machine; the release figure is reported.
    assert!(elapsed.as_secs_f64() < 5.0, "{elapsed:?}");
}

#[test]
fn is_inverted_rule_reads_each_negation() {
    assert!(is_inverted_rule("!geoip:ru"));
    assert!(is_inverted_rule("geoip:!ru"));
    assert!(!is_inverted_rule("!geoip:!ru"));
    assert!(is_inverted_rule("ext:custom.dat:!ru"));
    assert!(!is_inverted_rule("!!192.0.2.0/24"));
    assert!(!is_inverted_rule("geoip:ru"));
    // A file name that changes length in lower case still leaves the code where it was.
    assert!(is_inverted_rule("ext:İİ.dat:!ru"));
}

// routing_overview_test.dart and routing_rules_editor_test.dart

/// Read lists of the sizes [counts] gives ("geoip:direct": 36529), with [examples].
fn sized(counts: &[(&str, usize)], examples: &[(&str, &[&str])]) -> (GeoIndex, GeoIndex) {
    let of = |prefix: &str| {
        counts
            .iter()
            .filter_map(|(key, count)| {
                let code = key.strip_prefix(prefix)?;
                Some(GeoListInfo {
                    code: code.to_owned(),
                    count: *count,
                    examples: examples
                        .iter()
                        .find(|(rule, _)| rule == key)
                        .map(|(_, examples)| examples.iter().map(|e| (*e).to_owned()).collect())
                        .unwrap_or_default(),
                    offset: 0,
                    length: 0,
                })
            })
            .collect()
    };
    (
        GeoIndex::new("geosite.dat", ListKind::Sites, of("geosite:")),
        GeoIndex::new("geoip.dat", ListKind::Networks, of("geoip:")),
    )
}

/// geoip:direct holds Yandex's 77.88.0.0/18; geosite:youtube holds youtube.com and youtube.ru;
/// every other list of the index is empty.
fn overview_lists(counts: &[(&str, usize)]) -> ProfileLists<'static> {
    let (sites, networks) = sized(counts, &[]);
    let codes: Vec<(ListKind, String)> = sites
        .lists()
        .map(|(code, _)| (ListKind::Sites, code.to_owned()))
        .chain(
            networks
                .lists()
                .map(|(code, _)| (ListKind::Networks, code.to_owned())),
        )
        .collect();
    let entries = codes
        .iter()
        .map(|(kind, code)| {
            let list = match (kind, code.as_str()) {
                (ListKind::Sites, "youtube") => domains(&["youtube.com", "youtube.ru"]),
                (ListKind::Networks, "direct") => {
                    GeoEntries::networks(vec![network("77.88.0.0", 18)])
                }
                _ => GeoEntries::empty(),
            };
            (*kind, code.as_str(), list)
        })
        .collect();
    ProfileLists::memory(Some(sites), Some(networks), entries)
}

// The profile a user sent: roscomvpn lists, block first, the rest to the VPN.
fn roscom() -> Value {
    json!({
        "Name": "roscomVPN + NL",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "BlockSites": ["geosite:win-spy", "geosite:torrent", "geosite:category-ads"],
        "BlockIp": [],
        "DirectSites": [
            "lkfl2.nalog.ru",
            "lknpd.nalog.ru",
            "domain:ru",
            "geosite:category-ru",
            "geosite:whitelist",
            "geosite:private",
        ],
        "DirectIp": ["203.0.113.7", "geoip:private", "geoip:direct"],
        "ProxySites": [
            "geosite:youtube",
            "geosite:telegram",
            "tiktok.com",
            "tiktokv.com",
            "tiktokcdn.com",
            "musical.ly",
        ],
        "ProxyIp": [],
        "DnsHosts": {"lkfl2.nalog.ru": "198.51.100.5"},
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://8.8.8.8/dns-query",
        "RemoteDNSIP": "8.8.8.8",
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://77.88.8.8/dns-query",
        "DomesticDNSIP": "77.88.8.8",
        "FakeDNS": "true",
        "DomainStrategy": "AsIs",
        "Geositeurl": "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geosite/release/geosite.dat",
        "Geoipurl": "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geoip/release/geoip.dat",
    })
}

// The lists of the profile, read: what a check and the overlaps look in.
const ROSCOM_LISTS: [(&str, usize); 10] = [
    ("geosite:youtube", 177),
    ("geosite:telegram", 26),
    ("geosite:whitelist", 465),
    ("geosite:category-ru", 60),
    ("geosite:private", 130),
    ("geosite:win-spy", 323),
    ("geosite:torrent", 418),
    ("geosite:category-ads", 2),
    ("geoip:private", 27),
    ("geoip:direct", 36529),
];

fn list(label: &str) -> RuleLabel {
    RuleLabel::List(label.to_owned())
}

#[test]
fn rule_groups_run_in_the_profile_order_each_list_by_name() {
    let lists = overview_lists(&[("geosite:whitelist", 465), ("geoip:direct", 36529)]);
    let shown = overview(&rules(&roscom()), &lists, true);
    let actions: Vec<RuleAction> = shown.groups.iter().map(|group| group.action).collect();
    assert_eq!(actions, [Block, Direct, Proxy]);
    let labels = |index: usize| -> Vec<(RuleLabel, Option<usize>)> {
        shown.groups[index]
            .rules
            .iter()
            .map(|rule| {
                (
                    rule.label.clone(),
                    rule.list.as_ref().and_then(|list| list.count),
                )
            })
            .collect()
    };
    // A list shows its own name, what it holds and its size when known; only the rule's form,
    // the local network and service names are worded.
    assert_eq!(
        labels(0),
        [
            (list("win-spy"), None),
            (list("torrent"), None),
            (list("category-ads"), None),
        ]
    );
    assert_eq!(
        labels(1),
        [
            (RuleLabel::Raw("lkfl2.nalog.ru".to_owned()), None),
            (RuleLabel::Raw("lknpd.nalog.ru".to_owned()), None),
            (RuleLabel::Tld("ru".to_owned()), None),
            (list("category-ru"), None),
            (list("whitelist"), Some(465)),
            (RuleLabel::Private("private".to_owned()), None),
            (RuleLabel::Raw("203.0.113.7".to_owned()), None),
            (RuleLabel::Private("private".to_owned()), None),
            (list("direct"), Some(36529)),
        ]
    );
    assert_eq!(
        labels(2)[..2],
        [
            (RuleLabel::Brand("YouTube".to_owned()), None),
            (RuleLabel::Brand("Telegram".to_owned()), None),
        ]
    );
    let direct = &shown.groups[1].rules;
    assert_eq!(direct[5].list.as_ref().unwrap().kind, ListKind::Sites);
    assert_eq!(direct[7].list.as_ref().unwrap().kind, ListKind::Networks);
    // Unmatched traffic goes to the server.
    assert!(shown.proxy_fallback);
    // Network lists here match only connections made to an address.
    assert_eq!(shown.network_note, Some(DomainStrategy::AsIs));
    // The profile's DNS, in the order it is asked, and where each resolver's lookups go under
    // the rules: 8.8.8.8 is in no list, 77.88.8.8 is in geoip:direct.
    let dns = &shown.dns;
    assert_eq!(dns.resolvers[0].host, "8.8.8.8");
    assert_eq!(
        (dns.resolvers[0].route, dns.resolvers[0].forced),
        (Some(Proxy), false)
    );
    assert_eq!(dns.resolvers[1].host, "77.88.8.8");
    assert_eq!(
        (dns.resolvers[1].route, dns.resolvers[1].forced),
        (Some(Direct), false)
    );
    assert_eq!(dns.resolvers[0].answers, ResolverAnswers::All);
    assert_eq!(dns.resolvers[1].answers, ResolverAnswers::All);
    assert_eq!(dns.system, None);
    assert_eq!(dns.hosts.len(), 1);
    assert_eq!(
        (dns.hosts[0].name.as_str(), dns.hosts[0].address.as_str()),
        ("lkfl2.nalog.ru", "198.51.100.5")
    );
    assert!(dns.fake_dns);
}

#[test]
fn the_dns_card_says_where_each_resolvers_lookups_go() {
    let lists = overview_lists(&[("geoip:direct", 1)]);
    let show = |dns: Value, udp: bool| {
        let profile = with(
            &json!({"DirectIp": ["geoip:direct"], "GlobalProxy": "false"}),
            dns,
        );
        overview(&rules(&profile), &lists, udp)
    };
    let routes =
        |shown: &crate::routing_explain::OverviewResponse| -> Vec<(Option<RuleAction>, bool)> {
            shown
                .dns
                .resolvers
                .iter()
                .map(|resolver| (resolver.route, resolver.forced))
                .collect()
        };
    // A first resolver over UDP always takes the server; the second follows the rules, and
    // here no rule takes 8.8.4.4 and the rest goes direct.
    let shown = show(
        json!({
            "RemoteDNSType": "DoU",
            "RemoteDNSIP": "1.1.1.1",
            "DomesticDNSType": "DoU",
            "DomesticDNSIP": "8.8.4.4",
        }),
        true,
    );
    assert_eq!(shown.dns.resolvers[0].host, "1.1.1.1");
    assert_eq!(format!("{:?}", shown.dns.resolvers[0].kind), "DoU");
    assert_eq!(routes(&shown), [(Some(Proxy), true), (Some(Direct), false)]);
    // An HTTP server carries no UDP: the first follows the rules too. The crate fills the
    // missing second resolver with Happ's default, dns.google over DoH, which the server takes.
    let shown = show(
        json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1"}),
        false,
    );
    assert_eq!(routes(&shown), [(Some(Direct), false), (Some(Proxy), true)]);
    assert_eq!(shown.dns.resolvers[1].host, "dns.google");
    // A resolver named by its host is reached through the server.
    let shown = show(
        json!({
            "RemoteDNSType": "DoH",
            "RemoteDNSDomain": "https://dns.google/dns-query",
            "DomesticDNSType": "DoH",
            "DomesticDNSDomain": "https://77.88.8.8/dns-query",
            "DomesticDNSDomains": ["domain:ru"],
            "FakeDNS": "false",
        }),
        true,
    );
    assert_eq!(shown.dns.resolvers[0].host, "dns.google");
    assert_eq!(routes(&shown), [(Some(Proxy), true), (Some(Direct), false)]);
    // The second answers its own names instead of standing in for the first.
    let second = &shown.dns.resolvers[1];
    assert_eq!(second.answers, ResolverAnswers::Sites);
    assert_eq!(second.sites[0].label, RuleLabel::Tld("ru".to_owned()));
    // A site list set but empty leaves the second no site at all.
    let shown = show(
        json!({
            "RemoteDNSType": "DoU",
            "RemoteDNSIP": "1.1.1.1",
            "DomesticDNSType": "DoU",
            "DomesticDNSIP": "77.88.8.8",
            "DomesticDNSDomains": [],
        }),
        true,
    );
    assert_eq!(shown.dns.resolvers[1].answers, ResolverAnswers::None);
    assert!(!shown.dns.fake_dns);
    // Without network rules, how names meet them is not said.
    assert_eq!(shown.network_note, Some(DomainStrategy::IPIfNonMatch));
    let shown = show(json!({"DirectIp": [], "DirectSites": ["domain:ru"]}), true);
    assert_eq!(shown.network_note, None);
}

#[test]
fn a_dns_list_or_an_unread_list_leaves_the_route_untold_or_gives_sites() {
    // A downloaded DNS list gives the second resolver its sites.
    let profile = with(
        &editor_profile(),
        json!({"ManagedSources": [{
            "id": "dns",
            "url": "https://lists.example/dns.txt",
            "destination": "dns",
            "matchMode": "subdomains",
        }]}),
    );
    let shown = overview(&rules(&profile), &editor_lists(), true);
    let second = &shown.dns.resolvers[1];
    assert_eq!(second.answers, ResolverAnswers::Sites);
    assert_eq!(second.lists, ["https://lists.example/dns.txt"]);
    assert!(shown.managed.is_empty());
    // A resolver whose address an unread list may hold has no route yet.
    let unread = ProfileLists::memory(None, None, Vec::new());
    let shown = overview(&rules(&editor_profile()), &unread, true);
    assert_eq!(
        (shown.dns.resolvers[1].route, shown.dns.resolvers[1].forced),
        (None, false)
    );
    assert!(shown.overlaps.is_none());
}

#[test]
fn country_codes_name_their_country_other_lists_their_code() {
    let other = json!({
        "DirectSites": ["geosite:twitch", "geosite:my-list"],
        "DirectIp": ["geoip:ng", "geoip:RU", "geoip:direct", "geoip:zz"],
        "GlobalProxy": "false",
    });
    let shown = overview(&rules(&other), &overview_lists(&[]), true);
    let labels: Vec<RuleLabel> = shown.groups[0]
        .rules
        .iter()
        .map(|rule| rule.label.clone())
        .collect();
    assert_eq!(
        labels,
        [
            RuleLabel::Brand("Twitch".to_owned()),
            list("my-list"),
            RuleLabel::Country("NG".to_owned()),
            RuleLabel::Country("RU".to_owned()),
            list("direct"),
            // Two letters that are no country stay as written.
            list("zz"),
        ]
    );
    // Without GlobalProxy unmatched traffic connects directly.
    assert!(!shown.proxy_fallback);
}

#[test]
fn rule_labels_follow_the_rules_form() {
    assert_eq!(rule_label("domain:ru"), RuleLabel::Tld("ru".to_owned()));
    assert_eq!(
        rule_label("domain:example.com"),
        RuleLabel::Site("example.com".to_owned())
    );
    assert_eq!(
        rule_label("full:www.example.com"),
        RuleLabel::Site("www.example.com".to_owned())
    );
    assert_eq!(
        rule_label("geosite:google@cn"),
        RuleLabel::List("google@cn".to_owned())
    );
    assert_eq!(
        rule_label("keyword:ads"),
        RuleLabel::Raw("keyword:ads".to_owned())
    );
    assert_eq!(
        rule_label("GEOSITE:youtube"),
        RuleLabel::Raw("GEOSITE:youtube".to_owned())
    );
    assert_eq!(rule_label("!geoip:ru"), RuleLabel::Country("RU".to_owned()));
    assert_eq!(rule_label("geoip:!ru"), RuleLabel::Country("RU".to_owned()));
    assert_eq!(
        rule_label("!geoip:!ru"),
        RuleLabel::Country("RU".to_owned())
    );
    assert_eq!(
        rule_label("geoip:!private"),
        RuleLabel::Private("private".to_owned())
    );
    assert_eq!(
        rule_label("!geoip:cloudflare"),
        RuleLabel::Brand("Cloudflare".to_owned())
    );
    assert_eq!(
        rule_label("geoip:!custom"),
        RuleLabel::List("custom".to_owned())
    );
    assert_eq!(
        rule_label("!geosite:youtube"),
        RuleLabel::Raw("!geosite:youtube".to_owned())
    );
    assert_eq!(rule_label("geoip:!"), RuleLabel::Raw("geoip:!".to_owned()));
}

#[test]
fn negated_geosite_and_scoped_ipv6_are_rejected_as_invalid_network_rules() {
    let lists = overview_lists(&[("geosite:youtube", 5)]);
    assert_eq!(
        describe_rule("!geosite:youtube", &lists),
        RuleMeaning::NotNetwork {
            network: "geosite:youtube".to_owned(),
            valid: false,
        }
    );
    assert_eq!(
        describe_rule("fe80::1%1", &lists),
        RuleMeaning::Address {
            address: "fe80::1%1".to_owned(),
            valid: false,
        }
    );
    assert_eq!(
        describe_rule("fe80::1%en0/64", &lists),
        RuleMeaning::Network {
            network: "fe80::1%en0/64".to_owned(),
            valid: false,
        }
    );
    assert!(!crate::routing_explain::is_network_rule("fe80::1%"));
}

#[test]
fn ip_shaped_text_in_site_rules_is_marked_plain_only_in_site_field() {
    let profile = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "DirectSites": ["192.0.2.1", "domain:example.com", "DOMAIN:example.com"],
        "ProxyIp": ["192.0.2.1"],
    }));
    let shown = overview(
        &profile,
        &ProfileLists::memory(None, None, Vec::new()),
        true,
    );
    assert_eq!(
        shown.groups[0]
            .rules
            .iter()
            .map(|r| (r.text.as_str(), r.field, r.plain))
            .collect::<Vec<_>>(),
        [
            ("192.0.2.1", RuleField::Sites, true),
            ("domain:example.com", RuleField::Sites, false),
            ("DOMAIN:example.com", RuleField::Sites, true),
        ]
    );
    assert_eq!(
        shown.groups[1]
            .rules
            .iter()
            .map(|r| (r.text.as_str(), r.field, r.plain))
            .collect::<Vec<_>>(),
        [("192.0.2.1", RuleField::Ips, false)]
    );
}

#[test]
fn excluded_ipv4_with_ascii_or_idna_full_stop_is_outside_vpn() {
    let handle = Handle::new();
    let profile = json!({"GlobalProxy": "true"}).to_string();
    let routes = json!({"included": ["0.0.0.0/0", "::/0"], "excluded": ["192.0.2.0/24"]});
    let mut baseline = None;
    for stop in ['.', '。', '．', '｡'] {
        let (status, response) = handle.call(
            "routingCheck",
            json!({
                "profile": profile,
                "target": format!("192.0.2.1{stop}"),
                "routes": routes,
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{response}");
        assert_eq!(response["target"], json!({"address": "192.0.2.1"}));
        assert_eq!(response["outsideVpn"], true);
        assert_eq!(response["action"], Value::Null);
        assert_eq!(response["uncertain"], false);
        if let Some(expected) = &baseline {
            assert_eq!(&response, expected);
        } else {
            baseline = Some(response);
        }
    }
}

#[test]
fn a_profile_without_a_route_order_runs_block_proxy_direct() {
    let rules = rules(&json!({
        "DirectSites": ["domain:ru"],
        "ProxySites": ["geosite:youtube"],
        "BlockSites": ["geosite:category-ads"],
    }));
    let actions: Vec<RuleAction> = rules.groups.iter().map(|group| group.action).collect();
    assert_eq!(actions, [Block, Proxy, Direct]);
    assert!(rules.proxy_fallback);
    assert!(RoutingRules::parse("not json").is_err());
}

#[test]
fn a_list_whose_sites_a_group_above_takes_is_marked() {
    let lists = overview_lists(&ROSCOM_LISTS);
    let shown = overview(&rules(&roscom()), &lists, true);
    // Direct is checked before Proxy: All .ru sites takes youtube.ru.
    let found = shown.overlaps.unwrap();
    assert_eq!(found.len(), 1);
    let youtube = &found[0];
    assert_eq!(
        (youtube.action, youtube.rule.as_str()),
        (Proxy, "geosite:youtube")
    );
    assert_eq!(youtube.taken, 1);
    assert_eq!(youtube.examples.len(), 1);
    assert_eq!(
        (
            youtube.examples[0].item.as_str(),
            youtube.examples[0].action,
            youtube.examples[0].rule.as_str()
        ),
        ("youtube.ru", Direct, "domain:ru")
    );
}

fn routes(excluded: &[&str]) -> NetworkRoutes {
    NetworkRoutes {
        included: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
        excluded: excluded.iter().map(|route| (*route).to_owned()).collect(),
        include_all: false,
    }
}

#[test]
fn a_checked_site_or_address_stops_where_the_rules_or_the_routes_say() {
    let lists = overview_lists(&ROSCOM_LISTS);
    let rules = rules(&roscom());
    let shown = check(&rules, &lists, "youtube.ru", None);
    assert_eq!(shown.hit, Some(hit(Direct, "domain:ru")));
    assert_eq!(shown.also_match, [hit(Proxy, "geosite:youtube")]);
    // A name no rule takes goes where everything else goes.
    let shown = check(&rules, &lists, "example.org", None);
    assert_eq!((shown.hit, shown.action), (None, Some(Proxy)));
    // A checked single site is taken by its own rule.
    assert_eq!(
        check(&rules, &lists, "musical.ly", None).hit,
        Some(hit(Proxy, "musical.ly"))
    );
    // An address the network routes leave out stops before the rules.
    let routes = routes(&["192.168.0.0/16"]);
    let shown = check(&rules, &lists, "192.168.1.10", Some(&routes));
    assert!(shown.outside_vpn);
    assert_eq!((shown.action, shown.hit), (None, None));
    // The same address written as IPv4-mapped IPv6 travels as IPv4.
    assert!(check(&rules, &lists, "[::ffff:192.168.1.10]", Some(&routes)).outside_vpn);
    // An address inside the VPN goes on to the rules: geoip:direct has it.
    let shown = check(&rules, &lists, "77.88.8.8", Some(&routes));
    assert!(!shown.outside_vpn);
    assert_eq!(shown.hit, Some(hit(Direct, "geoip:direct")));
    // Text that names no site or address says so.
    let shown = check(&rules, &lists, "bad site.com", Some(&routes));
    assert_eq!((shown.target, shown.action), (None, None));
    // Only some networks go into the VPN: others stay outside, unless every address goes in.
    let some = NetworkRoutes {
        included: vec!["10.0.0.0/8".to_owned()],
        excluded: Vec::new(),
        include_all: false,
    };
    assert!(check(&rules, &lists, "8.8.8.8", Some(&some)).outside_vpn);
    assert!(!check(&rules, &lists, "10.1.2.3", Some(&some)).outside_vpn);
    let all = NetworkRoutes {
        include_all: true,
        ..some
    };
    assert!(!check(&rules, &lists, "8.8.8.8", Some(&all)).outside_vpn);
    // Names are not held against the routes.
    assert!(!check(&rules, &lists, "example.org", Some(&routes)).outside_vpn);
    // Without a profile no rule takes it and it goes to the server.
    let none = check(&RoutingRules::empty(), &lists, "example.org", None);
    assert_eq!((none.hit, none.action), (None, Some(Proxy)));
}

fn editor_profile() -> Value {
    json!({
        "Name": "Fixture",
        "RemoteDNSType": "DoU",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "8.8.8.8",
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["geosite:win-spy"],
        "DirectSites": ["domain:ru", "lkfl2.nalog.ru", "geosite:whitelist"],
        "DirectIp": ["geoip:direct"],
        "ProxySites": ["geosite:youtube"],
    })
}

/// Lists as the editor's profile files would hold them.
fn editor_lists() -> ProfileLists<'static> {
    let info = |code: &str, count: usize, examples: &[&str]| GeoListInfo {
        code: code.to_owned(),
        count,
        examples: examples.iter().map(|e| (*e).to_owned()).collect(),
        offset: 0,
        length: 0,
    };
    let sites = GeoIndex::new(
        "/sites.dat",
        ListKind::Sites,
        vec![
            info("WIN-SPY", 323, &["c.msn.com"]),
            info("WHITELIST", 465, &["1c.ru", "hh.ru"]),
            info("YOUTUBE", 177, &["yt.be", "youtu.be"]),
            info("TWITCH", 40, &["twitch.tv"]),
        ],
    );
    let networks = GeoIndex::new(
        "/networks.dat",
        ListKind::Networks,
        vec![info("DIRECT", 36529, &["2.26.8.0/24"])],
    );
    ProfileLists::memory(
        Some(sites),
        Some(networks),
        vec![
            (
                ListKind::Sites,
                "youtube",
                domains(&["youtube.com", "youtube.ru"]),
            ),
            (ListKind::Sites, "whitelist", domains(&["hh.ru"])),
            (ListKind::Sites, "win-spy", domains(&["msn.com"])),
            (ListKind::Sites, "twitch", domains(&["twitch.tv"])),
            (
                ListKind::Networks,
                "direct",
                GeoEntries::networks(vec![network("77.88.0.0", 18)]),
            ),
        ],
    )
}

#[test]
fn a_rule_says_what_it_matches() {
    let lists = editor_lists();
    assert_eq!(
        describe_rule("geosite:whitelist", &lists),
        RuleMeaning::List {
            kind: ListKind::Sites,
            code: "whitelist".to_owned(),
            inverted: false,
            state: ListState::Read,
            count: Some(465),
            examples: vec!["1c.ru".to_owned(), "hh.ru".to_owned()],
        }
    );
    // A name without a prefix is turned into the site and its subdomains.
    assert_eq!(
        describe_rule("lkfl2.nalog.ru", &lists),
        RuleMeaning::Plain {
            text: "lkfl2.nalog.ru".to_owned(),
            suggestion: Some("domain:lkfl2.nalog.ru".to_owned()),
        }
    );
    assert_eq!(
        describe_rule("geosite:nothing", &lists),
        RuleMeaning::List {
            kind: ListKind::Sites,
            code: "nothing".to_owned(),
            inverted: false,
            state: ListState::Missing,
            count: None,
            examples: Vec::new(),
        }
    );
}

#[test]
fn a_typed_rule_is_explained_then_added_where_it_belongs() {
    let lists = editor_lists();
    assert_eq!(
        describe_rule("tiktok.com", &lists),
        RuleMeaning::Plain {
            text: "tiktok.com".to_owned(),
            suggestion: Some("domain:tiktok.com".to_owned()),
        }
    );
    assert_eq!(
        describe_rule("domain:tiktok.com", &lists),
        RuleMeaning::Domain {
            domain: "tiktok.com".to_owned()
        }
    );
    // Addresses join the network rules; a wrong one is refused.
    assert_eq!(
        describe_rule("192.0.2.1/33", &lists),
        RuleMeaning::Network {
            network: "192.0.2.1/33".to_owned(),
            valid: false,
        }
    );
    assert_eq!(
        describe_rule("203.0.113.0/24", &lists),
        RuleMeaning::Network {
            network: "203.0.113.0/24".to_owned(),
            valid: true,
        }
    );
    assert_eq!(
        describe_rule("203.0.113.7", &lists),
        RuleMeaning::Address {
            address: "203.0.113.7".to_owned(),
            valid: true,
        }
    );
    assert_eq!(
        describe_rule("!203.0.113.0/24", &lists),
        RuleMeaning::NotNetwork {
            network: "203.0.113.0/24".to_owned(),
            valid: true,
        }
    );
    // A link becomes a downloaded list sending its sites to the group's way.
    assert_eq!(
        describe_rule("https://lists.example/games.txt", &lists),
        RuleMeaning::ManagedList {
            url: "https://lists.example/games.txt".to_owned(),
            match_mode: "subdomains".to_owned(),
        }
    );
    for (rule, meaning) in [
        (
            "domain:ru",
            RuleMeaning::Tld {
                tld: "ru".to_owned(),
            },
        ),
        (
            "domain:.рф",
            RuleMeaning::Tld {
                tld: "рф".to_owned(),
            },
        ),
        (
            "domain:.example.com",
            RuleMeaning::Domain {
                domain: "example.com".to_owned(),
            },
        ),
        (
            "full:example.com",
            RuleMeaning::Full {
                name: "example.com".to_owned(),
            },
        ),
        (
            "keyword:ads",
            RuleMeaning::Keyword {
                keyword: "ads".to_owned(),
            },
        ),
        (
            "regexp:^a$",
            RuleMeaning::Regexp {
                pattern: "^a$".to_owned(),
            },
        ),
        (
            "dotless:lan",
            RuleMeaning::Dotless {
                value: "lan".to_owned(),
            },
        ),
        (
            "ext:custom.dat:ru",
            RuleMeaning::ExtFile {
                file: "custom.dat".to_owned(),
                kind: ListKind::Sites,
            },
        ),
        (
            "!ext:custom.dat:ru",
            RuleMeaning::ExtFile {
                file: "custom.dat".to_owned(),
                kind: ListKind::Networks,
            },
        ),
        (
            "ext-ip:custom.dat:ru",
            RuleMeaning::ExtFile {
                file: "custom.dat".to_owned(),
                kind: ListKind::Networks,
            },
        ),
        // A list prefix without a code names no list: no suggestion either.
        (
            "geosite:",
            RuleMeaning::Plain {
                text: "geosite:".to_owned(),
                suggestion: None,
            },
        ),
    ] {
        assert_eq!(describe_rule(rule, &lists), meaning, "{rule}");
    }
}

#[test]
fn a_bang_before_a_list_code_inverts_it_as_one_before_the_rule_does() {
    let unread = ProfileLists::memory(None, None, Vec::new());
    // Every address outside this list.
    assert_eq!(
        describe_rule("geoip:!ru", &unread),
        RuleMeaning::List {
            kind: ListKind::Networks,
            code: "ru".to_owned(),
            inverted: true,
            state: ListState::Unread,
            count: None,
            examples: Vec::new(),
        }
    );
}

#[test]
fn lists_are_picked_from_the_profiles_files() {
    let picked = list_items(&editor_lists());
    let sites = picked.sites.unwrap();
    let rules: Vec<&str> = sites.iter().map(|item| item.rule.as_str()).collect();
    assert_eq!(
        rules,
        [
            "geosite:twitch",
            "geosite:whitelist",
            "geosite:win-spy",
            "geosite:youtube"
        ]
    );
    assert_eq!(sites[1].count, 465);
    assert_eq!(sites[0].label, RuleLabel::Brand("Twitch".to_owned()));
    let networks = picked.networks.unwrap();
    assert_eq!(networks[0].rule, "geoip:direct");
    let unread = list_items(&ProfileLists::memory(None, None, Vec::new()));
    assert_eq!((unread.sites, unread.networks), (None, None));
}

#[test]
fn the_check_follows_the_rules_as_edited() {
    let lists = editor_lists();
    let rules = rules(&editor_profile());
    let shown = check(&rules, &lists, "youtube.ru", None);
    assert_eq!(shown.hit, Some(hit(Direct, "domain:ru")));
    assert_eq!(shown.also_match, [hit(Proxy, "geosite:youtube")]);
    assert_eq!(
        check(&rules, &lists, "77.88.8.8", None).hit,
        Some(hit(Direct, "geoip:direct"))
    );
    let shown = check(&rules, &lists, "example.org", None);
    assert_eq!(shown.hit, None);
    assert_eq!(shown.note, Some(CheckNote::AddressNext));
    // Moved to Proxy, .ru sites no longer go direct.
    let moved = with(
        &editor_profile(),
        json!({
            "DirectSites": ["lkfl2.nalog.ru", "geosite:whitelist"],
            "ProxySites": ["geosite:youtube", "domain:ru"],
        }),
    );
    assert_eq!(
        check(&self::rules(&moved), &lists, "youtube.ru", None).hit,
        Some(hit(Proxy, "geosite:youtube"))
    );
}

#[test]
fn the_dns_tab_says_where_each_resolvers_lookups_go() {
    let lists = editor_lists();
    let profile = with(&editor_profile(), json!({"DomesticDNSIP": "77.88.8.8"}));
    let shown = overview(&rules(&profile), &lists, true);
    // The first, over UDP, takes the server; the second's address is in a Direct list.
    let routes: Vec<Option<RuleAction>> = shown
        .dns
        .resolvers
        .iter()
        .map(|resolver| resolver.route)
        .collect();
    assert_eq!(routes, [Some(Proxy), Some(Direct)]);
    assert_eq!(shown.dns.resolvers[1].answers, ResolverAnswers::All);
    // With no site yet, the core never asks it.
    let empty = with(&profile, json!({"DomesticDNSDomains": []}));
    assert_eq!(
        overview(&rules(&empty), &lists, true).dns.resolvers[1].answers,
        ResolverAnswers::None
    );
    let some = with(
        &profile,
        json!({"DomesticDNSDomains": ["domain:ru", "geosite:whitelist"]}),
    );
    let second = overview(&rules(&some), &lists, true).dns.resolvers[1].clone();
    assert_eq!(second.answers, ResolverAnswers::Sites);
    assert_eq!(second.sites[0].label, RuleLabel::Tld("ru".to_owned()));
    assert_eq!(second.sites[1].list.as_ref().unwrap().count, Some(465));
}

#[test]
fn a_rule_whose_sites_a_group_above_takes_is_marked_until_it_goes() {
    let lists = editor_lists();
    let found = overview(&rules(&editor_profile()), &lists, true)
        .overlaps
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rule, "geosite:youtube");
    assert_eq!(found[0].examples[0].item, "youtube.ru");
    assert_eq!(found[0].examples[0].rule, "domain:ru");
    // Without the rule above, nothing takes them first.
    let without = with(
        &editor_profile(),
        json!({"DirectSites": ["lkfl2.nalog.ru", "geosite:whitelist"]}),
    );
    assert_eq!(
        overview(&rules(&without), &lists, true).overlaps.unwrap(),
        []
    );
}

#[test]
fn prefixes_are_read_as_the_core_reads_them() {
    // Xray's rule parser and the compiler read rule prefixes in lower case only: an upper-case
    // one is part of a plain rule, which a name never holds.
    let lists = fixture_lists();
    let upper = rules(&json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["FULL:host.example", "DOMAIN:ru", "Domain:ru", "GEOSITE:youtube"],
        "DirectSites": ["full:host.example"],
    }));
    assert_eq!(
        run("host.example", &upper, &lists).hit,
        Some(hit(Direct, "full:host.example"))
    );
    assert_eq!(run("mail.ru", &upper, &lists).hit, None);
    assert_eq!(run("youtube.com", &upper, &lists).hit, None);
    assert!(run("youtube.com", &upper, &lists).unchecked.is_empty());
    assert_eq!(
        check_route("sub.full:host.example", &upper, &|kind, code| {
            lists.get(kind, code)
        }),
        None
    );
    assert!(is_plain_rule("FULL:host.example"));
    assert!(!is_plain_rule("full:host.example"));
    assert!(!is_plain_rule(" domain:example.com "));
}

// The JSON operations.

/// Each call on a handle of its own (dns_editor_tests and dns_lookups_tests call so too).
pub(crate) struct Handle;

impl Handle {
    pub(crate) fn new() -> Self {
        Self
    }

    pub(crate) fn call(&self, operation: &str, payload: Value) -> (ElarniStatus, Value) {
        ffi(operation, payload)
    }
}

/// Full geofiles on disk: geosite with youtube and google, geoip with ru and not-local.
fn geofiles(directory: &TempDir) -> Value {
    json!({
        "sites": directory.write("r1/geosite.original.dat", &sites_file()),
        "networks": directory.write("r1/geoip.original.dat", &networks_file()),
    })
}

fn ffi_profile() -> String {
    json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["geosite:google@cn"],
        "DirectSites": ["domain:ru"],
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube", "full:www.google.cn"],
        "ProxyIp": ["203.0.113.0/25"],
        "DnsHosts": {"Router.Lan": "192.168.1.1"},
        "ManagedSources": [{
            "id": "ads",
            "url": "https://lists.example/ads.txt",
            "destination": "block",
            "matchMode": "subdomains",
        }],
    })
    .to_string()
}

#[test]
fn ffi_routing_overview_reports_groups_dns_and_overlaps() {
    let directory = TempDir::new("ffi-overview");
    let handle = Handle::new();
    let (status, response) = handle.call(
        "routingOverview",
        json!({"profile": ffi_profile(), "files": geofiles(&directory)}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["schemaVersion"], 1);
    assert_eq!(response["groups"][0]["action"], "block");
    assert_eq!(
        response["groups"][0]["rules"][0],
        json!({
            "text": "geosite:google@cn",
            "field": "sites",
            "label": {"kind": "list", "value": "google@cn"},
            "list": {"kind": "sites", "code": "google", "count": 2},
            "inverted": false,
            "plain": false,
        })
    );
    assert_eq!(
        response["groups"][1]["rules"][1]["label"],
        json!({"kind": "country", "value": "RU"})
    );
    assert_eq!(response["groups"][1]["rules"][1]["field"], "ips");
    assert_eq!(
        response["managed"],
        json!([{"action": "block", "url": "https://lists.example/ads.txt"}])
    );
    assert_eq!(response["proxyFallback"], true);
    assert_eq!(response["domainStrategy"], "IPIfNonMatch");
    assert_eq!(response["networkNote"], "IPIfNonMatch");
    let dns = &response["dns"];
    assert_eq!(dns["resolvers"][0]["type"], "DoH");
    assert_eq!(dns["resolvers"][0]["host"], "cloudflare-dns.com");
    assert_eq!(dns["resolvers"][0]["route"], "proxy");
    assert_eq!(dns["resolvers"][0]["forced"], true);
    assert_eq!(dns["resolvers"][0]["answers"], "all");
    assert_eq!(dns["resolvers"][1]["answers"], "all");
    assert_eq!(dns["system"], Value::Null);
    assert_eq!(
        dns["hosts"],
        json!([{"name": "router.lan", "address": "192.168.1.1", "wildcard": false}])
    );
    assert_eq!(dns["fakeDns"], false);
    // youtube.ru goes Direct first; www.google.cn goes Block first; 203.0.113.0/25 is in
    // geoip:ru, which Direct checks first.
    let overlaps = response["overlaps"].as_array().unwrap();
    let rules: Vec<&str> = overlaps
        .iter()
        .map(|overlap| overlap["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["full:www.google.cn", "203.0.113.0/25"]);
    assert_eq!(
        overlaps[0],
        json!({
            "action": "proxy", "rule": "full:www.google.cn", "sites": true, "taken": 1,
            "whole": 1, "checked": 1, "complete": true, "never": true,
            "examples": [{"item": "www.google.cn", "action": "block", "rule": "geosite:google@cn"}],
        })
    );
    assert_eq!(overlaps[1]["never"], true);
    assert_eq!(overlaps[1]["examples"][0]["rule"], "geoip:ru");

    // Unread files are no error: sizes and overlaps are untold.
    let (status, response) = handle.call("routingOverview", json!({"profile": ffi_profile()}));
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response["groups"][0]["rules"][0]["list"]["count"],
        Value::Null
    );
    assert_eq!(response["overlaps"], Value::Null);
    let (status, response) = handle.call(
        "routingOverview",
        json!({"profile": ffi_profile(), "files": {"sites": "", "networks": "/nonexistent/geoip.dat"}}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");

    // A profile the decoder refuses is a parse error; a wrong payload an invalid argument.
    let (status, response) = handle.call(
        "routingOverview",
        json!({"profile": json!({"DirectIp": ["not an address"]}).to_string()}),
    );
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR);
    assert_eq!(response["code"], "invalidRouting");
    let (status, response) = handle.call("routingOverview", json!({"profiles": "{}"}));
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(response["code"], "invalidPayload");
}

#[test]
fn ffi_routing_check_says_where_a_target_goes() {
    let directory = TempDir::new("ffi-check");
    let handle = Handle::new();
    let files = geofiles(&directory);
    let (status, response) = handle.call(
        "routingCheck",
        json!({"profile": ffi_profile(), "files": files, "target": "https://WWW.YouTube.com/watch"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response,
        json!({
            "schemaVersion": 1,
            "target": {"name": "www.youtube.com"},
            "outsideVpn": false,
            "action": "proxy",
            "hit": {"action": "proxy", "rule": "geosite:youtube"},
            "alsoMatch": [],
            "unchecked": [],
            "note": null,
            "uncertain": false,
            "dns": {"fixed": null, "system": null, "fake": false, "resolvers": [0, 1], "uncertain": false},
        })
    );
    // Unread files leave list rules unchecked; a name no rule takes may be in a downloaded list.
    let (status, response) = handle.call(
        "routingCheck",
        json!({"profile": ffi_profile(), "target": "example.org"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response["unchecked"],
        json!([
            "geosite:google@cn",
            "geosite:youtube",
            "https://lists.example/ads.txt"
        ])
    );
    assert_eq!(response["note"], "addressNext");
    assert_eq!(response["uncertain"], true);
    // Only different-action earlier unread or IP rules make a check uncertain.
    let same_action_ip = json!({
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "IPIfNonMatch",
        "GlobalProxy": "true",
        "ProxyIp": ["192.0.2.0/24"],
        "ProxySites": ["geosite:unread"],
    })
    .to_string();
    let (status, response) = handle.call(
        "routingCheck",
        json!({"profile": same_action_ip, "target": "example.org"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["note"], "addressNext");
    assert_eq!(response["uncertain"], false);
    let diff_action_ip = json!({
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "IPIfNonMatch",
        "GlobalProxy": "true",
        "BlockIp": ["192.0.2.0/24"],
    })
    .to_string();
    let (status, response) = handle.call(
        "routingCheck",
        json!({"profile": diff_action_ip, "target": "example.org"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["note"], "addressNext");
    assert_eq!(response["uncertain"], true);
    let on_demand = json!({
        "RouteOrder": "direct-proxy-block",
        "DomainStrategy": "IPOnDemand",
        "DirectIp": ["192.0.2.0/24"],
        "ProxySites": ["domain:example.org"],
    })
    .to_string();
    let (status, response) = handle.call(
        "routingCheck",
        json!({"profile": on_demand, "target": "example.org"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["note"], "addressFirst");
    assert_eq!(response["uncertain"], true);
    // The network routes keep an excluded address out of the VPN.
    let (status, response) = handle.call(
        "routingCheck",
        json!({
            "profile": ffi_profile(), "files": files, "target": "192.168.1.10",
            "routes": {"included": ["0.0.0.0/0", "::/0"], "excluded": ["192.168.0.0/16"]},
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["target"], json!({"address": "192.168.1.10"}));
    assert_eq!(response["outsideVpn"], true);
    assert_eq!(response["action"], Value::Null);
    // No profile: everything else goes to the server; text that names nothing has no target.
    let (status, response) = handle.call(
        "routingCheck",
        json!({"profile": null, "target": "203.0.113.9"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["action"], "proxy");
    let (status, response) = handle.call("routingCheck", json!({"target": "bad site"}));
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["target"], Value::Null);
    let (status, _) = handle.call("routingCheck", json!({"profile": "{}"}));
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
}

#[test]
fn ffi_routing_lists_names_each_list_of_the_files() {
    let directory = TempDir::new("ffi-lists");
    let handle = Handle::new();
    let (status, response) = handle.call("routingLists", json!({"files": geofiles(&directory)}));
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response["sites"],
        json!([
            {"rule": "geosite:google", "code": "google", "label": {"kind": "brand", "value": "Google"},
             "count": 4, "attributes": ["ads", "cn"]},
            {"rule": "geosite:youtube", "code": "youtube", "label": {"kind": "brand", "value": "YouTube"},
             "count": 7, "attributes": []},
        ])
    );
    assert_eq!(response["networks"][0]["rule"], "geoip:not-local");
    assert_eq!(
        response["networks"][1]["label"],
        json!({"kind": "country", "value": "RU"})
    );
    let (status, response) = handle.call("routingLists", json!({}));
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response["sites"], Value::Null);
    assert_eq!(response["networks"], Value::Null);
}

#[test]
fn ffi_routing_entries_lists_a_rules_entries() {
    let directory = TempDir::new("ffi-entries");
    let handle = Handle::new();
    let files = geofiles(&directory);
    let (status, response) = handle.call(
        "routingEntries",
        json!({"files": files, "rule": "geosite:Google@CN", "limit": 10}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response,
        json!({
            "schemaVersion": 1, "kind": "sites", "code": "google", "inverted": false,
            "missing": false, "count": 2, "examples": ["google.cn", "gstatic.cn"],
        })
    );
    // Shortest first, as the file writes them; more than the four the index keeps.
    let (_, response) = handle.call(
        "routingEntries",
        json!({"files": files, "rule": "geosite:google", "limit": 10}),
    );
    assert_eq!(
        response["examples"],
        json!(["google.cn", "gstatic.cn", "Mail.Google.COM"])
    );
    let (_, response) = handle.call(
        "routingEntries",
        json!({"files": files, "rule": "geoip:!ru", "limit": 2}),
    );
    assert_eq!(response["inverted"], true);
    assert_eq!(response["count"], 4);
    assert_eq!(
        response["examples"],
        json!(["203.0.113.0/24", "198.51.96.0/20"])
    );
    let (_, response) = handle.call(
        "routingEntries",
        json!({"files": files, "rule": "geoip:zz"}),
    );
    assert_eq!(response["missing"], true);
    let (status, response) = handle.call("routingEntries", json!({"rule": "geosite:google"}));
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(response, json!({"schemaVersion": 1, "unread": true}));
    let (status, response) = handle.call("routingEntries", json!({"rule": "domain:ru"}));
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR);
    assert_eq!(response["code"], "notAListRule");
}

#[test]
fn ffi_routing_describe_explains_a_typed_rule() {
    let directory = TempDir::new("ffi-describe");
    let handle = Handle::new();
    let (status, response) = handle.call(
        "routingDescribe",
        json!({"rule": "geosite:youtube", "files": geofiles(&directory)}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    assert_eq!(
        response,
        json!({
            "schemaVersion": 1, "form": "list", "kind": "sites", "code": "youtube",
            "inverted": false, "state": "read", "count": 7,
            "examples": ["yt.be", "youtu.be", "ytimg.com", "youtube.com"],
        })
    );
    let (_, response) = handle.call("routingDescribe", json!({"rule": " tiktok.com "}));
    assert_eq!(
        response,
        json!({"schemaVersion": 1, "form": "plain", "text": "tiktok.com", "suggestion": "domain:tiktok.com"})
    );
    let (_, response) = handle.call("routingDescribe", json!({"rule": "geoip:ru"}));
    assert_eq!(response["state"], "unread");
    let (_, response) = handle.call(
        "routingDescribe",
        json!({"rule": "https://lists.example/a.txt"}),
    );
    assert_eq!(response["form"], "managedList");
    assert_eq!(response["matchMode"], "subdomains");
    let (_, response) = handle.call("routingDescribe", json!({"rule": "!10.0.0.0/8"}));
    assert_eq!(
        response,
        json!({"schemaVersion": 1, "form": "notNetwork", "network": "10.0.0.0/8", "valid": true})
    );
    let (status, _) = handle.call("routingDescribe", json!({"text": "x"}));
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
}

#[test]
fn ffi_files_with_lists_on_disk_keep_matching_their_entries() {
    // A read file's list a rule names, with attributes and a pattern entry, checked through it.
    let directory = TempDir::new("ffi-match");
    let handle = Handle::new();
    let files = json!({
        "sites": directory.write("sites.dat", &file(&[site("ADS", &[
            domain(SiteMatch::Regex, r"^ad\d+\.", &[]),
            domain(SiteMatch::Domain, "tracker.example", &["strict"]),
        ])])),
        "networks": directory.write("ips.dat", &file(&[ip("LAN", &[cidr("10.0.0.0", 8)], false)])),
    });
    let profile = json!({
        "BlockSites": ["geosite:ads@strict", "geosite:ads"],
        "DirectIp": ["geoip:lan"],
    })
    .to_string();
    let target = |target: &str| {
        handle
            .call(
                "routingCheck",
                json!({"profile": profile, "files": files, "target": target}),
            )
            .1
    };
    assert_eq!(
        target("x.tracker.example")["hit"]["rule"],
        "geosite:ads@strict"
    );
    assert_eq!(target("ad42.example")["hit"]["rule"], "geosite:ads");
    assert_eq!(target("10.2.3.4")["hit"]["rule"], "geoip:lan");
    assert_eq!(target("example.org")["hit"], Value::Null);
}

// Golden fixture for cross-platform DTO decoding and Dart widget fakes.

const EXPLAIN_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/routing_explain.json"
);

const EXPLAIN_SITES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/explain_geosite.dat"
);
const EXPLAIN_NETWORKS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/explain_geoip.dat"
);

const EXPLAIN_FIXTURE_ABOUT: &str = "Golden cases for routingOverview, routingCheck, routingLists, \
    routingEntries and routingDescribe. Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p \
    elarni-domain routing_explain_fixture. File placeholders @sites and @networks name \
    explain_geosite.dat and explain_geoip.dat.";

fn explain_fixture_sites_file() -> Vec<u8> {
    file(&[
        site(
            "YOUTUBE",
            &[
                domain(SiteMatch::Domain, "youtube.com", &[]),
                domain(SiteMatch::Domain, "youtube.ru", &[]),
                domain(SiteMatch::Full, "yt.be", &[]),
                domain(SiteMatch::Domain, "youtu.be", &[]),
                domain(SiteMatch::Domain, "ytimg.com", &[]),
            ],
        ),
        site(
            "GOOGLE",
            &[
                domain(SiteMatch::Domain, "google.cn", &["cn"]),
                domain(SiteMatch::Domain, "gstatic.cn", &["cn", "ads"]),
                domain(SiteMatch::Full, "Mail.Google.COM", &[]),
            ],
        ),
        site(
            "WHITELIST",
            &[
                domain(SiteMatch::Domain, "1c.ru", &[]),
                domain(SiteMatch::Domain, "hh.ru", &[]),
            ],
        ),
        site(
            "WIN-SPY",
            &[
                domain(SiteMatch::Domain, "c.msn.com", &[]),
                domain(SiteMatch::Domain, "telemetry.microsoft.com", &[]),
            ],
        ),
        site(
            "TORRENT",
            &[domain(SiteMatch::Domain, "rutracker.org", &[])],
        ),
        site(
            "CATEGORY-ADS",
            &[
                domain(SiteMatch::Domain, "ads.example", &[]),
                domain(SiteMatch::Substring, "adservice", &[]),
            ],
        ),
        site(
            "CATEGORY-RU",
            &[
                domain(SiteMatch::Domain, "yandex.ru", &[]),
                domain(SiteMatch::Domain, "vk.com", &[]),
            ],
        ),
        site(
            "PRIVATE",
            &[
                domain(SiteMatch::Domain, "localhost", &[]),
                domain(SiteMatch::Domain, "local", &[]),
            ],
        ),
        site(
            "TELEGRAM",
            &[
                domain(SiteMatch::Domain, "t.me", &[]),
                domain(SiteMatch::Domain, "telegram.org", &[]),
            ],
        ),
        site("TWITCH", &[domain(SiteMatch::Domain, "twitch.tv", &[])]),
        site(
            "VIDEO",
            &[
                domain(SiteMatch::Domain, "video.com", &[]),
                domain(SiteMatch::Domain, "video.ru", &[]),
                domain(SiteMatch::Full, "cdn.video.ru", &[]),
                domain(SiteMatch::Domain, "mail.org", &[]),
            ],
        ),
        site(
            "RUONLY",
            &[
                domain(SiteMatch::Domain, "shop.ru", &[]),
                domain(SiteMatch::Regex, r"^x\d+\.ru$", &[]),
            ],
        ),
    ])
}

fn explain_fixture_networks_file() -> Vec<u8> {
    file(&[
        ip(
            "DIRECT",
            &[cidr("77.88.0.0", 18), cidr("2.26.8.0", 24)],
            false,
        ),
        ip(
            "PRIVATE",
            &[
                cidr("10.0.0.0", 8),
                cidr("192.168.0.0", 16),
                cidr("fc00::", 7),
            ],
            false,
        ),
        ip("RU", &[cidr("77.88.0.0", 18)], false),
        ip(
            "CLOUDFLARE",
            &[cidr("1.1.1.0", 24), cidr("104.16.0.0", 13)],
            false,
        ),
    ])
}

fn explain_fixture_cases() -> Vec<(&'static str, &'static str, Value)> {
    let files = json!({"sites": "@sites", "networks": "@networks"});
    let roscom = roscom().to_string();
    let editor = editor_profile().to_string();
    let overlap = overlapping().to_string();
    let managed_dns = json!({
        "RouteOrder": "direct-proxy-block",
        "GlobalProxy": "false",
        "DirectSites": ["domain:ru", "full:example.com"],
        "ProxySites": ["geosite:google@cn"],
        "RemoteDNSType": "DoU",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://77.88.8.8/dns-query",
        "DomesticDNSIP": "77.88.8.8",
        "DomesticDNSDomains": ["domain:ru"],
        "ManagedSources": [
            {
                "id": "ads",
                "url": "https://lists.example/ads.txt",
                "destination": "block",
                "matchMode": "subdomains",
            },
            {
                "id": "dns",
                "url": "https://lists.example/dns.txt",
                "destination": "dns",
                "matchMode": "subdomains",
            },
        ],
    })
    .to_string();
    let empty_domestic_dns = with(&editor_profile(), json!({"DomesticDNSDomains": []})).to_string();
    let dns_lookups = with(
        &editor_profile(),
        json!({
            "DomesticDNSDomains": [],
            "DnsLookups": {
                "Version": 1,
                "Resolvers": [
                    {"Type": "DoH", "Url": "https://resolver.example/dns-query", "IP": "192.0.2.53"},
                    {"Type": "DoU", "IP": "198.51.100.53", "Domains": ["domain:corp.example"], "Lists": ["corp"]},
                    {"Type": "DoU", "IP": "203.0.113.53"},
                ],
                "SystemDomains": ["*.corp.lan", "nas.home.arpa"],
            },
            "DnsHosts": {
                "db.internal.lan": "192.0.2.10",
                "*.internal.lan": "192.0.2.11",
                "*.dev.internal.lan": "192.0.2.12",
            },
            "ManagedSources": [{
                "id": "corp",
                "url": "https://lists.example/corp.txt",
                "destination": "dns",
                "matchMode": "subdomains",
            }],
        }),
    )
    .to_string();
    let on_demand = json!({
        "RouteOrder": "direct-proxy-block",
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"],
        "DomainStrategy": "IPOnDemand",
    })
    .to_string();
    let managed_block = json!({
        "RouteOrder": "block-proxy-direct",
        "ManagedSources": [{
            "id": "block",
            "url": "https://lists.example/block.txt",
            "destination": "block",
            "matchMode": "subdomains",
        }],
        "ProxySites": ["geosite:youtube"],
    })
    .to_string();
    let vpn_routes = json!({
        "included": ["0.0.0.0/0", "::/0"],
        "excluded": ["192.168.0.0/16"],
    });
    vec![
        // routingOverview
        (
            "overview: roscom with lists",
            "routingOverview",
            json!({"profile": roscom, "files": files, "serverCarriesUdp": true}),
        ),
        (
            "overview: roscom without lists",
            "routingOverview",
            json!({"profile": roscom}),
        ),
        (
            "overview: editor profile",
            "routingOverview",
            json!({"profile": editor, "files": files, "serverCarriesUdp": true}),
        ),
        (
            "overview: overlap profile",
            "routingOverview",
            json!({"profile": overlap, "files": files}),
        ),
        (
            "overview: managed lists, custom domestic dns, no udp",
            "routingOverview",
            json!({"profile": managed_dns, "files": files, "serverCarriesUdp": false}),
        ),
        (
            "overview: empty domestic dns domains",
            "routingOverview",
            json!({"profile": empty_domestic_dns, "files": files}),
        ),
        (
            "overview: ordered dns lookups, system dns and wildcard hosts",
            "routingOverview",
            json!({"profile": dns_lookups, "files": files}),
        ),
        // routingCheck
        (
            "check: dns exact fixed address beats wildcards",
            "routingCheck",
            json!({"profile": dns_lookups, "files": files, "target": "db.internal.lan"}),
        ),
        (
            "check: dns longest wildcard answers",
            "routingCheck",
            json!({"profile": dns_lookups, "files": files, "target": "a.b.dev.internal.lan"}),
        ),
        (
            "check: dns system first, then the resolvers",
            "routingCheck",
            json!({"profile": dns_lookups, "files": files, "target": "git.corp.lan"}),
        ),
        (
            "check: dns scoped resolver answers its sites alone",
            "routingCheck",
            json!({"profile": dns_lookups, "files": files, "target": "mail.corp.example"}),
        ),
        (
            "check: roscom site hit with later match",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "youtube.ru"}),
        ),
        (
            "check: roscom pasted url hits site list",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "https://WWW.YouTube.com:8443/watch?v=1"}),
        ),
        (
            "check: roscom plain site rule",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "musical.ly"}),
        ),
        (
            "check: roscom unmatched site fallback",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "example.org"}),
        ),
        (
            "check: roscom address inside vpn hits network list",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "77.88.8.8", "routes": vpn_routes}),
        ),
        (
            "check: roscom excluded address is outside vpn",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "192.168.1.10", "routes": vpn_routes}),
        ),
        (
            "check: roscom ipv4-mapped address is outside vpn",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "[::ffff:192.168.1.10]", "routes": vpn_routes}),
        ),
        (
            "check: roscom invalid target",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "bad site.com", "routes": vpn_routes}),
        ),
        (
            "check: roscom unread lists leave check uncertain",
            "routingCheck",
            json!({"profile": roscom, "target": "youtube.ru"}),
        ),
        (
            "check: editor fallback notes addressNext",
            "routingCheck",
            json!({"profile": editor, "files": files, "target": "example.org"}),
        ),
        (
            "check: on-demand network rule notes addressFirst",
            "routingCheck",
            json!({"profile": on_demand, "files": files, "target": "youtube.com"}),
        ),
        (
            "check: managed list unchecked on fallback",
            "routingCheck",
            json!({"profile": managed_block, "files": files, "target": "example.org"}),
        ),
        (
            "check: no profile defaults to proxy",
            "routingCheck",
            json!({"profile": null, "target": "203.0.113.9"}),
        ),
        (
            "check: idna target normalizes trailing ideographic dot",
            "routingCheck",
            json!({"profile": roscom, "files": files, "target": "https://пример.рф。/path"}),
        ),
        // routingLists
        (
            "lists: read site and network files",
            "routingLists",
            json!({"files": files}),
        ),
        ("lists: unread files return null", "routingLists", json!({})),
        // routingDescribe
        (
            "describe: managed list url",
            "routingDescribe",
            json!({"rule": "https://lists.example/games.txt"}),
        ),
        (
            "describe: read site list",
            "routingDescribe",
            json!({"rule": "geosite:youtube", "files": files}),
        ),
        (
            "describe: read site list with attribute",
            "routingDescribe",
            json!({"rule": "geosite:google@cn", "files": files}),
        ),
        (
            "describe: missing site list",
            "routingDescribe",
            json!({"rule": "geosite:nothing", "files": files}),
        ),
        (
            "describe: inverted read network list",
            "routingDescribe",
            json!({"rule": "geoip:!ru", "files": files}),
        ),
        (
            "describe: unread network list",
            "routingDescribe",
            json!({"rule": "geoip:ru"}),
        ),
        (
            "describe: ext site file",
            "routingDescribe",
            json!({"rule": "ext:custom.dat:ru"}),
        ),
        (
            "describe: ext-ip network file",
            "routingDescribe",
            json!({"rule": "ext-ip:custom.dat:ru"}),
        ),
        (
            "describe: negated ext network file",
            "routingDescribe",
            json!({"rule": "!ext:custom.dat:ru"}),
        ),
        (
            "describe: negated network",
            "routingDescribe",
            json!({"rule": "!203.0.113.0/24"}),
        ),
        (
            "describe: valid network",
            "routingDescribe",
            json!({"rule": "203.0.113.0/24"}),
        ),
        (
            "describe: invalid network",
            "routingDescribe",
            json!({"rule": "192.0.2.1/33"}),
        ),
        (
            "describe: valid address",
            "routingDescribe",
            json!({"rule": "203.0.113.7"}),
        ),
        (
            "describe: regexp",
            "routingDescribe",
            json!({"rule": r"regexp:^cdn\d+\."}),
        ),
        (
            "describe: tld",
            "routingDescribe",
            json!({"rule": "domain:ru"}),
        ),
        (
            "describe: domain with leading dot",
            "routingDescribe",
            json!({"rule": "domain:.example.com"}),
        ),
        (
            "describe: full name",
            "routingDescribe",
            json!({"rule": "full:example.com"}),
        ),
        (
            "describe: keyword",
            "routingDescribe",
            json!({"rule": "keyword:ads"}),
        ),
        (
            "describe: dotless",
            "routingDescribe",
            json!({"rule": "dotless:lan"}),
        ),
        (
            "describe: plain rule with suggestion",
            "routingDescribe",
            json!({"rule": "lkfl2.nalog.ru"}),
        ),
        (
            "describe: bare prefix plain rule without suggestion",
            "routingDescribe",
            json!({"rule": "geosite:"}),
        ),
        (
            "describe: negated site list",
            "routingDescribe",
            json!({"rule": "!geosite:youtube", "files": files}),
        ),
        (
            "describe: scoped ipv6 address",
            "routingDescribe",
            json!({"rule": "fe80::1%1"}),
        ),
        // routingEntries
        (
            "entries: site list with limit",
            "routingEntries",
            json!({"files": files, "rule": "geosite:youtube", "limit": 4}),
        ),
        (
            "entries: site list filtered by attribute",
            "routingEntries",
            json!({"files": files, "rule": "geosite:google@cn", "limit": 10}),
        ),
        (
            "entries: inverted network list",
            "routingEntries",
            json!({"files": files, "rule": "geoip:!ru", "limit": 2}),
        ),
        (
            "entries: missing list",
            "routingEntries",
            json!({"files": files, "rule": "geoip:zz"}),
        ),
        (
            "entries: unread file",
            "routingEntries",
            json!({"rule": "geosite:youtube"}),
        ),
    ]
}

fn substitute_paths(value: &Value, sites: &str, networks: &str) -> Value {
    match value {
        Value::String(text) if text == "@sites" => Value::String(sites.to_owned()),
        Value::String(text) if text == "@networks" => Value::String(networks.to_owned()),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| substitute_paths(item, sites, networks))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), substitute_paths(item, sites, networks)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn explain_policy_fixture_cases() -> Vec<(&'static str, &'static str, Value)> {
    let files = json!({"sites": "@sites", "networks": "@networks"});
    let catalog = json!({
        "servers": [
            {"server": {"subscriptionId": "sub-1", "nodeId": "n-office"}, "label": "Office DE", "sourceLabel": "Corp", "carriesUdp": true},
            {"server": {"subscriptionId": "sub-1", "nodeId": "n-media-1"}, "label": "Media US", "sourceLabel": "Streaming", "carriesUdp": true},
            {"server": {"subscriptionId": "sub-2", "nodeId": "n-shared"}, "label": "Shared NL", "sourceLabel": "Backup", "carriesUdp": true},
        ],
        "groups": [
            {
                "id": "g-media",
                "name": "Media",
                "strategy": "url-test",
                "members": [
                    {"id": "m-media-1", "server": {"subscriptionId": "sub-1", "nodeId": "n-media-1"}},
                    {"id": "m-media-2", "server": {"subscriptionId": "sub-2", "nodeId": "n-shared"}},
                ],
            },
            {
                "id": "g-work",
                "name": "Work",
                "strategy": "select",
                "selectedMemberId": "m-work-1",
                "members": [
                    {"id": "m-work-1", "server": {"subscriptionId": "sub-2", "nodeId": "n-shared"}},
                    {"id": "m-work-2", "server": {"subscriptionId": "sub-1", "nodeId": "n-office"}},
                ],
            },
            {
                "id": "g-empty",
                "name": "Empty",
                "strategy": "select",
                "members": [],
                "blockedReason": "missing",
            },
        ],
    });
    let base_profile = json!({
        "Name": "Policy Golden",
        "GlobalProxy": "true",
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "IPIfNonMatch",
        "BlockSites": ["geosite:category-ads"],
        "DirectSites": ["domain:ru"],
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["domain:example.com"],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoH", "Url": "https://dns.example/dns-query", "IP": "192.0.2.53"},
                {"Type": "DoU", "IP": "198.51.100.53", "Domains": ["domain:ru"]},
            ],
            "SystemDomains": ["office.example.invalid", "*.corp.lan"],
        },
        "ManagedSources": [
            {"id": "list-media", "url": "https://lists.example/media.txt", "destination": "block", "matchMode": "subdomains"},
            {"id": "list-missing", "url": "https://lists.example/missing.txt", "destination": "block", "matchMode": "subdomains"},
        ],
    })
    .to_string();
    let policy = json!({
        "version": 1,
        "rules": [
            {"kind": "builtin", "action": "block"},
            {"kind": "custom", "id": "r-office", "domains": ["domain:office.example.invalid"], "ips": ["203.0.113.0/24"], "target": {"kind": "server", "server": {"subscriptionId": "sub-1", "nodeId": "n-office"}}},
            {"kind": "custom", "id": "r-conflict", "domains": ["domain:office.example.invalid"], "ips": [], "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "custom", "id": "r-dup", "domains": ["domain:office.example.invalid"], "ips": [], "target": {"kind": "server", "server": {"subscriptionId": "sub-1", "nodeId": "n-office"}}},
            {"kind": "builtin", "action": "direct"},
            {"kind": "custom", "id": "r-media", "domains": ["geosite:youtube"], "ips": [], "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "custom", "id": "r-work", "domains": ["full:shared.work.example"], "ips": [], "target": {"kind": "group", "groupId": "g-work"}},
            {"kind": "custom", "id": "r-blocked-grp", "domains": ["full:dead-group.example"], "ips": [], "target": {"kind": "group", "groupId": "g-empty"}},
            {"kind": "custom", "id": "r-unavail", "domains": ["full:removed.example"], "ips": [], "target": {"kind": "unavailable", "reason": "missing"}},
            {"kind": "managed", "sourceId": "list-media", "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "builtin", "action": "proxy"},
            {"kind": "managed", "sourceId": "list-missing", "target": {"kind": "direct"}},
        ],
    });
    let managed_lists = json!({
        "list-media": {"state": "ready", "domains": ["domain:stream.example"], "revision": "ml-rev-3"},
        "list-missing": {"state": "missing"},
    });
    let snapshot = json!({
        "version": 1,
        "revision": 42,
        "policySequence": 7,
        "routeGeneration": 11,
        "usingPreviousConfig": false,
        "groups": [
            {
                "groupId": "g-media",
                "generation": 4,
                "state": "ready",
                "activeMemberId": "m-media-2",
                "members": [
                    {"memberId": "m-media-1", "state": "available", "latencyMs": 95},
                    {"memberId": "m-media-2", "state": "active", "latencyMs": 32},
                ],
            },
            {
                "groupId": "g-work",
                "generation": 2,
                "state": "ready",
                "activeMemberId": "m-work-1",
                "members": [
                    {"memberId": "m-work-1", "state": "active"},
                    {"memberId": "m-work-2", "state": "available"},
                ],
            },
        ],
    });
    let default_proxy = json!({"kind": "providerProfile", "label": "Provider NL"});
    let vpn_routes = json!({"included": ["0.0.0.0/0", "::/0"], "excluded": ["192.168.0.0/16"]});

    vec![
        (
            "policy overview: ordered sequence, overlaps, assets, suppressed system dns",
            "routingOverview",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "runtimeSnapshot": snapshot,
                "draftRevision": "draft-42",
                "assetRevision": "assets-2026-12",
            }),
        ),
        (
            "policy check: identical text different target and duplicate same target",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "runtimeSnapshot": snapshot,
                "target": "office.example.invalid",
            }),
        ),
        (
            "policy check: group hit with live active member shared across two groups",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "runtimeSnapshot": snapshot,
                "target": "www.youtube.com",
            }),
        ),
        (
            "policy check: offline preview leaves automatic group actualChoice null",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "target": "www.youtube.com",
            }),
        ),
        (
            "policy check: shadowed geosite hit with alternate match",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "runtimeSnapshot": snapshot,
                "target": "youtube.ru",
            }),
        ),
        (
            "policy check: blocked empty group fails closed",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "runtimeSnapshot": snapshot,
                "target": "dead-group.example",
            }),
        ),
        (
            "policy check: missing managed list before fallback marks uncertain",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "defaultProxy": default_proxy,
                "runtimeSnapshot": snapshot,
                "target": "unmatched.example.org",
            }),
        ),
        (
            "policy check: traffic outside vpn capture skips rules",
            "routingCheck",
            json!({
                "policyVersion": 1,
                "profile": base_profile,
                "policy": policy,
                "catalog": catalog,
                "managedLists": managed_lists,
                "files": files,
                "routes": vpn_routes,
                "target": "192.168.1.10",
            }),
        ),
    ]
}

#[test]
fn routing_explain_fixture_matches_the_library() {
    let (sites, networks) = (EXPLAIN_SITES.to_owned(), EXPLAIN_NETWORKS.to_owned());
    for (path, bytes) in [
        (&sites, explain_fixture_sites_file()),
        (&networks, explain_fixture_networks_file()),
    ] {
        if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
            std::fs::write(path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(path).unwrap_or_default(),
            bytes,
            "stale {path}: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain routing_explain_fixture"
        );
    }
    let handle = Handle::new();

    let run_cases = |items: Vec<(&'static str, &'static str, Value)>| -> Vec<Value> {
        let mut seen_names = HashSet::new();
        let mut seen_requests = HashSet::new();
        let mut out = Vec::new();
        for (name, operation, payload) in items {
            assert!(seen_names.insert(name), "duplicate fixture case: {name}");
            let key = serde_json::to_string(&json!([operation, &payload])).unwrap();
            assert!(
                seen_requests.insert(key),
                "duplicate (operation, payload) in fixture: {name}"
            );
            let resolved = substitute_paths(&payload, &sites, &networks);
            let (status, response) = handle.call(operation, resolved);
            assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
            let serialized = response.to_string();
            assert!(
                !serialized.contains(&sites) && !serialized.contains(&networks),
                "{name}: temp geofile path leaked into response"
            );
            out.push(json!({
                "name": name,
                "operation": operation,
                "payload": payload,
                "response": response,
            }));
        }
        out
    };

    let expected_cases = run_cases(explain_fixture_cases());
    let expected_policy_cases = run_cases(explain_policy_fixture_cases());

    let expected_text = fixture_text(
        &[("about", json!(EXPLAIN_FIXTURE_ABOUT))],
        &[
            ("cases", &expected_cases),
            ("policyCases", &expected_policy_cases),
        ],
        1,
    );
    let replay = |case: &Value| {
        let operation = case["operation"].as_str().unwrap();
        handle.call(
            operation,
            substitute_paths(&case["payload"], &sites, &networks),
        )
    };
    assert_golden(
        EXPLAIN_FIXTURE,
        &expected_text,
        "routing_explain_fixture",
        replay,
    );
    // assert_golden compared these with the committed ones; it replays only "cases".
    for case in &expected_policy_cases {
        let (status, actual) = replay(case);
        assert_eq!(status, ELARNI_STATUS_OK, "{}: {actual}", case["name"]);
        assert_eq!(actual, case["response"], "{}", case["name"]);
    }
}

// --- PR 22: Policy-aware one explanation model tests ---

#[test]
fn ffi_policy_explain_version_negotiation_and_secret_rejection() {
    let handle = Handle::new();
    let base =
        json!({"RouteOrder": "block-proxy-direct", "DirectSites": ["domain:ru"]}).to_string();
    let policy = json!({
        "version": 1,
        "rules": [
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "proxy"},
            {"kind": "builtin", "action": "direct"},
        ],
    });

    // v1 calls keep exact v1 response without policyVersion.
    let (status, v1_ov) = handle.call("routingOverview", json!({"profile": base}));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(v1_ov["schemaVersion"], 1);
    assert!(v1_ov.get("policyVersion").is_none());

    let (status, v1_chk) = handle.call(
        "routingCheck",
        json!({"profile": base, "target": "mail.ru"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(v1_chk["schemaVersion"], 1);
    assert!(v1_chk.get("policyVersion").is_none());

    // Sending policy fields without policyVersion is explicitly rejected (never silently dropped).
    for op in ["routingOverview", "routingCheck"] {
        let mut payload = json!({"profile": base, "policy": policy});
        if op == "routingCheck" {
            payload["target"] = json!("mail.ru");
        }
        let (status, resp) = handle.call(op, payload);
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{op}: {resp}");
        assert_eq!(resp["code"], "policy_invalid");
    }

    // Unsupported policyVersion or nested versions return ELARNI_STATUS_UNSUPPORTED_VERSION.
    for bad in [
        json!({"policyVersion": 0, "profile": base, "target": "mail.ru"}),
        json!({"policyVersion": 2, "profile": base, "target": "mail.ru"}),
        json!({"policyVersion": 1, "profile": base, "policy": {"version": 2, "rules": []}, "target": "mail.ru"}),
        json!({"policyVersion": 1, "routesV2": {"version": 9, "rules": []}, "target": "mail.ru"}),
        json!({"policyVersion": 1, "profile": base, "runtimeSnapshot": {"version": 2}, "target": "mail.ru"}),
    ] {
        let (status, resp) = handle.call("routingCheck", bad);
        assert_eq!(status, ELARNI_STATUS_UNSUPPORTED_VERSION, "{resp}");
        assert_eq!(resp["policyVersionMin"], 1);
        assert_eq!(resp["policyVersionMax"], 1);
    }

    // Secret-bearing or unknown fields are rejected by closed DTOs.
    for secret_payload in [
        json!({"policyVersion": 1, "profile": base, "target": "mail.ru", "outbound": {"protocol": "vless"}}),
        json!({"policyVersion": 1, "profile": base, "target": "mail.ru", "credentials": "s3cr3t"}),
        json!({
            "policyVersion": 1,
            "profile": base,
            "target": "mail.ru",
            "catalog": {"servers": [{"server": {"subscriptionId": "s1", "nodeId": "n1"}, "label": "A", "password": "secret"}]},
        }),
    ] {
        let (status, resp) = handle.call("routingCheck", secret_payload);
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
        assert_eq!(resp["code"], "policy_invalid");
    }

    // Duplicate JSON keys and positional arrays are rejected on policy payloads.
    let (status, _) = ffi_json(
        r#"{"schemaVersion":1,"operation":"routingCheck","payload":{"policyVersion":1,"policyVersion":1,"target":"mail.ru"}}"#.as_bytes(),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    let (status, _) = ffi_json(
        r#"{"schemaVersion":1,"operation":"routingCheck","payload":[1,null,null,null,null,{},{},"mail.ru",null,null,true,false,null,null,null,null]}"#.as_bytes(),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);

    // Contradictory runtime snapshot (blocked with activeMemberId, or unknown member) is rejected.
    let cat = json!({
        "servers": [{"server": {"subscriptionId": "s1", "nodeId": "n1"}, "label": "A"}],
        "groups": [{
            "id": "g1", "name": "G1", "strategy": "select", "selectedMemberId": "m1",
            "members": [{"id": "m1", "server": {"subscriptionId": "s1", "nodeId": "n1"}}],
        }],
    });
    for bad_snap in [
        json!({"version": 1, "groups": [{"groupId": "g1", "generation": 1, "state": "blocked", "activeMemberId": "m1"}]}),
        json!({"version": 1, "groups": [{"groupId": "g1", "generation": 1, "state": "ready", "activeMemberId": "m-missing"}]}),
    ] {
        let (status, resp) = handle.call(
            "routingCheck",
            json!({"policyVersion": 1, "profile": base, "catalog": cat, "runtimeSnapshot": bad_snap, "target": "mail.ru"}),
        );
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    }

    // validationMode: userEdit rejects repair-only unavailable target; trustedRepair explains it.
    let repair_policy = json!({
        "version": 1,
        "rules": [
            {"kind": "custom", "id": "r-dead", "domains": ["full:dead.test"], "ips": [], "target": {"kind": "unavailable", "reason": "missing"}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "proxy"},
            {"kind": "builtin", "action": "direct"},
        ],
    });
    let (status, _) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": base, "policy": repair_policy, "validationMode": "userEdit"}),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    let (status, ok_resp) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": base, "policy": repair_policy}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ok_resp}");
    assert_eq!(ok_resp["schemaVersion"], 1);
    assert_eq!(ok_resp["policyVersion"], 1);
    assert_eq!(ok_resp["rules"][0]["target"]["kind"], "unavailable");
    assert_eq!(ok_resp["rules"][0]["target"]["blocked"], true);
}

#[test]
fn policy_explain_targets_groups_shared_member_and_runtime_snapshot() {
    let handle = Handle::new();
    let base = json!({"GlobalProxy": "true", "RouteOrder": "block-proxy-direct"}).to_string();
    let catalog = json!({
        "servers": [
            {"server": {"subscriptionId": "s1", "nodeId": "n1"}, "label": "Node 1", "sourceLabel": "Sub A"},
            {"server": {"subscriptionId": "s2", "nodeId": "n2"}, "label": "Shared Node", "sourceLabel": "Sub B"},
            {"server": {"subscriptionId": "s2", "nodeId": "n3"}, "label": "Node 3", "sourceLabel": "Sub B"},
        ],
        "groups": [
            {
                "id": "g-media", "name": "Media", "strategy": "url-test",
                "members": [
                    {"id": "m-a", "server": {"subscriptionId": "s1", "nodeId": "n1"}},
                    {"id": "m-b", "server": {"subscriptionId": "s2", "nodeId": "n2"}},
                ],
            },
            {
                "id": "g-work", "name": "Work", "strategy": "select", "selectedMemberId": "w-a",
                "members": [
                    {"id": "w-a", "server": {"subscriptionId": "s2", "nodeId": "n2"}},
                    {"id": "w-b", "server": {"subscriptionId": "s2", "nodeId": "n3"}},
                ],
            },
            {
                "id": "g-fallback", "name": "Failover", "strategy": "fallback",
                "members": [
                    {"id": "f-1", "server": {"subscriptionId": "s1", "nodeId": "n1"}},
                    {"id": "f-2", "server": {"subscriptionId": "s2", "nodeId": "n3"}},
                ],
            },
        ],
    });
    let policy = json!({
        "version": 1,
        "rules": [
            {"kind": "custom", "id": "r-media", "domains": ["domain:media.test"], "ips": [], "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "custom", "id": "r-work", "domains": ["domain:work.test", "domain:media.test"], "ips": [], "target": {"kind": "group", "groupId": "g-work"}},
            {"kind": "custom", "id": "r-fb", "domains": ["domain:fb.test"], "ips": [], "target": {"kind": "group", "groupId": "g-fallback"}},
            {"kind": "custom", "id": "r-fixed", "domains": ["domain:fixed.test"], "ips": [], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n1"}}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "proxy"},
            {"kind": "builtin", "action": "direct"},
        ],
    });

    // Offline preview: automatic groups report actualChoice = null, all members in possibleChoices;
    // select group reports intendedChoice = w-a, possibleChoices = [w-a] (no auto substitution).
    let (status, media_preview) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "defaultProxy": {"kind": "providerProfile", "label": "Provider"},
            "target": "media.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{media_preview}");
    assert_eq!(media_preview["runtime"], Value::Null);
    assert_eq!(media_preview["decision"]["target"]["state"], "inactive");
    assert!(media_preview["decision"].get("actualChoice").is_none());
    assert_eq!(
        media_preview["decision"]["possibleChoices"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // Identical domain across two DIFFERENT groups is flagged as identicalTextDifferentTarget.
    assert_eq!(media_preview["alsoMatch"][0]["ruleId"], "r-work");
    assert_eq!(
        media_preview["alsoMatch"][0]["kind"],
        "identicalTextDifferentTarget"
    );
    assert_eq!(media_preview["alsoMatch"][0]["identicalMatcher"], true);

    let (status, work_preview) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "target": "work.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{work_preview}");
    assert_eq!(
        work_preview["decision"]["intendedChoice"]["member"]["memberId"],
        "w-a"
    );
    assert_eq!(
        work_preview["decision"]["possibleChoices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Live snapshot: g-media and g-work BOTH share active server (s2, n2); g-fallback is blocked
    // (no available servers); fixed server s1/n1 is marked unresolved -> blocked!
    let snapshot = json!({
        "version": 1,
        "revision": 9,
        "policySequence": 3,
        "routeGeneration": 5,
        "usingPreviousConfig": true,
        "groups": [
            {
                "groupId": "g-media", "generation": 2, "state": "ready", "activeMemberId": "m-b",
                "members": [
                    {"memberId": "m-a", "state": "available", "latencyMs": 120},
                    {"memberId": "m-b", "state": "active", "latencyMs": 28},
                ],
            },
            {
                "groupId": "g-work", "generation": 1, "state": "ready", "activeMemberId": "w-a",
                "members": [
                    {"memberId": "w-a", "state": "active"},
                    {"memberId": "w-b", "state": "available"},
                ],
            },
            {
                "groupId": "g-fallback", "generation": 4, "state": "blocked",
                "members": [
                    {"memberId": "f-1", "state": "unavailable", "reason": "timeout"},
                    {"memberId": "f-2", "state": "unavailable", "reason": "timeout"},
                ],
            },
        ],
        "servers": [
            {"server": {"subscriptionId": "s1", "nodeId": "n1"}, "available": false, "reason": "unresolved"},
        ],
    });

    let (_, media_live) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": snapshot, "target": "media.test",
        }),
    );
    assert_eq!(media_live["decision"]["blocked"], false);
    assert_eq!(media_live["decision"]["actualChoice"]["groupId"], "g-media");
    assert_eq!(
        media_live["decision"]["actualChoice"]["member"]["memberId"],
        "m-b"
    );
    assert_eq!(
        media_live["decision"]["actualChoice"]["member"]["server"]["nodeId"],
        "n2"
    );

    let (_, work_live) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": snapshot, "target": "work.test",
        }),
    );
    assert_eq!(work_live["decision"]["actualChoice"]["groupId"], "g-work");
    assert_eq!(
        work_live["decision"]["actualChoice"]["member"]["memberId"],
        "w-a"
    );
    assert_eq!(
        work_live["decision"]["actualChoice"]["member"]["server"]["nodeId"],
        "n2"
    );

    // Exhausted fallback group blocks traffic and protected DNS instead of falling back to Proxy/Direct.
    let (_, fb_blocked) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": snapshot, "target": "fb.test",
        }),
    );
    assert_eq!(fb_blocked["decision"]["blocked"], true);
    assert_eq!(
        fb_blocked["decision"]["blockedReason"],
        "no_available_members"
    );
    assert_eq!(fb_blocked["decision"]["actualChoice"]["kind"], "blocked");
    assert_eq!(fb_blocked["decision"]["possibleChoices"], json!([]));
    assert_eq!(fb_blocked["dns"]["path"], "blocked");

    // Unresolved fixed server blocks traffic cleanly.
    let (_, fixed_blocked) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": snapshot, "target": "fixed.test",
        }),
    );
    assert_eq!(fixed_blocked["decision"]["blocked"], true);
    assert_eq!(fixed_blocked["decision"]["blockedReason"], "unresolved");

    // Fallback distinguishes provider routing from a fixed node.
    let (_, default_provider) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "defaultProxy": {"kind": "providerProfile", "label": "Provider"},
            "target": "other.example",
        }),
    );
    assert_eq!(default_provider["decision"]["origin"]["kind"], "fallback");
    assert_eq!(default_provider["decision"]["target"]["kind"], "proxy");
    assert_eq!(
        default_provider["decision"]["target"]["defaultProxyKind"],
        "providerProfile"
    );
}

#[test]
fn policy_explain_overlaps_managed_lists_idn_cidr_and_ondemand_uncertainty() {
    let handle = Handle::new();
    let dir = TempDir::new("policy-overlaps");
    let files = geofiles(&dir);
    let base = json!({
        "GlobalProxy": "true",
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "IPOnDemand",
        "DirectSites": ["domain:ru"],
        "DirectIp": ["10.0.0.0/8"],
        "ManagedSources": [
            {"id": "early-missing", "url": "https://lists.example/early.txt", "destination": "block", "matchMode": "subdomains"},
            {"id": "ready-empty", "url": "https://lists.example/empty.txt", "destination": "block", "matchMode": "subdomains"},
            {"id": "ready-pop", "url": "https://lists.example/pop.txt", "destination": "block", "matchMode": "subdomains"},
        ],
    })
    .to_string();
    let catalog = json!({
        "servers": [
            {"server": {"subscriptionId": "s1", "nodeId": "n1"}, "label": "A"},
            {"server": {"subscriptionId": "s1", "nodeId": "n2"}, "label": "B"},
        ],
    });
    let policy = json!({
        "version": 1,
        "rules": [
            {"kind": "custom", "id": "r-idn-a", "domains": ["full:Пример.рф", "keyword:ads"], "ips": ["192.0.2.9/24"], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n1"}}},
            {"kind": "custom", "id": "r-idn-b", "domains": ["full:xn--e1afmkfd.xn--p1ai", "keyword:ads"], "ips": ["192.0.2.0/24"], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n2"}}},
            {"kind": "custom", "id": "r-dup-a", "domains": ["full:xn--e1afmkfd.xn--p1ai"], "ips": ["192.0.2.0/24"], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n1"}}},
            {"kind": "managed", "sourceId": "ready-pop", "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n2"}}},
            {"kind": "managed", "sourceId": "ready-empty", "target": {"kind": "direct"}},
            {"kind": "builtin", "action": "direct"},
            {"kind": "managed", "sourceId": "early-missing", "target": {"kind": "block"}},
            {"kind": "custom", "id": "r-after-ip", "domains": ["full:ondemand.example"], "ips": ["10.1.0.0/16"], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n1"}}},
            {"kind": "custom", "id": "r-same-ip", "domains": [], "ips": ["10.2.0.0/16"], "target": {"kind": "direct"}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "proxy"},
        ],
    });
    let managed_lists = json!({
        "ready-pop": {"state": "ready", "domains": ["domain:pop.example"], "revision": "r1"},
        "ready-empty": {"state": "ready", "domains": [], "revision": "r2"},
        "early-missing": {"state": "missing"},
    });

    let (status, ov) = handle.call(
        "routingOverview",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "managedLists": managed_lists, "files": files,
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov}");
    assert_eq!(ov["overlapsComplete"], false); // early-missing is missing
    let overlaps = ov["overlaps"].as_array().unwrap();
    let find_ov = |rule_id: &str, norm: &str| {
        overlaps
            .iter()
            .find(|o| o["ruleId"] == rule_id && o["normalizedMatcher"] == norm)
            .unwrap_or_else(|| panic!("missing overlap ({rule_id}, {norm}) in {overlaps:?}"))
    };
    assert_eq!(
        find_ov("r-idn-b", "full:xn--e1afmkfd.xn--p1ai")["kind"],
        "identicalTextDifferentTarget"
    );
    assert_eq!(
        find_ov("r-idn-b", "keyword:ads")["kind"],
        "identicalTextDifferentTarget"
    );
    assert_eq!(
        find_ov("r-idn-b", "192.0.2.0/24")["kind"],
        "identicalTextDifferentTarget"
    );
    assert_eq!(
        find_ov("r-dup-a", "full:xn--e1afmkfd.xn--p1ai")["kind"],
        "duplicateSameTarget"
    );
    assert_eq!(
        find_ov("r-dup-a", "192.0.2.0/24")["kind"],
        "duplicateSameTarget"
    );
    assert_eq!(find_ov("r-after-ip", "10.1.0.0/16")["kind"], "shadowed");
    assert_eq!(
        find_ov("r-same-ip", "10.2.0.0/16")["kind"],
        "duplicateSameTarget"
    );
    assert_eq!(
        find_ov("r-same-ip", "10.2.0.0/16")["identicalMatcher"],
        false
    );

    // Managed populated list matches at its exact policy position before missing list -> definite.
    let (_, pop_chk) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "managedLists": managed_lists, "files": files, "target": "sub.pop.example",
        }),
    );
    assert_eq!(pop_chk["hit"]["ruleId"], "managed:ready-pop");
    assert_eq!(pop_chk["hit"]["origin"]["kind"], "managed");
    assert_eq!(pop_chk["unchecked"], json!([]));
    // IPOnDemand: r-idn-a (index 0) had 192.0.2.0/24 targeting n1 != n2 -> addressFirst uncertain!
    assert_eq!(pop_chk["note"], "addressFirst");
    assert_eq!(pop_chk["uncertain"], true);
    assert_eq!(pop_chk["uncertaintyReasons"], json!(["addressFirst"]));
    assert_eq!(pop_chk["dns"]["preliminaryLookup"], true);
    assert_eq!(pop_chk["dns"]["path"], "preliminaryPrimaryRemote");

    // Rule AFTER early-missing AND after DirectIp under IPOnDemand gets BOTH uncertainty reasons.
    let (_, after_chk) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "managedLists": managed_lists, "files": files, "target": "ondemand.example",
        }),
    );
    assert_eq!(after_chk["hit"]["ruleId"], "r-after-ip");
    assert_eq!(after_chk["unchecked"][0]["ruleId"], "managed:early-missing");
    assert_eq!(after_chk["unchecked"][0]["reason"], "missingManagedList");
    assert_eq!(after_chk["uncertain"], true);
    assert_eq!(
        after_chk["uncertaintyReasons"],
        json!(["missingManagedList", "addressFirst"])
    );

    // Same-rule domain arm precedes same-rule IP arm: r-idn-a has both domain and IP, so hitting
    // its domain arm has NO earlier IP rule -> note is null, definite!
    let (_, idn_chk) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "managedLists": managed_lists, "files": files, "target": "https://Пример.РФ。/x",
        }),
    );
    assert_eq!(idn_chk["hit"]["ruleId"], "r-idn-a");
    assert_eq!(
        idn_chk["hit"]["normalizedMatcher"],
        "full:xn--e1afmkfd.xn--p1ai"
    );
    assert_eq!(idn_chk["note"], Value::Null);
    assert_eq!(idn_chk["uncertain"], false);
    assert_eq!(idn_chk["dns"]["preliminaryLookup"], false);
    assert_eq!(idn_chk["dns"]["path"], "pinnedToTarget");
}

#[test]
fn policy_explain_dns_system_suppression_strict_f6_and_routes_v2_parity() {
    let handle = Handle::new();
    let dir = TempDir::new("policy-dns");
    let files = geofiles(&dir);
    let profile_json = json!({
        "GlobalProxy": "true",
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "AsIs",
        "DirectSites": ["domain:direct.lan"],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
            ],
            "SystemDomains": ["secret.corp.lan", "direct.lan"],
        },
        "DnsHosts": {"fixed.lan": "192.0.2.10"},
    })
    .to_string();
    let catalog = json!({
        "servers": [
            {"server": {"subscriptionId": "s1", "nodeId": "n-http"}, "label": "HTTP Proxy", "carriesUdp": false},
        ],
    });
    let policy = json!({
        "version": 1,
        "rules": [
            {"kind": "custom", "id": "r-secret", "domains": ["full:secret.corp.lan"], "ips": [], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n-http"}}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "direct"},
            {"kind": "builtin", "action": "proxy"},
        ],
    });

    // Normal mode: secret.corp.lan is suppressed from SystemDomains & F6 warns about HTTP + UDP-only DNS;
    // direct.lan stays on SystemDomains.
    let (status, ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": profile_json, "policy": policy, "catalog": catalog, "files": files}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov}");
    assert_eq!(ov["dns"]["system"]["names"], json!(["direct.lan"]));
    assert_eq!(
        ov["dns"]["systemSuppressed"][0]["domain"],
        "secret.corp.lan"
    );
    assert_eq!(ov["dns"]["systemSuppressed"][0]["ruleId"], "r-secret");
    assert!(
        ov["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict")
    );

    let (_, secret_chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "profile": profile_json, "policy": policy, "catalog": catalog, "files": files, "target": "secret.corp.lan"}),
    );
    assert_eq!(secret_chk["dns"]["system"], Value::Null);
    assert_eq!(secret_chk["dns"]["systemSuppressed"], true);
    assert_eq!(secret_chk["dns"]["systemSuppressedByRuleId"], "r-secret");
    assert_eq!(secret_chk["dns"]["path"], "pinnedToTarget");
    assert!(
        secret_chk["dns"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict")
    );

    let (_, direct_chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "profile": profile_json, "policy": policy, "catalog": catalog, "files": files, "target": "direct.lan"}),
    );
    assert_eq!(direct_chk["dns"]["system"], "direct.lan");
    assert_eq!(direct_chk["dns"]["path"], "systemThenResolvers");

    // Strict mode disables SystemDomains completely.
    let (_, strict_chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "profile": profile_json, "policy": policy, "catalog": catalog, "files": files, "systemDnsUnavailable": true, "target": "direct.lan"}),
    );
    assert_eq!(strict_chk["dns"]["system"], Value::Null);
    assert_eq!(strict_chk["dns"]["systemDisabledByStrict"], true);

    // Fixed host answers locally without resolvers.
    let (_, fixed_chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "profile": profile_json, "policy": policy, "catalog": catalog, "files": files, "target": "fixed.lan"}),
    );
    assert_eq!(fixed_chk["dns"]["path"], "fixedHost");
    assert_eq!(fixed_chk["dns"]["fixed"]["address"], "192.0.2.10");

    // Pre-resolved RouteModelV2 passed directly matches profile+policy 1-to-1.
    let parsed_profile = match crate::routing::decode_routing(&profile_json).unwrap() {
        crate::routing::RoutingImport::Add { profile, .. } => profile,
        _ => unreachable!(),
    };
    let parsed_policy: crate::policy::RoutingPolicy =
        serde_json::from_value(policy.clone()).unwrap();
    let resolved = crate::policy::resolve_effective_route_model_v2(
        &parsed_profile,
        Some(&parsed_policy),
        &std::collections::BTreeMap::new(),
        &crate::policy::RouteModelV2Options::default(),
    )
    .unwrap();
    let mut cat_with_slots = catalog.clone();
    cat_with_slots["serverSlots"] = serde_json::to_value(resolved.slots.servers()).unwrap();
    cat_with_slots["groupSlots"] = serde_json::to_value(resolved.slots.groups()).unwrap();
    let (status, v2_chk) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1,
            "routesV2": resolved.route_model,
            "catalog": cat_with_slots,
            "files": files,
            "target": "secret.corp.lan",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{v2_chk}");
    assert_eq!(v2_chk["hit"], secret_chk["hit"]);
    assert_eq!(v2_chk["decision"], secret_chk["decision"]);
    assert_eq!(v2_chk["dns"], secret_chk["dns"]);
}

#[test]
fn policy_explain_asset_status_and_deterministic_cache_key() {
    let handle = Handle::new();
    let dir_a = TempDir::new("assets-a");
    let dir_b = TempDir::new("assets-b");
    let sites_bytes = sites_file();
    let nets_bytes = networks_file();
    let sites_a = dir_a.write("geosite.dat", &sites_bytes);
    let nets_a = dir_a.write("geoip.dat", &nets_bytes);
    let sites_b = dir_b.write("other/geosite.dat", &sites_bytes);
    let nets_b = dir_b.write("other/geoip.dat", &nets_bytes);
    let corrupt = dir_a.write(
        "corrupt.dat",
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    );
    let missing_path = format!("{}/does-not-exist.dat", dir_a.0.display());

    let prof = json!({
        "RouteOrder": "block-direct-proxy",
        "BlockSites": ["geosite:youtube", "geosite:nonexistent", "ext:custom.dat:foo"],
        "DirectIp": ["geoip:ru"],
        "ManagedSources": [{"id": "m1", "url": "https://lists.example/m1.txt", "destination": "proxy", "matchMode": "subdomains"}],
    })
    .to_string();

    // Same contents in two different temp directories produce identical cacheKey and leak NO paths.
    let (s1, ov_a) = handle.call(
        "routingOverview",
        json!({
            "policyVersion": 1, "profile": prof,
            "files": {"sites": sites_a, "networks": nets_a},
            "managedLists": {"m1": {"state": "ready", "domains": ["domain:a.test"], "revision": "rev-1"}},
            "draftRevision": "d-1", "assetRevision": "a-1",
        }),
    );
    let (s2, ov_b) = handle.call(
        "routingOverview",
        json!({
            "policyVersion": 1, "profile": prof,
            "files": {"sites": sites_b, "networks": nets_b},
            "managedLists": {"m1": {"state": "ready", "domains": ["domain:a.test"], "revision": "rev-1"}},
            "draftRevision": "d-1", "assetRevision": "a-1",
        }),
    );
    assert_eq!((s1, s2), (ELARNI_STATUS_OK, ELARNI_STATUS_OK));
    assert_eq!(ov_a["cacheKey"], ov_b["cacheKey"]);
    assert!(!ov_a.to_string().contains(&sites_a));
    assert_eq!(ov_a["assets"]["sites"]["state"], "ready");
    assert_eq!(ov_a["assets"]["sites"]["listCount"], 2);
    assert_eq!(ov_a["assets"]["sites"]["byteLength"], sites_bytes.len());
    let refs = ov_a["assets"]["referencedLists"].as_array().unwrap();
    assert!(
        refs.iter()
            .any(|r| r["selector"] == "geosite:youtube" && r["state"] == "read")
    );
    assert!(
        refs.iter()
            .any(|r| r["selector"] == "geosite:nonexistent" && r["state"] == "missing")
    );
    assert!(
        refs.iter()
            .any(|r| r["selector"] == "ext:custom.dat:foo" && r["state"] == "external")
    );
    assert!(
        refs.iter()
            .any(|r| r["selector"] == "geoip:ru" && r["state"] == "read")
    );

    // Changing managed revision, draft revision, asset revision, or runtime generation rotates cacheKey.
    let base_key = ov_a["cacheKey"].as_str().unwrap();
    for mutated in [
        json!({
            "policyVersion": 1, "profile": prof,
            "files": {"sites": sites_a, "networks": nets_a},
            "managedLists": {"m1": {"state": "ready", "domains": ["domain:a.test"], "revision": "rev-2"}},
            "draftRevision": "d-1", "assetRevision": "a-1",
        }),
        json!({
            "policyVersion": 1, "profile": prof,
            "files": {"sites": sites_a, "networks": nets_a},
            "managedLists": {"m1": {"state": "ready", "domains": ["domain:a.test"], "revision": "rev-1"}},
            "draftRevision": "d-2", "assetRevision": "a-1",
        }),
        json!({
            "policyVersion": 1, "profile": prof,
            "files": {"sites": sites_a, "networks": nets_a},
            "managedLists": {"m1": {"state": "ready", "domains": ["domain:a.test"], "revision": "rev-1"}},
            "draftRevision": "d-1", "assetRevision": "a-2",
        }),
        json!({
            "policyVersion": 1, "profile": prof,
            "files": {"sites": sites_a, "networks": nets_a},
            "managedLists": {"m1": {"state": "ready", "domains": ["domain:a.test"], "revision": "rev-1"}},
            "draftRevision": "d-1", "assetRevision": "a-1",
            "runtimeSnapshot": {"version": 1, "routeGeneration": 2},
        }),
    ] {
        let (st, resp) = handle.call("routingOverview", mutated);
        assert_eq!(st, ELARNI_STATUS_OK, "{resp}");
        assert_ne!(resp["cacheKey"].as_str().unwrap(), base_key);
    }

    // Missing file on disk vs unreadable/corrupt file vs notProvided report distinct path-free states.
    let (_, ov_bad) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": prof, "files": {"sites": missing_path, "networks": corrupt}}),
    );
    assert_eq!(ov_bad["assets"]["sites"]["state"], "missing");
    assert_eq!(ov_bad["assets"]["networks"]["state"], "unreadable");
    assert!(!ov_bad.to_string().contains(&missing_path));
    assert!(!ov_bad.to_string().contains(&corrupt));
    let (_, ov_none) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": prof}),
    );
    assert_eq!(ov_none["assets"]["sites"]["state"], "notProvided");
    assert_eq!(ov_none["assets"]["networks"]["state"], "notProvided");
}

// --- Round 1 review pinning tests (PR 22 follow-up) ---

#[test]
fn policy_explain_rejects_and_never_echoes_dns_credentials_and_malformed_resolvers() {
    let handle = Handle::new();
    let secret = "fixture-secret-xyz";
    let cred_url = format!("https://user:{secret}@resolver.test/dns-query");
    let base_rule = json!({
        "id": "r1",
        "target": {"kind": "direct"},
        "domains": ["domain:example.test"],
        "ips": [],
        "origin": {"kind": "custom", "index": 0},
    });

    // 1. Credential-bearing URL in routesV2.dnsServers, dnsPolicy.remote, dnsPolicy.lookups,
    //    or hidden alongside a valid dnsPolicy must be rejected and never echoed.
    let bad_routes_v2_cases = [
        json!({"version": 2, "rules": [base_rule], "dnsServers": [cred_url]}),
        json!({
            "version": 2,
            "rules": [base_rule],
            "dnsPolicy": {
                "remote": {"address": cred_url},
                "domestic": {"address": "1.1.1.1"},
            },
        }),
        json!({
            "version": 2,
            "rules": [base_rule],
            "dnsPolicy": {
                "remote": {"address": cred_url},
                "domestic": {"address": "1.1.1.1"},
                "lookups": [{"address": "https://1.1.1.1/dns-query"}],
            },
        }),
        json!({
            "version": 2,
            "rules": [base_rule],
            "dnsPolicy": {
                "remote": {"address": "1.1.1.1"},
                "domestic": {"address": "8.8.8.8"},
                "lookups": [{"address": cred_url}],
            },
        }),
        json!({
            "version": 2,
            "rules": [base_rule],
            "dnsServers": [cred_url],
            "dnsPolicy": {
                "remote": {"address": "1.1.1.1"},
                "domestic": {"address": "8.8.8.8"},
            },
        }),
        json!({"version": 2, "rules": [base_rule], "dnsServers": ["tcp://192.0.2.1:0"]}),
        json!({"version": 2, "rules": [base_rule], "dnsServers": ["https://resolver.test/dns-query#frag"]}),
        json!({"version": 2, "rules": [base_rule], "dnsServers": ["udp://192.0.2.1:53"]}),
        json!({"version": 2, "rules": [base_rule], "staticHosts": {"a.test": ["not-an-ip"]}}),
    ];
    for routes_v2 in bad_routes_v2_cases {
        for op in ["routingOverview", "routingCheck"] {
            let mut payload = json!({"policyVersion": 1, "routesV2": routes_v2});
            if op == "routingCheck" {
                payload["target"] = json!("example.test");
            }
            let (status, resp) = handle.call(op, payload);
            assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{op}: {resp}");
            assert_eq!(resp["code"], "policy_invalid", "{op}: {resp}");
            assert!(
                !resp.to_string().contains(secret),
                "{op} echoed secret: {resp}"
            );
        }
    }

    // Embedded profile with credential-bearing DoH URL is also rejected and never echoed.
    let bad_profile = json!({
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": cred_url,
        "DirectSites": ["domain:example.test"],
    })
    .to_string();
    let (status, resp) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": bad_profile}),
    );
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR, "{resp}");
    assert!(!resp.to_string().contains(secret), "echoed secret: {resp}");
}

#[test]
fn policy_explain_runtime_snapshot_canonical_identity_and_uniqueness() {
    let handle = Handle::new();
    let base = json!({"RouteOrder": "block-proxy-direct", "DomainStrategy": "AsIs"}).to_string();
    let s1 = json!({"subscriptionId": "sub-1", "nodeId": "n-1"});
    let s2 = json!({"subscriptionId": "sub-1", "nodeId": "n-2"});
    let s_stale = json!({"subscriptionId": "sub-stale", "nodeId": "n-stale"});
    let catalog = json!({
        "servers": [
            {"server": s1, "label": "Node 1"},
            {"server": s2, "label": "Node 2"},
        ],
        "groups": [
            {
                "id": "g-media",
                "name": "Media",
                "strategy": "fallback",
                "members": [
                    {"id": "m-media-1", "server": s1},
                    {"id": "m-media-2", "server": s2},
                ],
            }
        ],
    });
    let policy = json!({
        "version": 1,
        "rules": [
            {"kind": "custom", "id": "r-media", "domains": ["domain:media.test"], "ips": [], "target": {"kind": "group", "groupId": "g-media"}},
            {"kind": "custom", "id": "r-fixed", "domains": ["domain:fixed.test"], "ips": [], "target": {"kind": "server", "server": s1}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "proxy"},
            {"kind": "builtin", "action": "direct"},
        ],
    });

    // (a) Stale groupId paired with slot 0 must be rejected (never matched to g-media).
    let (status, resp) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": {
                "version": 1,
                "groups": [{"groupId": "g-stale", "slot": 0, "generation": 1, "state": "ready", "activeSlot": 0}],
            },
            "target": "media.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    assert_eq!(resp["code"], "policy_invalid");

    // (b) Duplicate canonical group (by groupId + by slot) must be rejected in BOTH orders.
    let by_id = json!({"groupId": "g-media", "generation": 1, "state": "ready", "activeMemberId": "m-media-1"});
    let by_slot =
        json!({"slot": 0, "generation": 2, "state": "blocked", "reason": "no_available_members"});
    for groups in [vec![by_id.clone(), by_slot.clone()], vec![by_slot, by_id]] {
        let (status, resp) = handle.call(
            "routingCheck",
            json!({
                "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
                "runtimeSnapshot": {"version": 1, "groups": groups},
                "target": "media.test",
            }),
        );
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
        assert_eq!(resp["code"], "policy_invalid");
    }

    // (c) Sibling: stale server paired with slot 0, and duplicate canonical server (ref + slot) in both orders.
    let (status, resp) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": {
                "version": 1,
                "servers": [{"server": s_stale, "slot": 0, "available": false}],
            },
            "target": "fixed.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    let srv_ref = json!({"server": s1, "available": true});
    let srv_slot = json!({"slot": 0, "available": false});
    for servers in [
        vec![srv_ref.clone(), srv_slot.clone()],
        vec![srv_slot, srv_ref],
    ] {
        let (status, resp) = handle.call(
            "routingCheck",
            json!({
                "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
                "runtimeSnapshot": {"version": 1, "servers": servers},
                "target": "fixed.test",
            }),
        );
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    }

    // (d) Sibling: duplicate canonical member (by memberId + by slot) inside one group snapshot.
    let m_by_id = json!({"memberId": "m-media-1", "state": "active"});
    let m_by_slot = json!({"slot": 0, "state": "unavailable"});
    for members in [
        vec![m_by_id.clone(), m_by_slot.clone()],
        vec![m_by_slot, m_by_id],
    ] {
        let (status, resp) = handle.call(
            "routingCheck",
            json!({
                "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
                "runtimeSnapshot": {
                    "version": 1,
                    "groups": [{"groupId": "g-media", "generation": 1, "state": "ready", "activeMemberId": "m-media-1", "members": members}],
                },
                "target": "media.test",
            }),
        );
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    }

    // Positive check: matching canonical (groupId, slot), (server, slot), and (memberId, slot) succeed.
    let (status, ok) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": base, "policy": policy, "catalog": catalog,
            "runtimeSnapshot": {
                "version": 1,
                "groups": [{
                    "groupId": "g-media", "slot": 0, "generation": 3, "state": "ready",
                    "activeMemberId": "m-media-1", "activeSlot": 0,
                    "members": [{"memberId": "m-media-1", "slot": 0, "state": "active"}],
                }],
                "servers": [{"server": s1, "slot": 0, "available": true}],
            },
            "target": "media.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ok}");
    assert_eq!(
        ok["decision"]["actualChoice"]["member"]["memberId"],
        "m-media-1"
    );
}

#[test]
fn policy_explain_routes_v2_enforces_user_edit_and_catalog_eligibility() {
    let handle = Handle::new();
    let srv = json!({"subscriptionId": "sub-1", "nodeId": "n-1"});
    let routes_fixed = json!({
        "version": 2,
        "rules": [{
            "id": "r-fixed",
            "target": {"kind": "server", "slot": 0},
            "domains": ["domain:hidden.test"],
            "ips": [],
            "origin": {"kind": "custom", "index": 0},
        }],
    });

    // Hidden fixed server in routesV2 must be rejected under userEdit (never available: true).
    let (status, resp) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1,
            "routesV2": routes_fixed,
            "validationMode": "userEdit",
            "catalog": {
                "servers": [{"server": srv, "label": "Hidden", "hidden": true}],
                "serverSlots": [srv],
            },
            "target": "hidden.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    assert_eq!(resp["code"], "policy_reference_missing");

    // Ineligible / chained / ambiguous / identityChanged fixed servers also rejected identically to policy.rs.
    for (elig, expected_code) in [
        ("ineligible", "policy_member_unavailable"),
        ("chained", "policy_target_chained"),
        ("ambiguous", "policy_target_ambiguous"),
        ("identityChanged", "policy_identity_changed"),
    ] {
        let (status, resp) = handle.call(
            "routingOverview",
            json!({
                "policyVersion": 1,
                "routesV2": routes_fixed,
                "validationMode": "userEdit",
                "catalog": {
                    "servers": [{"server": srv, "label": "Bad", "eligibility": elig}],
                    "serverSlots": [srv],
                },
            }),
        );
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{elig}: {resp}");
        assert_eq!(resp["code"], expected_code, "{elig}: {resp}");
    }

    // Unavailable target in routesV2 under userEdit MUST be rejected even WITHOUT a catalog.
    let routes_unavail = json!({
        "version": 2,
        "rules": [{
            "id": "r-unavail",
            "target": {"kind": "unavailable", "reason": "missing"},
            "domains": ["domain:gone.test"],
            "ips": [],
            "origin": {"kind": "custom", "index": 0},
        }],
    });
    let (status, resp) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_unavail, "validationMode": "userEdit"}),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{resp}");
    assert_eq!(resp["code"], "policy_invalid");

    // Under trustedRepair (without catalog), the repair-only unavailable target is explained cleanly.
    let (status, repair_ok) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1,
            "routesV2": routes_unavail,
            "validationMode": "trustedRepair",
            "target": "gone.test",
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{repair_ok}");
    assert_eq!(repair_ok["decision"]["blocked"], true);
}

/// The overview of a saved policy shows a server that a connect would refuse as blocking its rule, or its whole
/// group; a check of the policy still refuses it. What the running core says of it comes first.
#[test]
fn policy_explain_shows_a_server_a_connect_refuses_as_blocking() {
    let handle = Handle::new();
    let good = json!({"subscriptionId": "sub-1", "nodeId": "good"});
    let bad = json!({"subscriptionId": "sub-1", "nodeId": "bad"});
    let request = |eligibility: &str| {
        json!({
            "policyVersion": 1,
            "routesV2": {"version": 2, "rules": [
                {"id": "r-server", "target": {"kind": "server", "slot": 1}, "domains": ["domain:one.test"],
                 "ips": [], "origin": {"kind": "custom", "index": 0}},
                {"id": "r-group", "target": {"kind": "group", "slot": 0}, "domains": ["domain:two.test"],
                 "ips": [], "origin": {"kind": "custom", "index": 1}},
            ]},
            "catalog": {
                "servers": [{"server": good, "label": "Good"},
                            {"server": bad, "label": "Bad", "eligibility": eligibility}],
                "groups": [{"id": "g", "name": "G", "strategy": "fallback", "members": [
                    {"id": "m-good", "server": good}, {"id": "m-bad", "server": bad}]}],
                "serverSlots": [good, bad],
                "groupSlots": ["g"],
            },
        })
    };
    for (eligibility, reason) in [
        ("chained", "unsupportedChain"),
        ("identityChanged", "identityChanged"),
        ("ineligible", "unavailable"),
        ("ambiguous", "unavailable"),
    ] {
        let mut request = request(eligibility);
        let (status, overview) = handle.call("routingOverview", request.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{overview}");
        let server = &overview["rules"][0]["target"];
        assert_eq!(server["available"], false, "{server}");
        assert_eq!(server["blocked"], true, "{server}");
        assert_eq!(server["reason"], reason, "{server}");
        let group = &overview["rules"][1]["target"];
        assert_eq!(group["state"], "blocked", "{group}");
        assert_eq!(group["reason"], reason, "{group}");

        request["target"] = json!("two.test");
        let (status, check) = handle.call("routingCheck", request.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{check}");
        assert_eq!(check["decision"]["blocked"], true, "{check}");
        let members = &check["decision"]["target"]["members"];
        assert_eq!(members[0].get("reason"), None, "{members}");
        assert_eq!(members[1]["state"], "unavailable", "{members}");
        assert_eq!(members[1]["reason"], reason, "{members}");

        request.as_object_mut().unwrap().remove("target");
        for mode in ["userEdit", "trustedRepair"] {
            request["validationMode"] = json!(mode);
            let (status, refusal) = handle.call("routingOverview", request.clone());
            assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{mode}: {refusal}");
        }
    }

    let mut running = request("chained");
    running["target"] = json!("one.test");
    running["runtimeSnapshot"] = json!({
        "version": 1, "groups": [], "servers": [{"server": bad, "slot": 1, "available": true}],
    });
    let (status, check) = handle.call("routingCheck", running);
    assert_eq!(status, ELARNI_STATUS_OK, "{check}");
    assert_eq!(check["decision"]["blocked"], false, "{check}");
}

#[test]
fn policy_explain_dns_protected_resolver_routing_and_preliminary_skips_system_dns() {
    let handle = Handle::new();
    // Scenario (a): Two general DoU resolvers + IP-literal general DoH + general TCP + scoped IP DoU,
    // all inside Direct CIDR 192.0.2.0/24 under IPIfNonMatch.
    let routes_v2 = json!({
        "version": 2,
        "rules": [{
            "id": "r-direct-cidr",
            "target": {"kind": "direct"},
            "domains": [],
            "ips": ["192.0.2.0/24"],
            "origin": {"kind": "custom", "index": 0},
        }],
        "fallbackAction": "proxy",
        "domainStrategy": "IPIfNonMatch",
        "dnsPolicy": {
            "remote": {"address": "192.0.2.1"},
            "domestic": {"address": "192.0.2.2"},
            "lookups": [
                {"address": "192.0.2.1"},
                {"address": "192.0.2.2"},
                {"address": "https://192.0.2.3/dns-query"},
                {"address": "192.0.2.4", "domains": ["domain:lan.test"]},
            ],
            "systemDomains": ["sys.test"],
        },
    });
    let (status, ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_v2}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov}");
    let resolvers = ov["dns"]["resolvers"].as_array().unwrap();
    // Primary DoU, secondary general DoU, and IP-literal general DoH are ALL forced Proxy (compiler.rs:1467).
    for (idx, resolver) in resolvers.iter().enumerate().take(3) {
        assert_eq!(
            resolver["route"]["kind"], "proxy",
            "general resolver[{idx}]: {resolver}"
        );
        assert_eq!(
            resolver["forced"], true,
            "general resolver[{idx}]: {resolver}"
        );
    }
    // Scoped IP-literal DoU is ALSO pinned to elarni-proxy by ensure_protected_dns_pin_rules
    // (compiler.rs:5129-5183), winning ahead of Direct 192.0.2.0/24.
    assert_eq!(resolvers[3]["route"]["kind"], "proxy");
    assert_eq!(resolvers[3]["forced"], true);

    // Scenario (b): Hostname in SystemDomains with no matching domain rule under IPIfNonMatch
    // requires a preliminary lookup, so Xray skips System DNS (router.go:419).
    let (status, chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "routesV2": routes_v2, "target": "sys.test"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{chk}");
    assert_eq!(chk["dns"]["preliminaryLookup"], true);
    assert_eq!(chk["dns"]["path"], "preliminaryPrimaryRemote");
    assert_eq!(chk["dns"]["system"], Value::Null);
    // Sibling: IPOnDemand with an earlier Direct IP rule and later Direct domain rule for sys.test
    // also requires a preliminary lookup and skips System DNS.
    let routes_ondemand = json!({
        "version": 2,
        "rules": [
            {"id": "r-direct-cidr", "target": {"kind": "direct"}, "domains": [], "ips": ["192.0.2.0/24"], "origin": {"kind": "custom", "index": 0}},
            {"id": "r-direct-sys", "target": {"kind": "direct"}, "domains": ["full:sys.test"], "ips": [], "origin": {"kind": "custom", "index": 1}},
        ],
        "fallbackAction": "proxy",
        "domainStrategy": "IPOnDemand",
        "dnsPolicy": {
            "remote": {"address": "192.0.2.1"},
            "domestic": {"address": "192.0.2.2"},
            "systemDomains": ["sys.test"],
        },
    });
    let (status, chk_od) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "routesV2": routes_ondemand, "target": "sys.test"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{chk_od}");
    assert_eq!(chk_od["dns"]["preliminaryLookup"], true);
    assert_eq!(chk_od["dns"]["path"], "preliminaryPrimaryRemote");
    assert_eq!(chk_od["dns"]["system"], Value::Null);
}

#[test]
fn policy_explain_dns_transport_compatibility_matches_compilation() {
    let handle = Handle::new();
    let srv_http = json!({"subscriptionId": "sub-1", "nodeId": "n-http"});
    let catalog = json!({
        "servers": [
            {"server": srv_http, "label": "HTTP Proxy", "carriesUdp": false},
        ],
        "serverSlots": [srv_http],
    });
    let rule_http = json!({
        "id": "r-http",
        "target": {"kind": "server", "slot": 0},
        "domains": ["full:http-only.test"],
        "ips": [],
        "origin": {"kind": "custom", "index": 0},
    });

    // (a) Plain-IP TCP DNS (`tcp://192.0.2.1:53`) is TCP-capable: type == "Tcp", host == "192.0.2.1",
    //     forced Proxy, and NO `policy_dns_conflict`.
    let routes_tcp = json!({
        "version": 2,
        "rules": [rule_http],
        "dnsServers": ["tcp://192.0.2.1:53"],
        "fallbackAction": "proxy",
        "domainStrategy": "AsIs",
    });
    let (status, ov_tcp) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_tcp, "catalog": catalog}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov_tcp}");
    assert_eq!(ov_tcp["dns"]["resolvers"][0]["type"], "Tcp");
    assert_eq!(ov_tcp["dns"]["resolvers"][0]["host"], "192.0.2.1");
    assert_eq!(ov_tcp["dns"]["resolvers"][0]["forced"], true);
    assert_eq!(ov_tcp["dns"]["resolvers"][0]["route"]["kind"], "proxy");
    assert!(
        !ov_tcp["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict"),
        "tcp:// must not trigger policy_dns_conflict: {ov_tcp}"
    );
    let (status, chk_tcp) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "routesV2": routes_tcp, "catalog": catalog, "target": "http-only.test"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{chk_tcp}");
    assert!(chk_tcp["dns"].get("warnings").is_none());

    // (b) General UDP resolver followed by DoH MUST produce `policy_dns_conflict` in both
    //     Overview and Check (all applicable general/fallback resolvers must be TCP-capable).
    let routes_mixed = json!({
        "version": 2,
        "rules": [rule_http],
        "dnsServers": ["192.0.2.1", "https://1.1.1.1/dns-query"],
        "fallbackAction": "proxy",
        "domainStrategy": "AsIs",
    });
    let (status, ov_mixed) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_mixed, "catalog": catalog}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov_mixed}");
    assert!(
        ov_mixed["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict"),
        "UDP + DoH general resolvers must conflict with HTTP proxy: {ov_mixed}"
    );
    let (status, chk_mixed) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "routesV2": routes_mixed, "catalog": catalog, "target": "http-only.test"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{chk_mixed}");
    assert!(
        chk_mixed["dns"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict"),
        "UDP + DoH general resolvers must conflict on check: {chk_mixed}"
    );

    // (c) Scoped DoH covering `full:http-only.test` + general UDP `1.1.1.1` has NO conflict
    //     when default proxy carries UDP (matches compiler.rs:5598-5607).
    let routes_scoped_doh = json!({
        "version": 2,
        "rules": [rule_http],
        "fallbackAction": "proxy",
        "domainStrategy": "AsIs",
        "dnsPolicy": {
            "remote": {"address": "1.1.1.1"},
            "domestic": {"address": "https://1.1.1.1/dns-query"},
            "lookups": [
                {"address": "https://1.1.1.1/dns-query", "domains": ["domain:http-only.test"]},
                {"address": "1.1.1.1"},
            ],
        },
    });
    let (status, ov_scoped) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_scoped_doh, "catalog": catalog}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov_scoped}");
    assert!(
        !ov_scoped["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict"),
        "scoped DoH covering HTTP rule must not conflict: {ov_scoped}"
    );

    // (d) HTTP default proxy with routesV2 omitting dnsServers uses scaffold default 1.1.1.1 (UDP)
    //     and reports policy_dns_conflict.
    let routes_scaffold_default = json!({
        "version": 2,
        "rules": [],
        "fallbackAction": "proxy",
    });
    let (status, ov_default_http) = handle.call(
        "routingOverview",
        json!({
            "policyVersion": 1,
            "routesV2": routes_scaffold_default,
            "defaultProxy": {"kind": "node", "carriesUdp": false},
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov_default_http}");
    assert!(
        ov_default_http["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "policy_dns_conflict"),
        "HTTP default proxy with scaffold UDP 1.1.1.1 must conflict: {ov_default_http}"
    );
}

#[test]
fn policy_explain_compact_overlaps_and_incremental_byte_budget() {
    let call_text = |payload: Value| {
        let request =
            json!({"schemaVersion": 1, "operation": "routingOverview", "payload": payload});
        ffi_raw(request.to_string().as_bytes())
    };
    // Scenario 1: 64-member group + 180 identical matchers across two rules (~49 KiB request)
    // stays compact (no member-list duplication in overlaps/examples) and succeeds cleanly.
    let mut servers = Vec::with_capacity(64);
    let mut members = Vec::with_capacity(64);
    for i in 0..64 {
        let sref = json!({"subscriptionId": "sub-1", "nodeId": format!("n-{i}")});
        servers
            .push(json!({"server": sref, "label": format!("Server {i}"), "sourceLabel": "Pool"}));
        members.push(json!({"id": format!("m-{i}"), "server": sref}));
    }
    let matchers: Vec<String> = (0..180)
        .map(|i| format!("full:site-{i}.example.test"))
        .collect();
    let payload = json!({
        "policyVersion": 1,
        "routesV2": {
            "version": 2,
            "rules": [
                {"id": "r1", "target": {"kind": "group", "slot": 0}, "domains": matchers, "ips": [], "origin": {"kind": "custom", "index": 0}},
                {"id": "r2", "target": {"kind": "group", "slot": 1}, "domains": matchers, "ips": [], "origin": {"kind": "custom", "index": 1}},
            ],
            "fallbackAction": "proxy",
        },
        "catalog": {
            "servers": servers,
            "groups": [
                {"id": "g1", "name": "Group 1", "strategy": "url-test", "members": members},
                {"id": "g2", "name": "Group 2", "strategy": "fallback", "members": members},
            ],
            "groupSlots": ["g1", "g2"],
        },
    });
    let (status, text) = call_text(payload);
    let text = text.expect("a response");
    assert_eq!(status, ELARNI_STATUS_OK);
    assert!(
        text.len() < 512 * 1024,
        "expected compact response < 512 KiB, got {} bytes",
        text.len()
    );
    let ov: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(ov["overlaps"].as_array().unwrap().len(), 180);
    assert_eq!(ov["overlaps"][0]["target"]["memberCount"], 64);
    assert!(ov["overlaps"][0]["target"].get("members").is_none());
    assert_eq!(
        ov["overlaps"][0]["examples"][0]["target"]["memberCount"],
        64
    );
    assert!(
        ov["overlaps"][0]["examples"][0]["target"]
            .get("members")
            .is_none()
    );

    // Scenario 2: Response exceeding MAX_RESPONSE_BYTES fails closed early with RESPONSE_TOO_LARGE
    // and empty output buffer.
    let label_pad = "a".repeat(200);
    let huge_matchers: Vec<String> = (0..18_000)
        .map(|i| format!("full:m-{i:05}-{label_pad}.example.test"))
        .collect();
    let huge_payload = json!({
        "policyVersion": 1,
        "routesV2": {
            "version": 2,
            "rules": [
                {"id": "r1", "target": {"kind": "direct"}, "domains": huge_matchers, "ips": [], "origin": {"kind": "custom", "index": 0}},
                {"id": "r2", "target": {"kind": "block"}, "domains": huge_matchers, "ips": [], "origin": {"kind": "custom", "index": 1}},
            ],
            "fallbackAction": "proxy",
        },
    });
    let (status, text) = call_text(huge_payload);
    assert_eq!(status, ELARNI_STATUS_RESPONSE_TOO_LARGE);
    assert_eq!(text, None);
}

#[test]
fn policy_explain_inverted_cidr_overlaps_match_xray_set_semantics() {
    let handle = Handle::new();
    // Exact scenario: (1) Direct [!192.0.2.0/24, !198.51.100.0/24] -> (2) Block [!192.0.2.0/24].
    // Rule 2 IS reachable for 198.51.100.1, so Overview must report never == false.
    let routes_partial = json!({
        "version": 2,
        "rules": [
            {"id": "r1", "target": {"kind": "direct"}, "domains": [], "ips": ["!192.0.2.0/24", "!198.51.100.0/24"], "origin": {"kind": "custom", "index": 0}},
            {"id": "r2", "target": {"kind": "block"}, "domains": [], "ips": ["!192.0.2.0/24"], "origin": {"kind": "custom", "index": 1}},
        ],
        "fallbackAction": "proxy",
    });
    let (status, ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_partial}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov}");
    let ov_r2 = ov["overlaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["ruleId"] == "r2" && o["normalizedMatcher"] == "!192.0.2.0/24")
        .unwrap_or_else(|| panic!("missing r2 overlap: {ov}"));
    assert_eq!(ov_r2["kind"], "identicalTextDifferentTarget");
    assert_eq!(ov_r2["identicalMatcher"], true);
    assert_eq!(ov_r2["complete"], true);
    assert_eq!(ov_r2["never"], false, "rule 2 is still reachable: {ov_r2}");

    let (status, chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "routesV2": routes_partial, "target": "198.51.100.1"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{chk}");
    assert_eq!(chk["hit"]["ruleId"], "r2");
    assert_eq!(chk["decision"]["target"]["kind"], "block");

    // Identical single inverted CIDR IS completely covered (never == true).
    let routes_full = json!({
        "version": 2,
        "rules": [
            {"id": "r1", "target": {"kind": "direct"}, "domains": [], "ips": ["!192.0.2.0/24"], "origin": {"kind": "custom", "index": 0}},
            {"id": "r2", "target": {"kind": "block"}, "domains": [], "ips": ["!192.0.2.0/24"], "origin": {"kind": "custom", "index": 1}},
        ],
        "fallbackAction": "proxy",
    });
    let (_, ov_full) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_full}),
    );
    assert_eq!(ov_full["overlaps"][0]["never"], true);
    assert_eq!(ov_full["overlaps"][0]["complete"], true);

    // Reverse order: (1) [!192.0.2.0/24] covers (2) [!192.0.2.0/24, !198.51.100.0/24] completely.
    let routes_superset = json!({
        "version": 2,
        "rules": [
            {"id": "r1", "target": {"kind": "direct"}, "domains": [], "ips": ["!192.0.2.0/24"], "origin": {"kind": "custom", "index": 0}},
            {"id": "r2", "target": {"kind": "block"}, "domains": [], "ips": ["!192.0.2.0/24", "!198.51.100.0/24"], "origin": {"kind": "custom", "index": 1}},
        ],
        "fallbackAction": "proxy",
    });
    let (_, ov_sup) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_superset}),
    );
    assert_eq!(ov_sup["overlaps"][0]["never"], true);

    // Sibling: unread inverted geoip lists with additional negated list in earlier rule must not
    // falsely claim never == true.
    let routes_unread_geo = json!({
        "version": 2,
        "rules": [
            {"id": "r1", "target": {"kind": "direct"}, "domains": [], "ips": ["geoip:!ru", "geoip:!cn"], "origin": {"kind": "custom", "index": 0}},
            {"id": "r2", "target": {"kind": "block"}, "domains": [], "ips": ["geoip:!ru"], "origin": {"kind": "custom", "index": 1}},
        ],
        "fallbackAction": "proxy",
    });
    let (_, ov_unread) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_unread_geo}),
    );
    assert_eq!(ov_unread["overlaps"][0]["complete"], false);
    assert_eq!(ov_unread["overlaps"][0]["never"], false);
}

#[test]
fn policy_explain_cache_key_separates_equal_length_assets_missing_managed_targets_and_capture_routes()
 {
    let handle = Handle::new();
    let dir = TempDir::new("policy-cache-key");

    // (a) Equal-length geosite files (youtube.com vs example.com — exact same length!) without
    //     assetRevision must yield distinct cacheKeys in Overview and Check.
    let bytes_yt = file(&[site(
        "testlist",
        &[domain(SiteMatch::Domain, "youtube.com", &[])],
    )]);
    let bytes_ex = file(&[site(
        "testlist",
        &[domain(SiteMatch::Domain, "example.com", &[])],
    )]);
    assert_eq!(bytes_yt.len(), bytes_ex.len());
    let path_yt = dir.write("a/geosite.dat", &bytes_yt);
    let path_ex = dir.write("b/geosite.dat", &bytes_ex);
    let profile_geo = json!({
        "RouteOrder": "block-direct-proxy",
        "DirectSites": ["geosite:testlist"],
    })
    .to_string();
    let (_, ov_yt) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": profile_geo, "files": {"sites": path_yt}}),
    );
    let (_, ov_ex) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": profile_geo, "files": {"sites": path_ex}}),
    );
    assert_ne!(ov_yt["cacheKey"], ov_ex["cacheKey"]);
    let (_, chk_yt) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "profile": profile_geo, "files": {"sites": path_yt}, "target": "youtube.com"}),
    );
    let (_, chk_ex) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "profile": profile_geo, "files": {"sites": path_ex}, "target": "youtube.com"}),
    );
    assert_ne!(chk_yt["cacheKey"], chk_ex["cacheKey"]);

    // (b) Changing a missing managed list's target from Direct to Block rotates cacheKey.
    let profile_managed = json!({
        "RouteOrder": "block-direct-proxy",
        "ManagedSources": [{"id": "m-miss", "url": "https://lists.example/m.txt", "destination": "direct", "matchMode": "subdomains"}],
    })
    .to_string();
    let pol_direct = json!({
        "version": 1,
        "rules": [
            {"kind": "managed", "sourceId": "m-miss", "target": {"kind": "direct"}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "direct"},
            {"kind": "builtin", "action": "proxy"},
        ],
    });
    let pol_block = json!({
        "version": 1,
        "rules": [
            {"kind": "managed", "sourceId": "m-miss", "target": {"kind": "block"}},
            {"kind": "builtin", "action": "block"},
            {"kind": "builtin", "action": "direct"},
            {"kind": "builtin", "action": "proxy"},
        ],
    });
    let (_, ov_md) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": profile_managed, "policy": pol_direct, "managedLists": {"m-miss": {"state": "missing"}}}),
    );
    let (_, ov_mb) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "profile": profile_managed, "policy": pol_block, "managedLists": {"m-miss": {"state": "missing"}}}),
    );
    assert_ne!(ov_md["cacheKey"], ov_mb["cacheKey"]);

    // (c) Adding a capture exclusion in `routes` rotates check cacheKey.
    let profile_ip = json!({
        "RouteOrder": "block-direct-proxy",
        "DirectIp": ["192.0.2.0/24"],
    })
    .to_string();
    let (_, chk_in) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": profile_ip, "target": "192.0.2.1",
            "routes": {"includeAll": true, "excluded": []},
        }),
    );
    let (_, chk_out) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1, "profile": profile_ip, "target": "192.0.2.1",
            "routes": {"includeAll": true, "excluded": ["192.0.2.0/24"]},
        }),
    );
    assert_eq!(chk_in["outsideVpn"], false);
    assert_eq!(chk_out["outsideVpn"], true);
    assert_ne!(chk_in["cacheKey"], chk_out["cacheKey"]);
}

#[test]
fn policy_explain_strict_embedded_profile_and_routes_v2_defaults_match_compiler() {
    let handle = Handle::new();

    // (a) Versioned embedded profile strictly rejects duplicate keys, wrong-cased keys,
    //     unknown keys, alias collisions, and unrecognized DNS types.
    for bad_profile in [
        r#"{"BlockSites":["domain:a.test"],"BlockSites":["domain:b.test"]}"#,
        r#"{"RouteOrder":"block-direct-proxy","blocksites":["domain:a.test"]}"#,
        r#"{"RouteOrder":"block-direct-proxy","unknownField":true}"#,
        r#"{"FakeDNS":true,"FakeDns":false}"#,
        r#"{"RemoteDNSType":"DoT","RemoteDNSDomain":"tls://1.1.1.1"}"#,
    ] {
        for op in ["routingOverview", "routingCheck"] {
            let mut payload = json!({"policyVersion": 1, "profile": bad_profile});
            if op == "routingCheck" {
                payload["target"] = json!("a.test");
            }
            let (status, resp) = handle.call(op, payload);
            assert_eq!(
                status, ELARNI_STATUS_PARSE_ERROR,
                "{op} accepted malformed profile {bad_profile}: {resp}"
            );
        }
    }

    // Legacy v1 requests retain backward compatibility for third-party extra fields.
    let (v1_status, _) = handle.call(
        "routingOverview",
        json!({"profile": r#"{"RouteOrder":"block-direct-proxy","UseTags":true}"#}),
    );
    assert_eq!(v1_status, ELARNI_STATUS_OK);

    // (b) routesV2 with one Direct CIDR, domainStrategy omitted (None), and dnsServers omitted ([])
    //     defaults to AsIs + scaffold resolver 1.1.1.1 identically to compiler.rs:1600 / model.rs:1157.
    let routes_v2 = json!({
        "version": 2,
        "rules": [{
            "id": "r-direct-cidr",
            "target": {"kind": "direct"},
            "domains": [],
            "ips": ["192.0.2.0/24"],
            "origin": {"kind": "custom", "index": 0},
        }],
    });
    let (status, ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": routes_v2}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{ov}");
    assert_eq!(ov["domainStrategy"], "AsIs");
    assert_eq!(ov["networkNote"], "AsIs");
    assert_eq!(ov["dns"]["preliminaryLookupPossible"], false);
    assert_eq!(ov["dns"]["resolvers"].as_array().unwrap().len(), 1);
    assert_eq!(ov["dns"]["resolvers"][0]["type"], "DoU");
    assert_eq!(ov["dns"]["resolvers"][0]["address"], "1.1.1.1");
    assert_eq!(ov["dns"]["resolvers"][0]["forced"], true);

    let (status, chk) = handle.call(
        "routingCheck",
        json!({"policyVersion": 1, "routesV2": routes_v2, "target": "example.test"}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{chk}");
    assert_eq!(chk["note"], Value::Null);
    assert_eq!(chk["uncertain"], false);
    assert_eq!(chk["dns"]["preliminaryLookup"], false);
    assert_eq!(chk["dns"]["resolvers"], json!([0]));
}

#[test]
fn policy_explain_round2_regressions_dns_creds_snapshot_order_scoped_dns_geoip_and_cidr_perf() {
    let handle = Handle::new();
    let secret = "r2-fixture-secret-xyz";
    let cred_url = format!("https://user:{secret}@resolver.test/dns-query");

    // R2 #1 (P1): Embedded profiles must reject credentials in DoU rows AND malformed legacy DoH
    // URLs (e.g. fragment) even when explicit DnsLookups replaces legacy DNS fields.
    let bad_embedded_profiles = [
        json!({
            "DnsLookups": {
                "Version": 1,
                "Resolvers": [{
                    "Type": "DoU",
                    "IP": "192.0.2.1",
                    "Url": cred_url,
                }],
            },
        }),
        json!({
            "RemoteDNSType": "DoU",
            "RemoteDNSIP": "192.0.2.1",
            "RemoteDNSDomain": cred_url,
        }),
        json!({
            "RemoteDNSType": "DoH",
            "RemoteDNSDomain": "https://dns.example/dns-query#frag",
            "DnsLookups": {
                "Version": 1,
                "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}],
            },
        }),
        json!({
            "DomesticDNSType": "DoH",
            "DomesticDNSDomain": "https://dns.example/dns-query#frag",
            "DnsLookups": {
                "Version": 1,
                "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}],
            },
        }),
    ];
    for prof in bad_embedded_profiles {
        let prof_str = prof.to_string();
        for op in ["routingOverview", "routingCheck"] {
            let mut payload = json!({"policyVersion": 1, "profile": prof_str});
            if op == "routingCheck" {
                payload["target"] = json!("example.test");
            }
            let (status, resp) = handle.call(op, payload);
            assert_eq!(status, ELARNI_STATUS_PARSE_ERROR, "{op} {prof}: {resp}");
            assert!(!resp.to_string().contains(secret), "{op} echoed secret");
        }
    }

    // R2 #2 (P1): Without a catalog, snapshot member identity must be 100% order-independent and
    // must never substitute array index for an omitted slot.
    let routes_group_slot = json!({
        "version": 2,
        "rules": [{
            "id": "r-grp",
            "target": {"kind": "group", "slot": 0},
            "domains": ["domain:media.test"],
            "ips": [],
            "origin": {"kind": "custom", "index": 0},
        }],
        "fallbackAction": "proxy",
    });
    let order_a = json!([
        {"memberId": "m1", "state": "unavailable"},
        {"slot": 0, "state": "active"},
    ]);
    let order_b = json!([
        {"slot": 0, "state": "active"},
        {"memberId": "m1", "state": "unavailable"},
    ]);
    let (st_a, chk_a) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1,
            "routesV2": routes_group_slot,
            "runtimeSnapshot": {
                "version": 1,
                "groups": [{"slot": 0, "generation": 1, "state": "ready", "activeSlot": 0, "members": order_a}],
            },
            "target": "media.test",
        }),
    );
    let (st_b, chk_b) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1,
            "routesV2": routes_group_slot,
            "runtimeSnapshot": {
                "version": 1,
                "groups": [{"slot": 0, "generation": 1, "state": "ready", "activeSlot": 0, "members": order_b}],
            },
            "target": "media.test",
        }),
    );
    assert_eq!(st_a, ELARNI_STATUS_OK, "{chk_a}");
    assert_eq!(st_b, ELARNI_STATUS_OK, "{chk_b}");
    assert_eq!(chk_a, chk_b, "snapshot member order changed decision");
    assert_eq!(
        chk_a["decision"]["actualChoice"]["kind"], "groupMember",
        "{chk_a}"
    );
    assert_eq!(
        chk_a["decision"]["actualChoice"]["member"]["slot"], 0,
        "{chk_a}"
    );
    assert_eq!(
        chk_a["decision"]["actualChoice"]["member"]["state"], "active",
        "{chk_a}"
    );
    assert_eq!(chk_a["decision"]["target"]["state"], "ready", "{chk_a}");
    assert_eq!(chk_a["decision"]["target"]["blocked"], false, "{chk_a}");

    // R2 #4 (P1): Scoped IP-literal DoU resolver 192.0.2.4 inside Direct 192.0.2.0/24 must agree
    // with compileOutbound (pinned to elarni-proxy before Direct 192.0.2.0/24; blocked on HTTP-only
    // default proxy that carries no UDP).
    let scoped_routes = json!({
        "version": 2,
        "rules": [{
            "id": "r-direct-cidr",
            "target": {"kind": "direct"},
            "domains": [],
            "ips": ["192.0.2.0/24"],
            "origin": {"kind": "custom", "index": 0},
        }],
        "fallbackAction": "proxy",
        "domainStrategy": "IPIfNonMatch",
        "dnsPolicy": {
            "remote": {"address": "192.0.2.1"},
            "domestic": {"address": "192.0.2.2"},
            "lookups": [
                {"address": "192.0.2.1"},
                {"address": "192.0.2.2"},
                {"address": "https://192.0.2.3/dns-query"},
                {"address": "192.0.2.4", "domains": ["domain:lan.test"]},
            ],
        },
    });
    let (ov_st, ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": scoped_routes}),
    );
    assert_eq!(ov_st, ELARNI_STATUS_OK, "{ov}");
    assert_eq!(ov["dns"]["resolvers"][3]["route"]["kind"], "proxy");
    assert_eq!(ov["dns"]["resolvers"][3]["forced"], true);

    let (co_st, compiled) = handle.call(
        "compileOutbound",
        json!({
            "policyVersion": 1,
            "outbound": {
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "edge.example.com",
                        "port": 443,
                        "users": [{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none"}]
                    }]
                },
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "edge.example.com"}}
            },
            "routesV2": scoped_routes,
            "socksPort": 1080,
            "tunMtu": 1500,
        }),
    );
    assert_eq!(co_st, ELARNI_STATUS_OK, "{compiled}");
    let cfg: Value = serde_json::from_str(compiled["configUtf8"].as_str().unwrap()).unwrap();
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    let pin_pos = rules
        .iter()
        .position(|r| {
            r["inboundTag"] == json!(["elarni-dns-client"])
                && r["ip"] == json!(["192.0.2.4"])
                && r["outboundTag"] == "elarni-proxy"
        })
        .expect("compileOutbound must pin scoped resolver 192.0.2.4 to elarni-proxy");
    let direct_pos = rules
        .iter()
        .position(|r| r["ip"] == json!(["192.0.2.0/24"]) && r["outboundTag"] == "elarni-direct")
        .expect("Direct CIDR rule missing");
    assert!(
        pin_pos < direct_pos,
        "scoped resolver pin ({pin_pos}) must precede Direct CIDR ({direct_pos})"
    );
    // HTTP-only default proxy (no UDP) forces plain-IP DoU to block (matching compiler.rs:5096).
    let (ov_http_st, ov_http) = handle.call(
        "routingOverview",
        json!({
            "policyVersion": 1,
            "routesV2": scoped_routes,
            "defaultProxy": {"kind": "node", "carriesUdp": false},
        }),
    );
    assert_eq!(ov_http_st, ELARNI_STATUS_OK, "{ov_http}");
    assert_eq!(ov_http["dns"]["resolvers"][3]["route"]["kind"], "block");
    assert_eq!(ov_http["dns"]["resolvers"][3]["forced"], true);

    // R2 #7 (P2): Unread inverted GeoIP coverage must not assert complete/never when the later
    // rule adds another inverted GeoIP list (whose address families are unknown).
    let geoip_rules = json!({
        "version": 2,
        "rules": [
            {
                "id": "r-direct-not-ru",
                "target": {"kind": "direct"},
                "domains": [],
                "ips": ["geoip:!ru"],
                "origin": {"kind": "custom", "index": 0},
            },
            {
                "id": "r-block-not-ru-private",
                "target": {"kind": "block"},
                "domains": [],
                "ips": ["geoip:!ru", "geoip:!private"],
                "origin": {"kind": "custom", "index": 1},
            },
        ],
        "fallbackAction": "proxy",
    });
    let (g_st, g_ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": geoip_rules}),
    );
    assert_eq!(g_st, ELARNI_STATUS_OK, "{g_ov}");
    let g_overlaps = g_ov["overlaps"].as_array().unwrap();
    let ru_overlap = g_overlaps
        .iter()
        .find(|o| o["ruleId"] == "r-block-not-ru-private" && o["normalizedMatcher"] == "geoip:!ru")
        .expect("expected overlap entry for identical unread geoip:!ru");
    assert_eq!(ru_overlap["complete"], false, "{ru_overlap}");
    assert_eq!(ru_overlap["never"], false, "{ru_overlap}");

    // Control: identical unread inverted sets [geoip:!ru] -> [geoip:!ru] share exact address
    // families and remain provably shadowed (complete: true, never: true).
    let same_geoip_rules = json!({
        "version": 2,
        "rules": [
            {
                "id": "r-direct-not-ru",
                "target": {"kind": "direct"},
                "domains": [],
                "ips": ["geoip:!ru"],
                "origin": {"kind": "custom", "index": 0},
            },
            {
                "id": "r-block-not-ru",
                "target": {"kind": "block"},
                "domains": [],
                "ips": ["geoip:!ru"],
                "origin": {"kind": "custom", "index": 1},
            },
        ],
        "fallbackAction": "proxy",
    });
    let (sg_st, sg_ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": same_geoip_rules}),
    );
    assert_eq!(sg_st, ELARNI_STATUS_OK, "{sg_ov}");
    assert_eq!(sg_ov["overlaps"][0]["complete"], true, "{sg_ov}");
    assert_eq!(sg_ov["overlaps"][0]["never"], true, "{sg_ov}");

    // With loaded GeoIP fixture (IPv4-only RU + IPv6-only PRIVATE), 2001:db8::1 reaches Block
    // and overlap reports never: false.
    let v4_ru_v6_priv_dir = TempDir::new("r2-v4-ru-v6-priv");
    let v4_ru_v6_priv_path = v4_ru_v6_priv_dir.write(
        "geoip.dat",
        &file(&[
            ip("RU", &[cidr("198.51.100.0", 24)], false),
            ip("PRIVATE", &[cidr("fc00::", 7)], false),
        ]),
    );
    let (gl_st, gl_ov) = handle.call(
        "routingOverview",
        json!({
            "policyVersion": 1,
            "routesV2": geoip_rules,
            "files": {"networks": v4_ru_v6_priv_path},
        }),
    );
    assert_eq!(gl_st, ELARNI_STATUS_OK, "{gl_ov}");
    for o in gl_ov["overlaps"].as_array().unwrap() {
        assert_eq!(o["never"], false, "IPv6 2001:db8::1 must reach Block: {o}");
    }
    let (gl_chk_st, gl_chk) = handle.call(
        "routingCheck",
        json!({
            "policyVersion": 1,
            "routesV2": geoip_rules,
            "files": {"networks": v4_ru_v6_priv_path},
            "target": "2001:db8::1",
        }),
    );
    assert_eq!(gl_chk_st, ELARNI_STATUS_OK, "{gl_chk}");
    assert_eq!(gl_chk["decision"]["target"]["kind"], "block", "{gl_chk}");
    assert_eq!(
        gl_chk["decision"]["actualChoice"]["kind"], "block",
        "{gl_chk}"
    );

    // R2 Perf (P2): 16,000 inverted CIDRs after an unrelated preceding domain rule must run in
    // O(N log N) (sub-second), not O(N^2) (previously >6s in release).
    let mut inverted_cidrs = Vec::with_capacity(16_000);
    for i in 0u32..16_000 {
        let a = 10 + ((i >> 16) & 0xff);
        let b = (i >> 8) & 0xff;
        let c = i & 0xff;
        inverted_cidrs.push(format!("!{a}.{b}.{c}.0/24"));
    }
    let perf_routes = json!({
        "version": 2,
        "rules": [
            {
                "id": "r-dom",
                "target": {"kind": "direct"},
                "domains": ["domain:unrelated.test"],
                "ips": [],
                "origin": {"kind": "custom", "index": 0},
            },
            {
                "id": "r-inv-cidrs",
                "target": {"kind": "block"},
                "domains": [],
                "ips": inverted_cidrs,
                "origin": {"kind": "custom", "index": 1},
            },
        ],
        "fallbackAction": "proxy",
    });
    let started = WorkClock::start();
    let (p_st, p_ov) = handle.call(
        "routingOverview",
        json!({"policyVersion": 1, "routesV2": perf_routes}),
    );
    let elapsed = started.elapsed();
    assert_eq!(p_st, ELARNI_STATUS_OK, "{p_ov}");
    assert_eq!(p_ov["overlaps"], json!([]));
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "16,000 inverted CIDRs took {:?} (expected non-quadratic O(N log N))",
        elapsed
    );
}
