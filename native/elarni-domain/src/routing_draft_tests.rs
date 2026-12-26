//! Pin tests, live FFI contract tests, performance check, and strict FFI shape rejection tests
//! for `routingDraft` (`normalize`, `describe`, `undo`, `matchPending`).

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_RESPONSE_TOO_LARGE,
    ElarniStatus,
};
use crate::test_support::{WorkClock, assert_golden, ffi, fixture_text};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/routing_changes.json"
);

const FIXTURE_ABOUT: &str = "Golden cross-platform contract cases for routingDraft (normalize, \
    describe, undo, matchPending). Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p \
    elarni-domain routing_changes_fixture.";

fn call(payload: Value) -> (ElarniStatus, Value) {
    ffi("routingDraft", payload)
}

fn base_profile() -> Value {
    json!({
        "Name": "Home",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "BlockSites": ["geosite:category-ads"],
        "DirectSites": ["domain:ru", "full:intranet.example"],
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"],
        "ProxyIp": [],
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://dns.example/dns-query",
        "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "77.88.8.8",
        "DnsHosts": {"router.lan": "192.168.1.1"},
        "UseChunkFiles": "true",
        "FakeDNS": "false",
        "ProviderNote": {"from": "subscription", "keep": [1, 2]},
        "ManagedSources": [
            {"id": "a", "url": "https://first.example/ads.txt", "destination": "block", "matchMode": "subdomains"},
            {"id": "b", "url": "https://second.example/ru.txt", "destination": "direct", "matchMode": "subdomains"},
            {"id": "c", "url": "https://third.example/proxy.txt", "destination": "proxy", "matchMode": "exact"}
        ]
    })
}

fn multi_change_after() -> Value {
    json!({
        "Name": "Away",
        "RouteOrder": "block-proxy-direct",
        "GlobalProxy": "false",
        "BlockSites": [],
        "DirectSites": ["full:intranet.example", "domain:example.org", "geosite:youtube"],
        "DirectIp": ["geoip:ru"],
        "ProxySites": [],
        "ProxyIp": [],
        "RemoteDNSType": "DoU",
        "RemoteDNSDomain": "https://dns.example/dns-query",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "77.88.8.8",
        "DnsHosts": {"router.lan": "192.168.1.1"},
        "UseChunkFiles": "true",
        "FakeDNS": "false",
        "ProviderNote": {"from": "edited", "keep": [1, 2, 3]},
        "ManagedSources": [
            {"id": "c", "url": "https://third.example/proxy.txt", "destination": "proxy", "matchMode": "exact"},
            {"id": "a", "url": "https://first.example/ads.txt", "destination": "block", "matchMode": "exact"},
            {"id": "b", "url": "https://second.example/ru.txt", "destination": "proxy", "matchMode": "subdomains"},
            {"id": "d", "url": "https://fourth.example/dns.txt", "destination": "dns", "matchMode": "subdomains"}
        ]
    })
}

fn resolver_row(
    kind: Option<&str>,
    ip: &str,
    url: &str,
    domains: Option<&[&str]>,
    lists: &[&str],
) -> Value {
    json!({
        "type": kind,
        "ip": ip,
        "url": url,
        "domains": domains,
        "lists": lists,
    })
}

fn fixture_cases() -> Vec<(&'static str, Value)> {
    let base = base_profile();
    let multi_after = multi_change_after();
    let (saved, edited) = policy_drafts();
    // One rule was added to a profile that had no policy.
    let first_rule: WireDraft = {
        let mut rules = ["block", "direct", "proxy"].map(builtin).to_vec();
        rules.extend(
            [("a", "block"), ("b", "direct"), ("c", "proxy")]
                .map(|(id, action)| managed(id, to(action))),
        );
        rules.push(custom(
            "work",
            &["domain:corp.example"],
            &[],
            to_group("work"),
        ));
        (base.clone(), policy(&rules))
    };

    let dns_lookups_after = json!({
        "Name": "Away",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "BlockSites": ["geosite:category-ads"],
        "DirectSites": ["domain:ru", "full:intranet.example"],
        "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"],
        "ProxyIp": [],
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://dns.example/dns-query",
        "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "77.88.8.8",
        "DomesticDNSDomains": [],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoH", "Url": "https://dns.example/dns-query", "IP": "192.0.2.53"},
                {"Type": "DoU", "IP": "77.88.8.8"},
                {"Type": "DoU", "IP": "203.0.113.53", "Domains": ["full:corp.example"]}
            ]
        },
        "DnsHosts": {"router.lan": "192.168.1.1"},
        "UseChunkFiles": "true",
        "FakeDNS": "false",
        "ProviderNote": {"from": "subscription", "keep": [1, 2]},
        "ManagedSources": base["ManagedSources"].clone()
    });

    let identical_endpoint_before = json!({
        "ManagedSources": [
            {"id": "l1", "url": "https://lists.example/l1", "destination": "dns", "matchMode": "subdomains"},
            {"id": "l2", "url": "https://lists.example/l2", "destination": "dns", "matchMode": "subdomains"},
            {"id": "l3", "url": "https://lists.example/l3", "destination": "dns", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "127.0.0.1"},
                {"Type": "DoU", "IP": "127.0.0.2", "Domains": ["domain:x.example"], "Lists": ["l1"]},
                {"Type": "DoU", "IP": "127.0.0.2", "Domains": ["domain:y.example"], "Lists": ["l2", "l3"]}
            ]
        }
    });
    let identical_endpoint_after = json!({
        "ManagedSources": [
            {"id": "l1", "url": "https://lists.example/l1", "destination": "dns", "matchMode": "subdomains"},
            {"id": "l2", "url": "https://lists.example/l2", "destination": "dns", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "127.0.0.1"},
                {"Type": "DoU", "IP": "127.0.0.2", "Domains": ["domain:y.example", "domain:z.example"], "Lists": ["l2"]},
                {"Type": "DoU", "IP": "127.0.0.2", "Domains": ["domain:x.example"], "Lists": ["l1"]}
            ]
        }
    });

    let edited_owner_before = json!({
        "ManagedSources": [
            {"id": "corp", "url": "https://lists.example/corp", "destination": "dns", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "127.0.0.1"},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": []},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["full:internal.lan"], "Lists": ["corp"]}
            ]
        }
    });
    let edited_owner_after = json!({
        "ManagedSources": [],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "127.0.0.1"},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": []},
                {"Type": "DoU", "IP": "127.0.0.4", "Domains": ["full:internal.lan"]}
            ]
        }
    });

    vec![
        // normalize
        (
            "normalize: trims deduplicates drops legacy aliases and preserves unknown keys",
            json!({
                "op": "normalize",
                "profile": {
                    "Name": "Legacy",
                    "RouteOrder": "DIRECT-BLOCK-PROXY",
                    "GlobalProxy": "true",
                    "BlockSites": [" geosite:ads ", "", "geosite:ads", "keyword:track"],
                    "DirectSites": ["domain:ru", " domain:ru ", "  ", "full:bank.ru"],
                    "ProxyIp": [" 10.0.0.0/8 ", "10.0.0.0/8"],
                    "RemoteDNSIP": "",
                    "RemoteDns": "9.9.9.9",
                    "DomesticDNSIp": "77.88.8.8",
                    "DomesticDns": "8.8.8.8",
                    "FakeDns": "true",
                    "GeositeHash": "abc123",
                    "ProviderNote": {"keep": [1, 2]}
                }
            }),
        ),
        (
            "normalize: invalid route order and global proxy resolve to defaults and null",
            json!({
                "op": "normalize",
                "profile": {
                    "RouteOrder": "block-block-proxy",
                    "GlobalProxy": "maybe",
                    "RemoteDNSIP": "1.1.1.1",
                    "RemoteDns": "9.9.9.9",
                    "FakeDNS": false,
                    "FakeDns": true
                }
            }),
        ),
        (
            "normalize: bool false global proxy and newline string rule list",
            json!({
                "op": "normalize",
                "profile": {
                    "GlobalProxy": false,
                    "DirectSites": " domain:ru \n\ndomain:ru\nfull:a.example\n"
                }
            }),
        ),
        // describe
        (
            "describe: no change after open and save",
            json!({"op": "describe", "before": base, "after": base}),
        ),
        (
            "describe: no change on key-reordered nested objects and managed sources",
            json!({
                "op": "describe",
                "before": {
                    "DnsHosts": {"a.lan": "1.1.1.1", "b.lan": "2.2.2.2"},
                    "ManagedSources": [
                        {"destination": "block", "id": "m1", "matchMode": "subdomains", "url": "https://lists.example/a.txt"}
                    ],
                    "ProviderNote": {"a": 1, "b": 2}
                },
                "after": {
                    "DnsHosts": {"a.lan": "1.1.1.1", "b.lan": "2.2.2.2"},
                    "ManagedSources": [
                        {"destination": "block", "id": "m1", "matchMode": "subdomains", "url": "https://lists.example/a.txt"}
                    ],
                    "ProviderNote": {"a": 1, "b": 2}
                }
            }),
        ),
        (
            "describe: no change on duplicate entries inside a single rule list",
            json!({
                "op": "describe",
                "before": {"DirectSites": ["domain:ru", "domain:ru", "full:a.example"]},
                "after": {"DirectSites": ["domain:ru", "full:a.example"]}
            }),
        ),
        (
            "describe: no change on bool vs string decoder flags",
            json!({
                "op": "describe",
                "before": {
                    "GlobalProxy": true,
                    "UseChunkFiles": true,
                    "FakeDNS": false,
                    "FakeDns": true
                },
                "after": {
                    "GlobalProxy": "true",
                    "UseChunkFiles": "true",
                    "FakeDNS": "false",
                    "FakeDns": "true"
                }
            }),
        ),
        (
            "describe: non-flag unknown key bool vs string is a change",
            json!({
                "op": "describe",
                "before": {"CustomFlag": "true"},
                "after": {"CustomFlag": true}
            }),
        ),
        (
            "describe: legacy FakeDns value change maps to keepDomainIdentity",
            json!({
                "op": "describe",
                "before": {"FakeDns": false},
                "after": {"FakeDns": "true"}
            }),
        ),
        (
            "describe: invalid GlobalProxy omits fallback change",
            json!({
                "op": "describe",
                "before": {"GlobalProxy": "false"},
                "after": {"GlobalProxy": "invalid"}
            }),
        ),
        (
            "describe: rule add remove move multi-group and site-vs-ip disambiguation",
            json!({
                "op": "describe",
                "before": {
                    "BlockSites": ["geosite:ads"],
                    "DirectSites": ["192.0.2.1", "domain:ru"],
                    "DirectIp": ["ext:custom.dat:!ru"],
                    "ProxySites": ["geosite:whitelist"],
                    "ProxyIp": ["192.0.2.1"]
                },
                "after": {
                    "BlockSites": ["geosite:whitelist", "192.0.2.1"],
                    "DirectSites": ["domain:example.org"],
                    "DirectIp": ["192.0.2.1"],
                    "ProxySites": ["geosite:whitelist"],
                    "ProxyIp": ["ext:custom.dat:!ru"]
                }
            }),
        ),
        (
            "describe: multi-change profile with rules sources order fallback and settings",
            json!({"op": "describe", "before": base, "after": multi_after}),
        ),
        (
            "describe: DnsLookups collapses all eight DNS keys into one change",
            json!({"op": "describe", "before": base, "after": dns_lookups_after}),
        ),
        (
            "describe: managed source removal alongside edit move add and reorder",
            json!({
                "op": "describe",
                "before": {
                    "ManagedSources": [
                        {"id": "a", "url": "https://first.example/a.txt", "destination": "block", "matchMode": "subdomains"},
                        {"id": "b", "url": "https://second.example/b.txt", "destination": "direct", "matchMode": "subdomains"},
                        {"id": "c", "url": "https://third.example/c.txt", "destination": "proxy", "matchMode": "exact"},
                        {"id": "e", "url": "https://fifth.example/e.txt", "destination": "dns", "matchMode": "exact"}
                    ]
                },
                "after": {
                    "ManagedSources": [
                        {"id": "c", "url": "https://third.example/c.txt", "destination": "proxy", "matchMode": "exact"},
                        {"id": "a", "url": "https://first.example/a.txt", "destination": "block", "matchMode": "exact"},
                        {"id": "b", "url": "https://second.example/b.txt", "destination": "proxy", "matchMode": "subdomains"},
                        {"id": "d", "url": "https://fourth.example/d.txt", "destination": "block", "matchMode": "subdomains"}
                    ]
                }
            }),
        ),
        (
            "describe: setting labels cover all known keys and unknown keys",
            json!({
                "op": "describe",
                "before": {
                    "DnsHosts": {"a.lan": "1.1.1.1"},
                    "DomainStrategy": "AsIs",
                    "DomesticDNSDomains": ["domain:ru"],
                    "DomesticDNSIP": "77.88.8.8",
                    "FakeDNS": "false",
                    "GeoipUrl": "https://a/geoip.dat",
                    "Geositeurl": "https://a/geosite.dat",
                    "Name": "Before",
                    "ProviderTag": "v1",
                    "RemoteDNSIP": "1.1.1.1",
                    "UseChunkFiles": "true"
                },
                "after": {
                    "DnsHosts": {"a.lan": "1.1.1.2"},
                    "DomainStrategy": "IPOnDemand",
                    "DomesticDNSDomains": ["domain:cn"],
                    "DomesticDNSIP": "8.8.8.8",
                    "FakeDNS": "true",
                    "GeoipUrl": "https://b/geoip.dat",
                    "Geositeurl": "https://b/geosite.dat",
                    "Name": "After",
                    "ProviderTag": "v2",
                    "RemoteDNSIP": "9.9.9.9",
                    "UseChunkFiles": "false"
                }
            }),
        ),
        // undo
        (
            "undo: rule add drops rule from target list",
            json!({
                "op": "undo",
                "before": base,
                "after": multi_after,
                "changeId": "rule:add:DirectSites:domain:example.org"
            }),
        ),
        (
            "undo: rule remove restores rule at original index",
            json!({
                "op": "undo",
                "before": base,
                "after": multi_after,
                "changeId": "rule:remove:DirectSites:domain:ru"
            }),
        ),
        (
            "undo: rule move drops from target and restores at original index",
            json!({
                "op": "undo",
                "before": base,
                "after": multi_after,
                "changeId": "rule:move:ProxySites->DirectSites:geosite:youtube"
            }),
        ),
        (
            "undo: duplicate rule add removes all copies cleanly",
            json!({
                "op": "undo",
                "before": {"DirectSites": ["domain:keep.example"]},
                "after": {"DirectSites": ["domain:new.example", "domain:keep.example", "domain:new.example"]},
                "changeId": "rule:add:DirectSites:domain:new.example"
            }),
        ),
        (
            "undo: unknown provider key restored on undo",
            json!({
                "op": "undo",
                "before": base,
                "after": multi_after,
                "changeId": "setting:ProviderNote"
            }),
        ),
        (
            "describe: explicit null DnsLookups groups legacy DNS edits into dnsLookups",
            json!({
                "op": "describe",
                "before": {
                    "Name": "NullLookups",
                    "DnsLookups": null,
                    "RemoteDNSIP": "1.1.1.1",
                    "DomesticDNSIP": "77.88.8.8",
                },
                "after": {
                    "Name": "NullLookups",
                    "DnsLookups": null,
                    "RemoteDNSIP": "8.8.8.8",
                    "DomesticDNSIP": "9.9.9.9",
                },
            }),
        ),
        (
            "undo: DnsLookups change resets all eight DNS keys leaving other settings",
            json!({
                "op": "undo",
                "before": base,
                "after": dns_lookups_after,
                "changeId": "setting:dnsLookups"
            }),
        ),
        (
            "undo: explicit null DnsLookups resets all eight DNS keys",
            json!({
                "op": "undo",
                "before": {
                    "Name": "NullLookups",
                    "DnsLookups": null,
                    "RemoteDNSIP": "1.1.1.1",
                    "DomesticDNSIP": "77.88.8.8",
                },
                "after": {
                    "Name": "NullLookups",
                    "DnsLookups": null,
                    "RemoteDNSIP": "8.8.8.8",
                    "DomesticDNSIP": "9.9.9.9",
                },
                "changeId": "setting:dnsLookups"
            }),
        ),
        (
            "undo: managed source add when absent from before removes ManagedSources key",
            json!({
                "op": "undo",
                "before": {"Name": "Plain"},
                "after": {
                    "Name": "Plain",
                    "ManagedSources": [
                        {"id": "added-1", "url": "https://lists.example/new.txt", "destination": "block", "matchMode": "exact"}
                    ]
                },
                "changeId": "source:add:added-1"
            }),
        ),
        (
            "undo: managed source edit preserves current reordered position in place",
            json!({
                "op": "undo",
                "before": base,
                "after": multi_after,
                "changeId": "source:edit:a"
            }),
        ),
        (
            "undo: managed sources order restores common sources in place keeping added source",
            json!({
                "op": "undo",
                "before": {
                    "ManagedSources": [
                        {"id": "a", "url": "https://a.example/a.txt", "destination": "block", "matchMode": "subdomains"},
                        {"id": "b", "url": "https://b.example/b.txt", "destination": "direct", "matchMode": "subdomains"}
                    ]
                },
                "after": {
                    "ManagedSources": [
                        {"id": "new", "url": "https://new.example/n.txt", "destination": "proxy", "matchMode": "exact"},
                        {"id": "b", "url": "https://b.example/b.txt", "destination": "direct", "matchMode": "exact"},
                        {"id": "a", "url": "https://a.example/a.txt", "destination": "block", "matchMode": "subdomains"}
                    ]
                },
                "changeId": "source:order"
            }),
        ),
        (
            "undo: managed source remove restores DnsLookups owner with identical endpoints and unchanged sibling",
            json!({
                "op": "undo",
                "before": identical_endpoint_before,
                "after": identical_endpoint_after,
                "changeId": "source:remove:l3"
            }),
        ),
        (
            "undo: managed source remove restores DnsLookups owner when owner endpoint edited and sibling unchanged",
            json!({
                "op": "undo",
                "before": edited_owner_before,
                "after": edited_owner_after,
                "changeId": "source:remove:corp"
            }),
        ),
        // matchPending
        (
            "matchPending: identical endpoints with different lists reordered",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l1"]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l2", "l3"])
                ],
                "next": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l2", "l3"]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l1"])
                ]
            }),
        ),
        (
            "matchPending: undo restoring a removed identical endpoint leaves the text with the row whose own list came first",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l2", "l3", "l1"])
                ],
                "next": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l1"]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l2", "l3"])
                ]
            }),
        ),
        (
            "matchPending: undo of a list moved between identical endpoints leaves each text with its row",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&["full:one.example"]), &["l2"]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l1"])
                ],
                "next": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &["l1", "l2"]),
                    resolver_row(Some("DoU"), "127.0.0.2", "", Some(&[]), &[])
                ]
            }),
        ),
        (
            "matchPending: undo restoring removed identical endpoint does not clone pending text",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["full:corp.example"]), &[])
                ],
                "next": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&[]), &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["full:corp.example"]), &[])
                ]
            }),
        ),
        (
            "matchPending: scope toggle preserves pending via unique endpoint fallback",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", None, &[])
                ],
                "next": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&[]), &[])
                ]
            }),
        ),
        (
            "matchPending: list edit with same scope falls back to exact scope match",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:a.example"]), &["l1"]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:b.example"]), &["l2"])
                ],
                "next": [
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:b.example"]), &["l2", "l3"]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:a.example"]), &["l1"])
                ]
            }),
        ),
        (
            "matchPending: ambiguous identical endpoints without scope match stay unmatched",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:a.example"]), &["l1"]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:b.example"]), &["l2"])
                ],
                "next": [
                    resolver_row(Some("DoU"), "8.8.8.8", "", None, &[]),
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[])
                ]
            }),
        ),
        (
            "matchPending: inserted duplicate row preserves original same-index owner",
            json!({
                "op": "matchPending",
                "previous": [
                    resolver_row(Some("DoU"), "1.1.1.1", "", None, &[]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:a.example"]), &["l1"])
                ],
                "next": [
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:a.example"]), &["l1"]),
                    resolver_row(Some("DoU"), "8.8.8.8", "", Some(&["domain:a.example"]), &["l1"])
                ]
            }),
        ),
        (
            "describe: policy rules, lists that go to a server or group, and their order",
            describe_payload(&saved, &edited),
        ),
        (
            "undo: a list that moved to a server goes back to its group",
            undo_payload(&saved, &edited, "source:move:b"),
        ),
        (
            "undo: a removed policy rule goes back to its place",
            undo_payload(&saved, &edited, "custom:remove:gone"),
        ),
        (
            "undo: the policy goes with the only rule that needed it",
            undo_payload(&(base, Value::Null), &first_rule, "custom:add:work"),
        ),
    ]
}

const KEY_REORDER_CASE: &str =
    "describe: no change on key-reordered nested objects and managed sources";

#[test]
fn routing_changes_fixture_matches_the_library() {
    let mut seen_names = HashSet::new();
    let mut expected_cases = Vec::new();

    for (name, payload) in fixture_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        let (status, response) = call(payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], json!(1), "{name}");

        // Invariants on describe and matchPending fixture cases.
        if payload["op"] == "describe" {
            let changes = response["changes"].as_array().unwrap();
            let mut ids = HashSet::new();
            for change in changes {
                let id = change["id"].as_str().expect("change id");
                assert!(ids.insert(id), "{name}: duplicate change id {id}");
            }
        }
        if payload["op"] == "matchPending" {
            let prev_len = payload["previous"].as_array().unwrap().len();
            let next_len = payload["next"].as_array().unwrap().len();
            let matches = response["matches"].as_array().unwrap();
            assert_eq!(matches.len(), next_len, "{name}");
            let mut used = HashSet::new();
            for entry in matches {
                if let Some(idx) = entry.as_u64() {
                    let idx = idx as usize;
                    assert!(idx < prev_len, "{name}: match {idx} out of bounds");
                    assert!(
                        used.insert(idx),
                        "{name}: duplicate previous index {idx} in matches {matches:?}"
                    );
                } else {
                    assert!(entry.is_null(), "{name}: non-int/non-null match {entry}");
                }
            }
        }

        expected_cases.push(json!({
            "name": name,
            "operation": "routingDraft",
            "payload": payload,
            "response": response,
        }));
    }

    // Keep a genuinely key-reordered `after` object in the fixture JSON text so
    // insertion-order-preserving parsers (Dart) exercise real reordered keys.
    let sorted_after = concat!(
        r#""after":{"DnsHosts":{"a.lan":"1.1.1.1","b.lan":"2.2.2.2"},"#,
        r#""ManagedSources":[{"destination":"block","id":"m1","matchMode":"subdomains","url":"https://lists.example/a.txt"}],"#,
        r#""ProviderNote":{"a":1,"b":2}}"#
    );
    let reordered_after = concat!(
        r#""after":{"ProviderNote":{"b":2,"a":1},"#,
        r#""ManagedSources":[{"url":"https://lists.example/a.txt","matchMode":"subdomains","id":"m1","destination":"block"}],"#,
        r#""DnsHosts":{"b.lan":"2.2.2.2","a.lan":"1.1.1.1"}}"#
    );
    let text = fixture_text(
        &[("about", json!(FIXTURE_ABOUT))],
        &[("cases", &expected_cases)],
        1,
    );
    let reorder_line = text
        .lines()
        .find(|line| line.contains(KEY_REORDER_CASE))
        .unwrap();
    assert!(
        reorder_line.contains(sorted_after),
        "expected sorted key-reorder needle in fixture line"
    );
    let reordered_line = reorder_line.replacen(sorted_after, reordered_after, 1);
    let expected_text = text.replacen(reorder_line, &reordered_line, 1);
    assert_golden(FIXTURE, &expected_text, "routing_changes_fixture", |case| {
        call(case["payload"].clone())
    });
}

/// A draft on the wire: the profile and its policy, null while it has none.
type WireDraft = (Value, Value);

fn describe_payload(before: &WireDraft, after: &WireDraft) -> Value {
    let mut payload = json!({"op": "describe", "before": before.0, "after": after.0});
    for (key, policy) in [("beforePolicy", &before.1), ("afterPolicy", &after.1)] {
        if !policy.is_null() {
            payload[key] = policy.clone();
        }
    }
    payload
}

fn described(before: &WireDraft, after: &WireDraft) -> Vec<Value> {
    let (status, response) = call(describe_payload(before, after));
    assert_eq!(status, ELARNI_STATUS_OK, "{response}");
    response["changes"].as_array().unwrap().clone()
}

fn undo_payload(before: &WireDraft, after: &WireDraft, id: &str) -> Value {
    let mut payload = describe_payload(before, after);
    payload["op"] = json!("undo");
    payload["changeId"] = json!(id);
    payload
}

fn undone(before: &WireDraft, after: &WireDraft, id: &str) -> WireDraft {
    let (status, response) = call(undo_payload(before, after, id));
    assert_eq!(status, ELARNI_STATUS_OK, "undo {id}: {response}");
    (response["profile"].clone(), response["policy"].clone())
}

fn builtin(action: &str) -> Value {
    json!({"kind": "builtin", "action": action})
}

fn custom(id: &str, domains: &[&str], ips: &[&str], target: Value) -> Value {
    json!({"kind": "custom", "id": id, "domains": domains, "ips": ips, "target": target})
}

fn managed(id: &str, target: Value) -> Value {
    json!({"kind": "managed", "sourceId": id, "target": target})
}

fn to(action: &str) -> Value {
    json!({"kind": action})
}

fn to_group(id: &str) -> Value {
    json!({"kind": "group", "groupId": id})
}

fn to_server(id: &str) -> Value {
    json!({"kind": "server", "server": {"subscriptionId": "s", "nodeId": id}})
}

fn policy(rules: &[Value]) -> Value {
    json!({"version": 1, "rules": rules})
}

/// The stored draft of `base_profile` with a policy, and an edit of every part of it.
fn policy_drafts() -> (WireDraft, WireDraft) {
    let mut before = base_profile();
    before["ManagedSources"][1]["destination"] = json!("block");
    let before_policy = policy(&[
        builtin("block"),
        custom(
            "office",
            &["domain:corp.example"],
            &["10.0.0.0/8"],
            to_group("work"),
        ),
        builtin("direct"),
        custom("gone", &["full:old.example"], &[], to_server("n1")),
        builtin("proxy"),
        managed("a", to("block")),
        managed("b", to_group("work")),
        managed("c", to("proxy")),
        custom("tv", &["geosite:netflix"], &[], to("direct")),
    ]);
    let mut after = before.clone();
    after["RouteOrder"] = json!("direct-block-proxy");
    after["DirectSites"] = json!(["domain:ru"]);
    after["ManagedSources"] = json!([
        {"id": "a", "url": "https://first.example/ads.txt", "destination": "dns", "matchMode": "subdomains"},
        {"id": "b", "url": "https://second.example/ru.txt", "destination": "block", "matchMode": "exact"},
        {"id": "d", "url": "https://fourth.example/new.txt", "destination": "block", "matchMode": "exact"}
    ]);
    let after_policy = policy(&[
        builtin("direct"),
        custom(
            "office",
            &["domain:corp.example", "full:vpn.example"],
            &["10.0.0.0/8"],
            to("proxy"),
        ),
        builtin("block"),
        custom("new", &[], &["192.0.2.0/24"], to_group("work")),
        builtin("proxy"),
        managed("d", to_server("n2")),
        custom("tv", &["geosite:netflix"], &[], to_server("n2")),
        managed("b", to_server("n1")),
    ]);
    ((before, before_policy), (after, after_policy))
}

#[test]
fn independent_undo_drops_only_the_undone_change_and_converges_to_the_saved_draft() {
    let plain = (
        (base_profile(), Value::Null),
        (multi_change_after(), Value::Null),
    );
    let first_policy = {
        let (_, (after, policy)) = policy_drafts();
        ((base_profile(), Value::Null), (after, policy))
    };
    for ((before, after), count) in [(plain, 13), (policy_drafts(), 12), (first_policy, 10)] {
        let changes = described(&before, &after);
        assert_eq!(changes.len(), count, "changes: {changes:#?}");

        // Undoing each individual change removes ONLY that change from the diff.
        for (index, change) in changes.iter().enumerate() {
            let id = change["id"].as_str().unwrap();
            let mut expected = changes.clone();
            expected.remove(index);
            let mut left = described(&before, &undone(&before, &after, id));
            // A custom rule goes by the matchers it has now, which undoing its edit changes.
            for change in expected.iter_mut().chain(&mut left) {
                change.as_object_mut().unwrap().remove("matchers");
            }
            assert_eq!(left, expected, "undoing {id} altered other changes");
        }

        // Undone one by one in either order, they give back what is saved.
        let reversed = changes.iter().rev().collect::<Vec<_>>();
        for order in [changes.iter().collect::<Vec<_>>(), reversed] {
            let mut current = after.clone();
            for change in order {
                current = undone(&before, &current, change["id"].as_str().unwrap());
            }
            assert_eq!(described(&before, &current), [] as [Value; 0]);
            assert_eq!(current, before);
        }
    }
}

#[test]
fn large_five_thousand_rule_list_diffs_in_linear_time() {
    let count = 5_000usize;
    let before_direct: Vec<String> = (0..count).map(|i| format!("domain:s{i}.example")).collect();
    let mut after_direct = before_direct[..count - 2].to_vec();
    after_direct.push("domain:added.example".to_owned());

    let before = json!({
        "RouteOrder": "block-direct-proxy",
        "DirectSites": before_direct,
        "ProxySites": ["domain:keep.example"],
    });
    let after = json!({
        "RouteOrder": "block-direct-proxy",
        "DirectSites": after_direct,
        "ProxySites": ["domain:keep.example", format!("domain:s{}.example", count - 2)],
    });

    let started = WorkClock::start();
    let (status, response) = call(json!({
        "op": "describe",
        "before": before,
        "after": after,
    }));
    let elapsed = started.elapsed();
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(
        response["changes"],
        json!([
            {
                "id": "rule:add:DirectSites:domain:added.example",
                "sign": "+",
                "kind": "ruleAdded",
                "rule": "domain:added.example",
                "to": "direct",
                "network": false
            },
            {
                "id": format!("rule:move:DirectSites->ProxySites:domain:s{}.example", count - 2),
                "sign": "→",
                "kind": "ruleMoved",
                "rule": format!("domain:s{}.example", count - 2),
                "from": "direct",
                "to": "proxy",
                "network": false
            },
            {
                "id": format!("rule:remove:DirectSites:domain:s{}.example", count - 1),
                "sign": "−",
                "kind": "ruleRemoved",
                "rule": format!("domain:s{}.example", count - 1),
                "from": "direct",
                "network": false
            }
        ])
    );
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "5,000-rule describe took {elapsed:?}"
    );
}

#[test]
fn ffi_rejects_malformed_shapes_positional_arrays_externally_tagged_enums_and_unknown_ids() {
    let invalid_payloads = [
        // Non-object top-level payloads and positional arrays.
        json!(null),
        json!([]),
        json!(["normalize", {}]),
        json!(["describe", {}, {}]),
        json!("describe"),
        json!(42),
        json!(true),
        // Missing, non-string, or externally-tagged object `op`.
        json!({}),
        json!({"op": null}),
        json!({"op": 1}),
        json!({"op": {"describe": null}, "before": {}, "after": {}}),
        json!({"op": {"normalize": {}}, "profile": {}}),
        json!({"op": "unknownOp"}),
        // normalize shape violations & unknown fields.
        json!({"op": "normalize"}),
        json!({"op": "normalize", "profile": null}),
        json!({"op": "normalize", "profile": []}),
        json!({"op": "normalize", "profile": "not-an-object"}),
        json!({"op": "normalize", "profile": {}, "extra": 1}),
        // describe shape violations & unknown fields.
        json!({"op": "describe", "before": {}, "after": []}),
        json!({"op": "describe", "before": null, "after": {}}),
        json!({"op": "describe", "before": {}, "after": {}, "extra": true}),
        json!({"op": "describe", "before": {}, "after": {}, "offset": 0}),
        json!({"op": "describe", "before": {}, "after": {}, "limit": 0}),
        json!({"op": "describe", "before": {}, "after": {}, "limit": -1}),
        json!({"op": "describe", "before": {}, "after": {}, "limit": 1.0}),
        json!({"op": "describe", "before": {}, "after": {}, "limit": "10"}),
        json!({"op": "describe", "before": {}, "after": {}, "offset": -1, "limit": 10}),
        json!({"op": "describe", "before": {}, "after": {}, "offset": 1.5, "limit": 10}),
        json!({"op": "describe", "before": {}, "after": {}, "offset": true, "limit": 10}),
        // undo shape violations & unknown fields.
        json!({"op": "undo", "before": {}, "after": {}, "changeId": 123}),
        json!({"op": "undo", "before": {}, "after": {}, "changeId": null}),
        json!({"op": "undo", "before": {}, "after": {}, "changeId": {"order": null}}),
        json!({"op": "undo", "before": [], "after": {}, "changeId": "order"}),
        json!({"op": "undo", "before": {}, "after": [], "changeId": "order"}),
        json!({"op": "undo", "before": {}, "after": {}, "changeId": "order", "extra": 1}),
        // matchPending shape violations, positional row arrays & unknown fields.
        json!({"op": "matchPending", "previous": {}, "next": []}),
        json!({"op": "matchPending", "previous": [], "next": null}),
        json!({"op": "matchPending", "previous": [["DoU", "1.1.1.1", "", null, []]], "next": []}),
        json!({"op": "matchPending", "previous": [], "next": [["DoU", "1.1.1.1", "", null, []]]}),
        json!({"op": "matchPending", "previous": ["bad"], "next": []}),
        json!({"op": "matchPending", "previous": [{"type": "DoU", "ip": "1.1.1.1", "extra": 1}], "next": []}),
        json!({"op": "matchPending", "previous": [], "next": [], "extra": 1}),
    ];

    for payload in invalid_payloads {
        let (status, response) = call(payload.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got {status}: {response}"
        );
        assert_eq!(
            response["code"], "invalidPayload",
            "unexpected code for {payload}: {response}"
        );
    }

    // Unknown changeId in undo returns ELARNI_STATUS_INVALID_ARGUMENT with code "unknownChangeId".
    let (status, response) = call(json!({
        "op": "undo",
        "before": {"Name": "A"},
        "after": {"Name": "B"},
        "changeId": "setting:doesNotExist",
    }));
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(response["code"], "unknownChangeId");
}

#[test]
fn regression_dns_source_undo_provider_collisions_source_order_and_edge_cases() {
    let assert_valid_profile = |profile: &Value, label: &str| {
        let content = serde_json::to_string(profile).unwrap();
        let (status, body) = ffi("decodeRouting", json!({"content": content}));
        assert_eq!(
            status, ELARNI_STATUS_OK,
            "{label}: decodeRouting failed ({status}): {body}"
        );
    };

    // 1a. Undoing an added DNS managed source removes its stale Lists reference and keeps other lists intact.
    let dns_base = json!({
        "Name": "ThreeResolvers",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "ManagedSources": [
            {"id": "m0", "url": "https://lists.example/m0.txt", "destination": "dns", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["domain:ru.example"], "Lists": ["m0"]},
                {"Type": "DoU", "IP": "9.9.9.9", "Domains": ["domain:extra.example"]}
            ]
        }
    });
    let dns_added = json!({
        "Name": "ThreeResolvers",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "ManagedSources": [
            {"id": "m0", "url": "https://lists.example/m0.txt", "destination": "dns", "matchMode": "subdomains"},
            {"id": "m1", "url": "https://lists.example/m1.txt", "destination": "dns", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["domain:ru.example"], "Lists": ["m0"]},
                {"Type": "DoU", "IP": "9.9.9.9", "Domains": ["domain:extra.example"], "Lists": ["m1"]}
            ]
        }
    });
    assert_valid_profile(&dns_base, "dns_base");
    assert_valid_profile(&dns_added, "dns_added");
    let (status, undo_add) = call(json!({
        "op": "undo",
        "before": dns_base,
        "after": dns_added,
        "changeId": "source:add:m1"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_valid_profile(&undo_add["profile"], "undo source:add:m1");
    assert_eq!(
        undo_add["profile"]["DnsLookups"]["Resolvers"][1]["Lists"],
        json!(["m0"])
    );
    assert!(
        undo_add["profile"]["DnsLookups"]["Resolvers"][2]
            .as_object()
            .unwrap()
            .get("Lists")
            .is_none()
    );

    // 1b. Undoing a move from block -> dns also removes the stale Lists reference.
    let block_before = json!({
        "Name": "MoveToDns",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "ManagedSources": [
            {"id": "m1", "url": "https://lists.example/m1.txt", "destination": "block", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["domain:ru.example"]}
            ]
        }
    });
    let moved_to_dns = json!({
        "Name": "MoveToDns",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "ManagedSources": [
            {"id": "m1", "url": "https://lists.example/m1.txt", "destination": "dns", "matchMode": "subdomains"}
        ],
        "DnsLookups": {
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "77.88.8.8", "Domains": ["domain:ru.example"], "Lists": ["m1"]}
            ]
        }
    });
    assert_valid_profile(&block_before, "block_before");
    assert_valid_profile(&moved_to_dns, "moved_to_dns");
    let (status, undo_move) = call(json!({
        "op": "undo",
        "before": block_before,
        "after": moved_to_dns,
        "changeId": "source:move:m1"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_valid_profile(&undo_move["profile"], "undo source:move:m1");
    assert_eq!(
        undo_move["profile"]["ManagedSources"][0]["destination"],
        json!("block")
    );
    assert!(
        undo_move["profile"]["DnsLookups"]["Resolvers"][1]
            .as_object()
            .unwrap()
            .get("Lists")
            .is_none()
    );

    // 1c. Unrelated pre-existing empty Lists: [] stays intact when undoing a non-DNS source.
    let empty_lists_before = json!({
        "ManagedSources": [],
        "DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1", "Domains": ["domain:a.example"], "Lists": []}]}
    });
    let empty_lists_after = json!({
        "ManagedSources": [{"id": "b1", "url": "https://lists.example/b1.txt", "destination": "block", "matchMode": "exact"}],
        "DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1", "Domains": ["domain:a.example"], "Lists": []}]}
    });
    let (status, undo_unrelated) = call(json!({
        "op": "undo", "before": empty_lists_before, "after": empty_lists_after, "changeId": "source:add:b1"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(
        undo_unrelated["profile"]["DnsLookups"]["Resolvers"][0]["Lists"],
        json!([])
    );

    // 2. Provider keys colliding with built-in setting IDs stay distinct and undo independently.
    let collide_before = json!({
        "Name": "A",
        "profileName": "rawA",
        "raw:profileName": "escapedA",
        "DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1"}]},
        "dnsLookups": 1
    });
    let collide_after = json!({
        "Name": "B",
        "profileName": "rawB",
        "raw:profileName": "escapedB",
        "DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1"}]},
        "dnsLookups": 2
    });
    let (status, desc) = call(json!({
        "op": "describe",
        "before": collide_before,
        "after": collide_after
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    let ids: Vec<&str> = desc["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "setting:profileName",
            "setting:raw:dnsLookups",
            "setting:raw:profileName",
            "setting:raw:raw:profileName",
        ]
    );
    let (status, undone_dns_raw) = call(json!({
        "op": "undo",
        "before": collide_before,
        "after": collide_after,
        "changeId": "setting:raw:dnsLookups"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(undone_dns_raw["profile"]["dnsLookups"], json!(1));
    assert_eq!(undone_dns_raw["profile"]["Name"], json!("B"));
    assert_eq!(undone_dns_raw["profile"]["profileName"], json!("rawB"));
    let (status, undone_name) = call(json!({
        "op": "undo",
        "before": collide_before,
        "after": collide_after,
        "changeId": "setting:profileName"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(undone_name["profile"]["Name"], json!("A"));
    assert_eq!(undone_name["profile"]["profileName"], json!("rawB"));
    let (status, undone_raw_name) = call(json!({
        "op": "undo",
        "before": collide_before,
        "after": collide_after,
        "changeId": "setting:raw:profileName"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(undone_raw_name["profile"]["Name"], json!("B"));
    assert_eq!(undone_raw_name["profile"]["profileName"], json!("rawA"));

    // 3. Restoring one of multiple removed sources positions it relative to surviving neighbors
    // without introducing a phantom source:order change.
    let three_before = json!({
        "ManagedSources": [
            {"id": "a", "url": "https://a.example/a.txt", "destination": "block", "matchMode": "subdomains"},
            {"id": "b", "url": "https://b.example/b.txt", "destination": "direct", "matchMode": "subdomains"},
            {"id": "c", "url": "https://c.example/c.txt", "destination": "proxy", "matchMode": "subdomains"}
        ]
    });
    let one_after = json!({
        "ManagedSources": [
            {"id": "c", "url": "https://c.example/c.txt", "destination": "proxy", "matchMode": "subdomains"}
        ]
    });
    let (status, restored_b) = call(json!({
        "op": "undo",
        "before": three_before,
        "after": one_after,
        "changeId": "source:remove:b"
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    let restored_ids: Vec<&str> = restored_b["profile"]["ManagedSources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(restored_ids, vec!["b", "c"]);
    let (status, remaining_desc) = call(json!({
        "op": "describe",
        "before": three_before,
        "after": restored_b["profile"]
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    let remaining_ids: Vec<&str> = remaining_desc["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(remaining_ids, vec!["source:remove:a"]);

    // 4. RouteOrder underscore normalization matches decoder (`DIRECT_BLOCK_PROXY` == `direct-block-proxy`).
    let (status, order_same) = call(json!({
        "op": "describe",
        "before": {"RouteOrder": "direct-block-proxy"},
        "after": {"RouteOrder": "DIRECT_BLOCK_PROXY"}
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(order_same["changes"], json!([]));
    let (status, order_diff) = call(json!({
        "op": "describe",
        "before": {"RouteOrder": "block-proxy-direct"},
        "after": {"RouteOrder": "DIRECT_BLOCK_PROXY"}
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(order_diff["changes"][0]["id"], json!("order"));
    assert_eq!(
        order_diff["changes"][0]["order"],
        json!(["direct", "block", "proxy"])
    );

    // 5. Mixed integer vs float comparison preserves precision beyond 2^53.
    let (status, precise_diff) = call(json!({
        "op": "describe",
        "before": {"BigCounter": 9007199254740993_i64},
        "after": {"BigCounter": 9007199254740992.0_f64}
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(precise_diff["changes"].as_array().unwrap().len(), 1);
    assert_eq!(
        precise_diff["changes"][0]["id"],
        json!("setting:BigCounter")
    );
    let (status, exact_equal) = call(json!({
        "op": "describe",
        "before": {"BigCounter": 9007199254740992_i64},
        "after": {"BigCounter": 9007199254740992.0_f64}
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(exact_equal["changes"], json!([]));
}

#[test]
fn large_valid_100k_additions_describe_via_pagination_and_undo_independently() {
    let total_rules = 100_000usize;
    let rules: Vec<Value> = (0..total_rules)
        .map(|i| Value::String(format!("domain:s{i}.example")))
        .collect();
    let before = json!({
        "Name": "Large",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "DirectSites": []
    });
    let after = json!({
        "Name": "Large",
        "RouteOrder": "block-direct-proxy",
        "GlobalProxy": "true",
        "DirectSites": rules
    });

    // Confirm decodeRouting accepts the 100,000-rule profile.
    let content = serde_json::to_string(&after).unwrap();
    let (decode_status, _) = ffi("decodeRouting", json!({"content": content}));
    assert_eq!(decode_status, ELARNI_STATUS_OK);

    // Unpaginated describe exceeds the 12 MiB FFI response cap.
    let (single_status, single_body) = call(json!({
        "op": "describe",
        "before": before,
        "after": after
    }));
    assert_eq!(single_status, ELARNI_STATUS_RESPONSE_TOO_LARGE);
    assert_eq!(single_body, Value::Null);

    // Paged describe retrieves all 100,000 changes with exact total/hasMore metadata.
    let page_size = 10_000usize;
    let mut offset = 0usize;
    let mut collected: Vec<Value> = Vec::with_capacity(total_rules);
    let mut pages = 0usize;
    loop {
        let (status, page) = call(json!({
            "op": "describe",
            "before": before,
            "after": after,
            "offset": offset,
            "limit": page_size
        }));
        assert_eq!(status, ELARNI_STATUS_OK, "page {pages} failed");
        assert_eq!(page["schemaVersion"], json!(1));
        assert_eq!(page["total"], json!(total_rules));
        let items = page["changes"].as_array().expect("changes array");
        collected.extend(items.iter().cloned());
        offset += items.len();
        pages += 1;
        let has_more = page["hasMore"].as_bool().expect("hasMore bool");
        if !has_more {
            break;
        }
    }
    assert_eq!(pages, 10);
    assert_eq!(collected.len(), total_rules);
    assert_eq!(collected[0]["rule"], json!("domain:s0.example"));
    assert_eq!(
        collected[total_rules - 1]["rule"],
        json!(format!("domain:s{}.example", total_rules - 1))
    );

    // Undoing one rule from the 100,000-rule edit succeeds and drops only that rule.
    let target_id = collected[42_000]["id"].as_str().unwrap().to_owned();
    let (undo_status, undone) = call(json!({
        "op": "undo",
        "before": before,
        "after": after,
        "changeId": target_id
    }));
    assert_eq!(undo_status, ELARNI_STATUS_OK);
    let remaining = undone["profile"]["DirectSites"]
        .as_array()
        .expect("DirectSites array");
    assert_eq!(remaining.len(), total_rules - 1);
    assert!(
        !remaining
            .iter()
            .any(|v| v.as_str() == Some("domain:s42000.example"))
    );
    assert_eq!(remaining[0], json!("domain:s0.example"));
    assert_eq!(
        remaining[remaining.len() - 1],
        json!(format!("domain:s{}.example", total_rules - 1))
    );

    // Unpaginated small describe omits total and hasMore to keep the v1 shape intact.
    let (small_status, small_body) = call(json!({
        "op": "describe",
        "before": {"DirectSites": []},
        "after": {"DirectSites": ["example.com"]}
    }));
    assert_eq!(small_status, ELARNI_STATUS_OK);
    let small_obj = small_body.as_object().unwrap();
    assert!(!small_obj.contains_key("total"));
    assert!(!small_obj.contains_key("hasMore"));
}
