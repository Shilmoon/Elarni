//! Pure DNS editor operations (`dnsDraft` and `dnsCompose`) shared across desktop, Android and
//! Apple hosts. Resolves saved routing profiles into ordered draft rows with stable draft IDs and
//! validates/composes edited drafts back into canonical DNS field patches without touching
//! unrelated profile keys.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};

use crate::compiler::{
    CUSTOM_DNS_FIELDS, doh_url_host, invalid_regexp, is_geodata_site, unreadable_geodata,
    valid_doh_dns_server, valid_ip_target, valid_static_host_key,
};
use crate::dns_names::{has_rule_prefix, parse_dns_name, usable_hosts};
use crate::routing::{
    DNS_LOOKUPS_VERSION, DnsType, MAX_DNS_HOSTS, MAX_DNS_LOOKUPS, MAX_ROUTING_TARGETS,
    MAX_SYSTEM_DNS_NAMES, dns_site, host_key, validate_dns,
};

const LEGACY_ALIASES: [&str; 4] = ["DomesticDNSIp", "DomesticDns", "RemoteDNSIp", "RemoteDns"];

#[cfg(test)]
pub(crate) const ISSUE_CODES: &[&str] = &[
    "unsupportedDnsLookups",
    "emptyResolvers",
    "tooManyResolvers",
    "invalidResolverType",
    "invalidResolverUrl",
    "invalidResolverIp",
    "invalidResolverDomain",
    "conflictingBootstrapHost",
    "tooManyDnsTargets",
    "noGeneralResolver",
    "missingListOwner",
    "emptySystemNames",
    "tooManySystemNames",
    "invalidSystemName",
    "duplicateSystemName",
    "tooManyHosts",
    "invalidHostName",
    "invalidHostAddress",
    "duplicateHostName",
    "customDnsListsForbidden",
];

/// Verifies JSON object shape on the top-level payload and on every element of listed array keys
/// so serde does not accept positional JSON arrays in place of struct objects.
pub(crate) fn check_object_shape(
    payload: &Value,
    array_object_keys: &[&str],
) -> Result<(), &'static str> {
    let Some(obj) = payload.as_object() else {
        return Err("payload must be an object");
    };
    for &key in array_object_keys {
        if let Some(items) = obj.get(key).and_then(Value::as_array)
            && !items.iter().all(Value::is_object)
        {
            return Err("invalid DNS editor payload");
        }
    }
    Ok(())
}

fn null_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    d: D,
) -> Result<T, D::Error> {
    Option::<T>::deserialize(d).map(Option::unwrap_or_default)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsDraftRequest {
    pub profile: Value,
    #[serde(default)]
    pub managed_list_ids: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftRow {
    #[serde(deserialize_with = "null_default")]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    #[serde(deserialize_with = "null_default")]
    pub url: String,
    #[serde(deserialize_with = "null_default")]
    pub ip: String,
    pub domains: Option<Vec<String>>,
    #[serde(deserialize_with = "null_default")]
    pub lists: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsHostEntry {
    pub host: String,
    pub address: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsComposeRequest {
    pub original: Value,
    pub rows: Option<Vec<DraftRow>>,
    pub system: Option<Vec<String>>,
    pub hosts: Option<Vec<DnsHostEntry>>,
    pub imported_hosts: Option<Vec<String>>,
    pub fake_dns: Option<bool>,
    pub managed_list_ids: Option<Vec<String>>,
    pub domestic_domains_absent: bool,
    pub implicit_owner_id: Option<String>,
    pub unsupported: bool,
    pub custom_dns: bool,
    pub preview_patch: bool,
    pub deduplicate_system: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsIssue {
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

fn push(out: &mut Vec<DnsIssue>, code: &'static str, row_index: Option<usize>, val: Option<&str>) {
    #[cfg(test)]
    debug_assert!(ISSUE_CODES.contains(&code), "unlisted issue code: {code}");
    let value = val.map(str::to_owned);
    out.push(DnsIssue {
        code,
        row_index,
        value,
    });
}

/// Reads saved DNS fields of a routing profile into ordered draft rows with stable IDs (`r0`, `r1`,
/// ...) and implicit list placement metadata.
pub fn dns_draft(req: DnsDraftRequest) -> Result<Value, &'static str> {
    let Some(p) = req.profile.as_object() else {
        return Err("profile must be an object");
    };
    let ids = unique(req.managed_list_ids.unwrap_or_else(|| dns_ids(p)));
    let (mut system, mut absent, mut owner, mut unsup) = (None, false, None, false);
    let mut raw = Vec::new();
    if let Some((l, rs)) = v1_lookups(p) {
        system = texts(l.get("SystemDomains"));
        for (i, item) in rs.iter().enumerate() {
            let o = item.as_object().expect("validated object");
            raw.push(DraftRow {
                id: format!("r{i}"),
                kind: o.get("Type").and_then(Value::as_str).map(str::to_owned),
                url: text(o.get("Url")),
                ip: text(o.get("IP")),
                domains: texts(o.get("Domains")),
                lists: texts(o.get("Lists")).unwrap_or_default(),
            });
        }
    } else {
        let explicit = texts(p.get("DomesticDNSDomains"));
        (absent, unsup) = (
            explicit.is_none(),
            p.get("DnsLookups").is_some_and(|v| !v.is_null()),
        );
        owner = (absent && !ids.is_empty()).then(|| "r1".to_owned());
        for (id, name, domains) in [("r0", "Remote", None), ("r1", "Domestic", explicit)] {
            let f = |s| p.get(&format!("{name}{s}"));
            let ips = ["DNSIP", "DNSIp", "Dns"].into_iter().map(|s| text(f(s)));
            raw.push(DraftRow {
                id: id.into(),
                kind: f("DNSType").and_then(Value::as_str).map(str::to_owned),
                url: text(f("DNSDomain")),
                ip: ips.into_iter().find(|v| !v.is_empty()).unwrap_or_default(),
                domains,
                lists: Vec::new(),
            });
        }
    }
    let placed = place(&raw, &ids, absent, owner.as_deref());
    // `serde_json::Map` is backed by `BTreeMap`, so host keys are already sorted.
    let mut hosts = Vec::new();
    if let Some(m) = p.get("DnsHosts").and_then(Value::as_object) {
        for (k, v) in m {
            let (host, address) = (k.clone(), text(Some(v)));
            hosts.push(DnsHostEntry { host, address });
        }
    }
    let imported: Vec<_> = hosts.iter().map(|h| h.host.as_str()).collect();
    Ok(json!({
        "schemaVersion": 1, "rows": raw, "placedRows": placed, "system": system, "hosts": hosts,
        "importedHosts": imported, "fakeDns": fake_flag(p).unwrap_or(false),
        "domesticDomainsAbsent": absent, "implicitOwnerId": owner, "unsupported": unsup,
    }))
}

/// Validates and composes an edited DNS draft against `original`, returning typed validation
/// issues (with `ELARNI_STATUS_OK`), settled `placedRows`, and canonical `set`/`remove` patches.
pub fn dns_compose(req: DnsComposeRequest) -> Result<Value, &'static str> {
    let Some(orig) = req.original.as_object() else {
        return Err("original must be an object");
    };
    let Some(mut rows) = req.rows else {
        return Err("rows must be an array");
    };
    let ids = unique(req.managed_list_ids.unwrap_or_else(|| dns_ids(orig)));
    let raw_lists = rows.iter().any(|r| !r.lists.is_empty());
    let trim = |s: String| s.trim().to_owned();
    for (i, r) in rows.iter_mut().enumerate() {
        if r.id.is_empty() {
            r.id = format!("r{i}");
        }
        r.kind = r.kind.as_deref().map(|k| k.trim().to_owned());
        (r.url, r.ip) = (r.url.trim().to_owned(), r.ip.trim().to_owned());
        if let Some(d) = r.domains.take() {
            r.domains = Some(unique(d.into_iter().map(trim).filter(|s| !s.is_empty())));
        }
    }
    let owner = req.implicit_owner_id.as_deref();
    let placed = place(&rows, &ids, req.domestic_domains_absent, owner);
    let system = req
        .system
        .map(|ns| ns.into_iter().map(trim).collect::<Vec<_>>());
    let unsup = req.unsupported
        || (orig.get("DnsLookups").is_some_and(|v| !v.is_null()) && v1_lookups(orig).is_none());

    let (mut issues, mut hosts_map, mut normalized_system) = (Vec::new(), None, None);
    if unsup {
        push(&mut issues, "unsupportedDnsLookups", None, None);
        if req.deduplicate_system
            && let Some(names) = &system
        {
            normalized_system = check_system(names, true, &mut issues);
        }
    } else {
        check_resolvers(&placed, &ids, req.custom_dns, &mut issues);
        if req.custom_dns && raw_lists && ids.is_empty() {
            push(&mut issues, "customDnsListsForbidden", None, None);
        }
        if let Some(names) = &system {
            normalized_system = check_system(names, req.deduplicate_system, &mut issues);
        }
        let effective_system = normalized_system.as_deref().or(system.as_deref());
        let raw_domains = placed
            .iter()
            .filter_map(|r| r.domains.as_ref())
            .map(Vec::len)
            .sum::<usize>();
        let dns_targets = placed
            .iter()
            .filter_map(|r| r.domains.as_ref())
            .map(|d| crate::routing::canonical_sites(d).len())
            .sum::<usize>()
            + effective_system.map_or(0, <[String]>::len);
        if raw_domains > MAX_ROUTING_TARGETS || dns_targets > MAX_ROUTING_TARGETS {
            push(&mut issues, "tooManyDnsTargets", None, None);
        }
        if let Some(hosts) = req.hosts {
            let map = orig.get("DnsHosts").and_then(Value::as_object);
            let keys = req
                .imported_hosts
                .unwrap_or_else(|| map.map(|m| m.keys().cloned().collect()).unwrap_or_default());
            let imp: HashSet<String> = keys.into_iter().collect();
            hosts_map = Some(check_hosts(&hosts, &imp, req.custom_dns, &mut issues));
        }
        check_bootstrap_conflicts(
            &placed,
            hosts_map.as_ref(),
            orig,
            req.custom_dns,
            &mut issues,
        );
    }

    let ok = issues.is_empty();
    let effective_system = normalized_system.as_deref().or(system.as_deref());
    let (set, remove) = if ok {
        build_patch(
            orig,
            &placed,
            &ids,
            effective_system,
            hosts_map.take(),
            req.domestic_domains_absent,
            req.fake_dns,
            req.custom_dns,
        )
    } else {
        (Map::new(), Vec::new())
    };
    let mut response = json!({
        "schemaVersion": 1, "ok": ok, "issues": issues,
        "placedRows": placed, "set": set, "remove": remove,
    });
    if !ok && req.preview_patch && !unsup && !placed.is_empty() {
        let (preview_set, preview_remove) = build_patch(
            orig,
            &placed,
            &ids,
            effective_system,
            hosts_map,
            req.domestic_domains_absent,
            req.fake_dns,
            req.custom_dns,
        );
        response["previewSet"] = Value::Object(preview_set);
        response["previewRemove"] = json!(preview_remove);
    }
    if let Some(normalized) = normalized_system {
        response["normalizedSystem"] = json!(normalized);
    }
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
fn build_patch(
    orig: &Map<String, Value>,
    placed: &[DraftRow],
    ids: &[String],
    system: Option<&[String]>,
    hosts_map: Option<Map<String, Value>>,
    domestic_domains_absent: bool,
    fake_dns: Option<bool>,
    custom_dns: bool,
) -> (Map<String, Value>, Vec<String>) {
    let (mut set, mut rem) = (Map::new(), BTreeSet::new());
    rem.extend(LEGACY_ALIASES.into_iter().map(str::to_owned));
    let legacy = system.is_none()
        && placed.len() == 2
        && placed[0].domains.is_none()
        && placed[1]
            .domains
            .as_ref()
            .map_or(ids.is_empty(), |_| placed[1].lists.len() == ids.len());
    let (remote, domestic) = if legacy {
        rem.insert("DnsLookups".into());
        let omit = !ids.is_empty() && domestic_domains_absent;
        let dom = placed[1]
            .domains
            .as_ref()
            .filter(|d| !(d.is_empty() && omit));
        if let Some(d) = dom {
            set.insert("DomesticDNSDomains".into(), json!(d));
        } else {
            rem.insert("DomesticDNSDomains".into());
        }
        (&placed[0], &placed[1])
    } else {
        let mut rs = Vec::with_capacity(placed.len());
        for r in placed {
            let mut o = json!({"Type": r.kind});
            if r.kind.as_deref() == Some("DoH") && !r.url.is_empty() {
                o["Url"] = json!(r.url);
            }
            if !r.ip.is_empty() {
                o["IP"] = json!(r.ip);
            }
            if let Some(d) = &r.domains {
                o["Domains"] = json!(d);
            }
            if !r.lists.is_empty() {
                o["Lists"] = json!(r.lists);
            }
            rs.push(o);
        }
        let mut lookups = json!({"Version": DNS_LOOKUPS_VERSION, "Resolvers": rs});
        if let Some(names) = system {
            lookups["SystemDomains"] = json!(names);
        }
        set.insert("DnsLookups".into(), lookups);
        set.insert("DomesticDNSDomains".into(), json!([]));
        let r = placed.iter().find(|r| r.domains.is_none());
        let d = placed.iter().find(|r| !r.lists.is_empty());
        (
            r.unwrap_or(&placed[0]),
            d.or(placed.get(1)).unwrap_or(&placed[0]),
        )
    };
    for (role, row) in [("Remote", remote), ("Domestic", domestic)] {
        if let Some(k) = &row.kind {
            set.insert(format!("{role}DNSType"), json!(k));
        }
        for (suf, val) in [("DNSDomain", &row.url), ("DNSIP", &row.ip)] {
            let key = format!("{role}{suf}");
            if !val.is_empty() || orig.contains_key(&key) {
                set.insert(key, json!(val));
            }
        }
    }
    if let Some(map) = hosts_map
        && (!map.is_empty() || orig.contains_key("DnsHosts"))
    {
        set.insert("DnsHosts".into(), Value::Object(map));
    }
    let flag = |v: bool| json!(if v { "true" } else { "false" });
    if fake_dns.is_some() || orig.contains_key("FakeDns") {
        rem.insert("FakeDns".into());
    }
    if let Some(v) = fake_dns {
        set.insert("FakeDNS".into(), flag(v));
    } else if (orig.contains_key("FakeDns") && !orig.contains_key("FakeDNS"))
        || (custom_dns && fake_flag(orig).is_some())
    {
        set.insert("FakeDNS".into(), flag(fake_flag(orig).unwrap_or(false)));
    }
    if custom_dns {
        set.retain(|k, _| CUSTOM_DNS_FIELDS.contains(&k.as_str()));
    }
    (set, rem.into_iter().collect())
}

fn check_resolvers(rows: &[DraftRow], ids: &[String], custom: bool, out: &mut Vec<DnsIssue>) {
    let ok = |k, u, ip| validate_dns(k, u, ip, "DnsLookups").is_ok();
    let bad = |d: &str| {
        !dns_site(d) || unreadable_geodata(d) || invalid_regexp(d) || (custom && is_geodata_site(d))
    };
    let mut add = |c, i, v| push(out, c, i, v);
    if rows.is_empty() {
        add("emptyResolvers", None, None);
    }
    if rows.len() > MAX_DNS_LOOKUPS {
        add("tooManyResolvers", None, None);
    }
    for (i, r) in rows.iter().enumerate() {
        match r.kind.as_deref() {
            Some("DoU") if !ok(DnsType::DoU, "", &r.ip) => {
                add("invalidResolverIp", Some(i), Some(&r.ip))
            }
            Some("DoU") => {}
            Some("DoH") => {
                if valid_doh_dns_server(&r.url).is_none() {
                    add("invalidResolverUrl", Some(i), Some(&r.url));
                }
                if !ok(DnsType::DoH, "https://example.invalid/", &r.ip) {
                    add("invalidResolverIp", Some(i), Some(&r.ip));
                }
            }
            _ => add("invalidResolverType", Some(i), r.kind.as_deref()),
        }
        if let Some(domains) = &r.domains {
            for d in domains.iter().filter(|d| bad(d)) {
                add("invalidResolverDomain", Some(i), Some(d));
            }
        }
    }
    if !rows.is_empty() && !rows.iter().any(|r| r.domains.is_none()) {
        add("noGeneralResolver", None, None);
    }
    if !ids.is_empty() {
        if custom {
            add("customDnsListsForbidden", None, None);
        } else {
            let used = claimed_lists(rows);
            if ids.iter().any(|id| !used.contains(id.as_str())) {
                add("missingListOwner", None, None);
            }
        }
    }
}

fn check_bootstrap_conflicts(
    rows: &[DraftRow],
    hosts_map: Option<&Map<String, Value>>,
    orig: &Map<String, Value>,
    custom: bool,
    out: &mut Vec<DnsIssue>,
) {
    let mut seen: HashMap<String, String> = HashMap::new();
    let fixed = hosts_map.or_else(|| {
        (!custom)
            .then(|| orig.get("DnsHosts").and_then(Value::as_object))
            .flatten()
    });
    if let Some(map) = fixed {
        for (k, v) in map {
            if let Some(addr) = v.as_str().map(str::trim)
                && addr.parse::<IpAddr>().is_ok()
            {
                seen.entry(host_key(k).to_ascii_lowercase())
                    .or_insert_with(|| addr.to_owned());
            }
        }
    }
    for (i, r) in rows.iter().enumerate() {
        if r.kind.as_deref() != Some("DoH") || r.ip.is_empty() || r.ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let Ok(url) = url::Url::parse(&r.url) else {
            continue;
        };
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            continue;
        }
        let Some(host) = doh_url_host(&url) else {
            continue;
        };
        match seen.get(host) {
            Some(existing) if existing != &r.ip => {
                push(out, "conflictingBootstrapHost", Some(i), Some(host));
            }
            Some(_) => {}
            None => {
                seen.insert(host.to_owned(), r.ip.clone());
            }
        }
    }
}

fn check_system(names: &[String], dedup: bool, out: &mut Vec<DnsIssue>) -> Option<Vec<String>> {
    if names.is_empty() {
        push(out, "emptySystemNames", None, None);
        return dedup.then(Vec::new);
    }
    if !dedup && names.len() > MAX_SYSTEM_DNS_NAMES {
        push(out, "tooManySystemNames", None, None);
    }
    let mut seen = HashSet::new();
    let mut normalized = dedup.then(|| Vec::with_capacity(names.len()));
    for (i, n) in names.iter().enumerate() {
        match parse_dns_name(n) {
            Some(p) if !seen.insert(p.key()) => {
                if !dedup {
                    push(out, "duplicateSystemName", Some(i), Some(n));
                }
            }
            Some(_) => {
                if let Some(list) = normalized.as_mut() {
                    list.push(n.clone());
                }
            }
            None => push(out, "invalidSystemName", Some(i), Some(n)),
        }
    }
    if let Some(list) = &normalized
        && list.len() > MAX_SYSTEM_DNS_NAMES
    {
        push(out, "tooManySystemNames", None, None);
    }
    normalized
}

fn check_hosts(
    hs: &[DnsHostEntry],
    imp: &HashSet<String>,
    custom: bool,
    out: &mut Vec<DnsIssue>,
) -> Map<String, Value> {
    if hs.len() > MAX_DNS_HOSTS {
        push(out, "tooManyHosts", None, None);
    }
    // What the profile already held is taken as the profile's reader takes it; only a new name is checked in full.
    let (mut saved, mut rows) = (BTreeMap::new(), Vec::new());
    for (i, e) in hs.iter().enumerate() {
        let (h, addr) = (e.host.trim(), e.address.trim());
        if imp.contains(h) && !saved.contains_key(h) {
            saved.insert(h.to_owned(), (i, addr));
        } else {
            rows.push((i, h.to_owned(), addr, false));
        }
    }
    let saved = usable_hosts(saved).into_iter();
    rows.extend(saved.map(|(h, (i, addr))| (i, h, addr, true)));
    rows.sort_unstable_by_key(|row| row.0);
    let (mut seen, mut map) = (HashSet::new(), Map::new());
    for (i, h, addr, imported) in &rows {
        let (i, h) = (*i, h.as_str());
        if let Some(k) = host_canonical(h, *imported, custom) {
            if !seen.insert(k) {
                push(out, "duplicateHostName", Some(i), Some(h));
            }
        } else {
            push(out, "invalidHostName", Some(i), Some(h));
        }
        if addr.is_empty() || addr.parse::<IpAddr>().is_err() || !valid_ip_target(addr) {
            push(out, "invalidHostAddress", Some(i), Some(addr));
        }
        map.insert(h.to_owned(), json!(addr));
    }
    map
}

fn host_canonical(h: &str, imported: bool, custom: bool) -> Option<String> {
    if h.is_empty() {
        return None;
    }
    let key = if imported {
        let bare = match h.split_once(':') {
            Some((p, n)) if p.eq_ignore_ascii_case("full") => n,
            _ => h,
        };
        let parsed = parse_dns_name(bare);
        let plain = h.is_ascii()
            && !h.contains('*')
            && bare.trim_matches('.') == bare
            && !bare.contains("..");
        if has_rule_prefix(bare) || plain {
            valid_static_host_key(h).then(|| parsed.map_or_else(|| host_key(h), |n| n.key()))?
        } else {
            parsed?.key()
        }
    } else {
        parse_dns_name(h)?.key()
    };
    let compiled = host_key(h);
    if !valid_static_host_key(&key) || !valid_static_host_key(&compiled) {
        return None;
    }
    let low = h.to_ascii_lowercase();
    let bad = custom && (is_geodata_site(&low) || unreadable_geodata(&low) || invalid_regexp(&low));
    (!bad).then_some(key)
}

fn place(rows: &[DraftRow], ids: &[String], absent: bool, owner: Option<&str>) -> Vec<DraftRow> {
    let mut placed = rows.to_vec();
    if absent && !ids.is_empty() {
        let pos = owner.and_then(|o| placed.iter().position(|r| r.id == o && r.domains.is_none()));
        if let Some(i) = pos {
            let used = claimed_lists(&placed);
            let rest = ids.iter().filter(|id| !used.contains(id.as_str()));
            let rest: Vec<_> = rest.cloned().collect();
            if !rest.is_empty() {
                (placed[i].domains, placed[i].lists) = (Some(Vec::new()), rest);
            }
        } else if owner.is_none() && placed.len() == 2 && placed.iter().all(|r| r.domains.is_none())
        {
            placed[1].domains = Some(Vec::new());
        }
    }
    let valid: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    for r in &mut placed {
        if r.domains.is_none() {
            r.lists.clear();
        } else {
            r.lists
                .retain(|id| valid.contains(id.as_str()) && seen.insert(id.clone()));
        }
    }
    if let Some(first) = placed.iter_mut().find(|r| r.domains.is_some()) {
        first
            .lists
            .extend(ids.iter().filter(|id| seen.insert((*id).clone())).cloned());
    }
    placed
}

fn claimed_lists(rows: &[DraftRow]) -> HashSet<&str> {
    rows.iter()
        .filter(|r| r.domains.is_some())
        .flat_map(|r| r.lists.iter().map(String::as_str))
        .collect()
}

fn v1_lookups(p: &Map<String, Value>) -> Option<(&Map<String, Value>, &Vec<Value>)> {
    let l = p.get("DnsLookups")?.as_object()?;
    let r = l.get("Resolvers")?.as_array()?;
    let v1 = l.get("Version").and_then(Value::as_u64) == Some(u64::from(DNS_LOOKUPS_VERSION));
    (v1 && !r.is_empty() && r.iter().all(Value::is_object)).then_some((l, r))
}

fn dns_ids(p: &Map<String, Value>) -> Vec<String> {
    let Some(arr) = p.get("ManagedSources").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter(|s| s["destination"] == "dns")
        .filter_map(|s| s["id"].as_str().map(str::to_owned))
        .collect()
}

fn fake_flag(p: &Map<String, Value>) -> Option<bool> {
    ["FakeDNS", "FakeDns"]
        .into_iter()
        .find_map(|k| match p.get(k) {
            Some(Value::Bool(b)) => Some(*b),
            Some(Value::String(s)) if s == "true" => Some(true),
            Some(Value::String(s)) if s == "false" => Some(false),
            _ => None,
        })
}

fn text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(o) => o.to_string(),
    }
}

fn texts(v: Option<&Value>) -> Option<Vec<String>> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().map(|i| text(Some(i))).collect())
}

fn unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|x| seen.insert(x.clone()))
        .collect()
}
