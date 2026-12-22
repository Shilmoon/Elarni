use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::Url;

use crate::model::{
    DnsPolicy, RouteAction, RouteDomainStrategy, RouteModel, RouteModelV2, RouteRule,
};

pub const MAX_ROUTING_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ROUTING_TARGETS: usize = 100_000;
pub const MAX_DNS_HOSTS: usize = 4_096;
pub(crate) const MAX_ROUTE_MODEL_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_MANAGED_SOURCES: usize = 125;
pub(crate) const MAX_URL_BYTES: usize = 8 * 1024;

/// Russian national zones and the other domains these services use (v2fly
/// domain-list-community); shared across desktop, Android, and iOS editors.
pub const RUSSIAN_SITES_PRESET: [&str; 38] = [
    "domain:ru",
    "domain:xn--p1ai",
    "domain:su",
    "domain:ozon.com",
    "domain:ozonusercontent.com",
    "domain:ozon.kz",
    "domain:wbstatic.net",
    "domain:wbcontent.net",
    "domain:wb.kz",
    "domain:paywb.com",
    "domain:yandex.net",
    "domain:yandex.com",
    "domain:yastatic.net",
    "domain:yastat.net",
    "domain:yandexcloud.net",
    "domain:yandex.cloud",
    "domain:ya.cc",
    "domain:yadi.sk",
    "domain:naydex.net",
    "domain:vk.com",
    "domain:vk.me",
    "domain:userapi.com",
    "domain:vkuser.net",
    "domain:vk-cdn.net",
    "domain:vkuseraudio.net",
    "domain:vkuservideo.net",
    "domain:vkuserlive.net",
    "domain:vkcache.com",
    "domain:mycdn.me",
    "domain:mvk.com",
    "domain:sberbank.com",
    "domain:tbank-online.com",
    "domain:tinkoff-group.com",
    "domain:tinkoffmobile.com",
    "domain:vtb.com",
    "domain:vtb-direct.com",
    "domain:alfa.me",
    "domain:alfabank.st",
];

/// Default fields of a new routing profile created in the editor.
pub fn default_routing_profile() -> serde_json::Value {
    serde_json::json!({
        "Name": "My routing",
        "GlobalProxy": "true",
        "RouteOrder": "block-direct-proxy",
        "DomainStrategy": "AsIs",
        "RemoteDNSType": "DoU",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "1.1.1.1",
        "UseChunkFiles": "true",
    })
}

/// Default fields of Settings > DNS's Custom DNS: the default profile's DNS
/// fields (`CUSTOM_DNS_FIELDS`) with `FakeDNS` explicitly off.
pub fn default_custom_dns() -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    if let serde_json::Value::Object(mut profile) = default_routing_profile() {
        for key in crate::compiler::CUSTOM_DNS_FIELDS {
            if let Some(value) = profile.remove(key) {
                fields.insert(key.to_owned(), value);
            }
        }
    }
    fields.insert(
        "FakeDNS".to_owned(),
        serde_json::Value::String("false".to_owned()),
    );
    serde_json::Value::Object(fields)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ManagedMatchMode {
    Exact,
    Subdomains,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ManagedDestination {
    Block,
    Direct,
    Proxy,
    Dns,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedSource {
    pub id: String,
    pub url: String,
    pub destination: ManagedDestination,
    pub match_mode: ManagedMatchMode,
}

pub fn parse_managed_domains(
    input: &str,
    mode: ManagedMatchMode,
) -> Result<Vec<String>, RoutingError> {
    if input.len() > MAX_ROUTING_INPUT_BYTES {
        return Err(RoutingError::TooLarge);
    }
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for line in input.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || (c.is_ascii() && !(c.is_alphanumeric() || c == '-' || c == '.'))
        }) {
            return Err(RoutingError::InvalidField("managedDomain"));
        }
        let url::Host::Domain(domain) =
            url::Host::parse(line).map_err(|_| RoutingError::InvalidField("managedDomain"))?
        else {
            return Err(RoutingError::InvalidField("managedDomain"));
        };
        if domain.len() > 253
            || domain.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(RoutingError::InvalidField("managedDomain"));
        }
        let target = format!(
            "{}:{domain}",
            match mode {
                ManagedMatchMode::Exact => "full",
                ManagedMatchMode::Subdomains => "domain",
            }
        );
        if seen.insert(target.clone()) {
            result.push(target);
        }
        if result.len() > MAX_ROUTING_TARGETS {
            return Err(RoutingError::TooLarge);
        }
    }
    Ok(result)
}

pub fn merge_managed_routing(
    profile: &HappRoutingProfile,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<RouteModel, RoutingError> {
    let mut routes = profile.to_route_model()?;
    if lists.keys().any(|id| {
        !profile
            .managed_sources
            .iter()
            .any(|source| &source.id == id)
    }) {
        return Err(RoutingError::InvalidField("ManagedSources"));
    }
    for source in &profile.managed_sources {
        let Some(domains) = lists.get(&source.id) else {
            continue;
        };
        let domains = validate_persisted_managed_domains(domains, source.match_mode)?;
        if domains.is_empty() {
            continue;
        }
        let action = match source.destination {
            ManagedDestination::Block => RouteAction::Block,
            ManagedDestination::Direct => RouteAction::Direct,
            ManagedDestination::Proxy => RouteAction::Proxy,
            ManagedDestination::Dns => {
                merge_dns_managed_list(&mut routes.dns_policy, &source.id, domains)?;
                continue;
            }
        };
        routes.rules.push(RouteRule {
            action,
            domains,
            ips: vec![],
        });
    }
    validate_effective_targets(&routes)?;
    crate::compiler::validate_routing_model(&routes)
        .map_err(|_| RoutingError::InvalidField("compiler"))?;
    Ok(routes)
}

pub(crate) fn validate_persisted_managed_domains(
    domains: &[String],
    mode: ManagedMatchMode,
) -> Result<Vec<String>, RoutingError> {
    // Revalidate persisted normalized data at the native trust boundary.
    let prefix = match mode {
        ManagedMatchMode::Exact => "full:",
        ManagedMatchMode::Subdomains => "domain:",
    };
    for domain in domains {
        let raw = domain
            .strip_prefix(prefix)
            .ok_or(RoutingError::InvalidField("managedDomain"))?;
        if parse_managed_domains(raw, mode)? != [domain.clone()] {
            return Err(RoutingError::InvalidField("managedDomain"));
        }
    }
    Ok(deduplicate(domains))
}

pub(crate) fn merge_dns_managed_list(
    dns_policy: &mut Option<DnsPolicy>,
    source_id: &str,
    domains: Vec<String>,
) -> Result<(), RoutingError> {
    let policy = dns_policy
        .as_mut()
        .ok_or(RoutingError::InvalidField("DNS"))?;
    let existing = if policy.lookups.is_empty() {
        policy.domestic_domains.get_or_insert_with(Vec::new)
    } else {
        let row = policy
            .lookups
            .iter()
            .position(|row| row.lists.iter().any(|id| id == source_id))
            .ok_or(RoutingError::InvalidField("DnsLookups"))?;
        policy.lookups[row].domains.get_or_insert_with(Vec::new)
    };
    existing.extend(domains);
    *existing = deduplicate(existing);
    Ok(())
}

pub(crate) fn checked_dns_policy_target_count(policy: &DnsPolicy) -> Option<usize> {
    let mut total = policy.domestic_domains.as_ref().map_or(0, Vec::len);
    for row in &policy.lookups {
        total = total.checked_add(row.domains.as_ref().map_or(0, Vec::len))?;
    }
    total.checked_add(policy.system_domains.len())
}

pub fn validate_effective_targets(routes: &RouteModel) -> Result<(), RoutingError> {
    let count = routes
        .rules
        .iter()
        .map(|rule| rule.domains.len() + rule.ips.len())
        .sum::<usize>()
        + routes.dns_policy.as_ref().map_or(0, |policy| {
            policy.domestic_domains.as_ref().map_or(0, Vec::len)
                + policy
                    .lookups
                    .iter()
                    .map(|row| row.domains.as_ref().map_or(0, Vec::len))
                    .sum::<usize>()
                + policy.system_domains.len()
        });
    if count > MAX_ROUTING_TARGETS
        || routes.rules.len() > 128
        || encoded_json_len(routes)? > MAX_ROUTE_MODEL_BYTES
    {
        return Err(RoutingError::TooLarge);
    }
    Ok(())
}

/// Checks v2 effective route model rule count (<= 128), aggregate matcher target count
/// across all rules and DNS lists (<= 100,000, checked arithmetic), and serialized size (<= 8 MiB).
pub fn validate_effective_targets_v2(routes: &RouteModelV2) -> Result<(), RoutingError> {
    if routes.rules.len() > crate::policy::MAX_POLICY_RULES {
        return Err(RoutingError::TooLarge);
    }
    let mut count = 0usize;
    for rule in &routes.rules {
        count = count
            .checked_add(rule.domains.len())
            .and_then(|n| n.checked_add(rule.ips.len()))
            .ok_or(RoutingError::TooLarge)?;
    }
    if let Some(policy) = &routes.dns_policy {
        let dns_count = checked_dns_policy_target_count(policy).ok_or(RoutingError::TooLarge)?;
        count = count.checked_add(dns_count).ok_or(RoutingError::TooLarge)?;
    }
    if count > MAX_ROUTING_TARGETS || encoded_json_len(routes)? > MAX_ROUTE_MODEL_BYTES {
        return Err(RoutingError::TooLarge);
    }
    Ok(())
}

// The size of a serializable model as JSON, without building the JSON buffer.
pub(crate) fn encoded_json_len<T: Serialize>(value: &T) -> Result<usize, RoutingError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("encoded length overflow"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|_| RoutingError::InvalidJson)?;
    Ok(count.0)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DnsType {
    DoH,
    DoU,
}

/// The version of `DnsLookups` this reader understands; another is refused, not guessed at.
pub const DNS_LOOKUPS_VERSION: u32 = 1;
/// The most resolvers a profile lists, as the compiler takes them.
pub const MAX_DNS_LOOKUPS: usize = 4;
/// The most names the network's resolver is asked for first.
pub const MAX_SYSTEM_DNS_NAMES: usize = 1_024;

/// A profile's resolvers in the order they are asked, and the names asked of the network first.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsLookups {
    #[serde(rename = "Version")]
    pub version: u32,
    #[serde(rename = "Resolvers")]
    pub resolvers: Vec<DnsLookupRow>,
    /// Exact names and "*." wildcards that the network's own resolver is asked for before the
    /// resolvers; absent when none is. Only the user turns it on: an import leaves it out.
    #[serde(
        rename = "SystemDomains",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub system_domains: Option<Vec<String>>,
}

/// One resolver: DoH at its URL (with a bootstrap IP or none), or plain DNS at its IP. Without
/// `Domains` it is asked for every name in turn; with them (also none) only for its sites and
/// those of its downloaded DNS lists (`Lists`, ManagedSources ids), and no later one is asked
/// for those.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsLookupRow {
    #[serde(rename = "Type")]
    pub kind: DnsType,
    #[serde(rename = "Url", default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(rename = "IP", default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(rename = "Domains", default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(rename = "Lists", default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DomainStrategy {
    AsIs,
    IPIfNonMatch,
    IPOnDemand,
}

impl From<DomainStrategy> for RouteDomainStrategy {
    fn from(value: DomainStrategy) -> Self {
        match value {
            DomainStrategy::AsIs => Self::AsIs,
            DomainStrategy::IPIfNonMatch => Self::IpIfNonMatch,
            DomainStrategy::IPOnDemand => Self::IpOnDemand,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum RouteOrder {
    #[serde(rename = "block-direct-proxy")]
    BlockDirectProxy,
    #[serde(rename = "block-proxy-direct")]
    #[default]
    BlockProxyDirect,
    #[serde(rename = "direct-block-proxy")]
    DirectBlockProxy,
    #[serde(rename = "direct-proxy-block")]
    DirectProxyBlock,
    #[serde(rename = "proxy-block-direct")]
    ProxyBlockDirect,
    #[serde(rename = "proxy-direct-block")]
    ProxyDirectBlock,
}

impl RouteOrder {
    pub fn actions(self) -> [RouteAction; 3] {
        use RouteAction::{Block, Direct, Proxy};
        match self {
            Self::BlockDirectProxy => [Block, Direct, Proxy],
            Self::BlockProxyDirect => [Block, Proxy, Direct],
            Self::DirectBlockProxy => [Direct, Block, Proxy],
            Self::DirectProxyBlock => [Direct, Proxy, Block],
            Self::ProxyBlockDirect => [Proxy, Block, Direct],
            Self::ProxyDirectBlock => [Proxy, Direct, Block],
        }
    }

    pub fn from_actions(actions: [RouteAction; 3]) -> Option<Self> {
        use RouteAction::{Block, Direct, Proxy};
        match actions {
            [Block, Direct, Proxy] => Some(Self::BlockDirectProxy),
            [Block, Proxy, Direct] => Some(Self::BlockProxyDirect),
            [Direct, Block, Proxy] => Some(Self::DirectBlockProxy),
            [Direct, Proxy, Block] => Some(Self::DirectProxyBlock),
            [Proxy, Block, Direct] => Some(Self::ProxyBlockDirect),
            [Proxy, Direct, Block] => Some(Self::ProxyDirectBlock),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum LastUpdated {
    Text(String),
    Unix(u64),
}

// Other clients add fields of their own (GeositeHash, UseTags, UpdateUrl); they are ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HappRoutingProfile {
    #[serde(
        rename = "ManagedSources",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub managed_sources: Vec<ManagedSource>,
    #[serde(rename = "Name", default)]
    pub name: Option<String>,
    #[serde(
        rename = "GlobalProxy",
        default = "default_true",
        deserialize_with = "deserialize_text_bool",
        serialize_with = "serialize_text_bool"
    )]
    pub global_proxy: bool,
    #[serde(rename = "RouteOrder", default)]
    pub route_order: RouteOrder,
    #[serde(rename = "RemoteDNSType", default = "default_dns_type")]
    pub remote_dns_type: DnsType,
    #[serde(rename = "RemoteDNSDomain", default)]
    pub remote_dns_domain: String,
    #[serde(rename = "RemoteDNSIP", alias = "RemoteDNSIp", default)]
    pub remote_dns_ip: String,
    #[serde(rename = "RemoteDns", default)]
    pub legacy_remote_dns: String,
    #[serde(rename = "DomesticDNSType", default = "default_dns_type")]
    pub domestic_dns_type: DnsType,
    #[serde(rename = "DomesticDNSDomain", default)]
    pub domestic_dns_domain: String,
    #[serde(rename = "DomesticDNSIP", alias = "DomesticDNSIp", default)]
    pub domestic_dns_ip: String,
    #[serde(rename = "DomesticDns", default)]
    pub legacy_domestic_dns: String,
    #[serde(
        rename = "DomesticDNSDomains",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub domestic_dns_domains: Option<Vec<String>>,
    /// The resolvers as an ordered list, and the names asked of the network first; when present
    /// it replaces the Remote and Domestic fields, which then only hold a resolver for apps that
    /// do not read it.
    #[serde(
        rename = "DnsLookups",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub dns_lookups: Option<DnsLookups>,
    #[serde(rename = "Geoipurl", alias = "GeoipUrl", default)]
    pub geoip_url: String,
    #[serde(rename = "Geositeurl", alias = "GeositeUrl", default)]
    pub geosite_url: String,
    #[serde(rename = "LastUpdated", default)]
    pub last_updated: Option<LastUpdated>,
    #[serde(rename = "DnsHosts", default)]
    pub dns_hosts: BTreeMap<String, String>,
    #[serde(rename = "DirectSites", default)]
    pub direct_sites: Vec<String>,
    #[serde(rename = "DirectIp", default)]
    pub direct_ip: Vec<String>,
    #[serde(rename = "ProxySites", default)]
    pub proxy_sites: Vec<String>,
    #[serde(rename = "ProxyIp", default)]
    pub proxy_ip: Vec<String>,
    #[serde(rename = "BlockSites", default)]
    pub block_sites: Vec<String>,
    #[serde(rename = "BlockIp", default)]
    pub block_ip: Vec<String>,
    #[serde(rename = "DomainStrategy", default = "default_domain_strategy")]
    pub domain_strategy: DomainStrategy,
    #[serde(
        rename = "FakeDNS",
        alias = "FakeDns",
        default,
        deserialize_with = "deserialize_text_bool",
        serialize_with = "serialize_text_bool"
    )]
    pub fake_dns: bool,
    #[serde(
        rename = "UseChunkFiles",
        alias = "useChunkFiles",
        // Elarni: reduced unless the profile opts out; full RU geofiles cost ~90 MB and Apple refuses them.
        default = "default_true",
        deserialize_with = "deserialize_text_bool",
        serialize_with = "serialize_text_bool"
    )]
    pub use_chunk_files: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "action"
)]
// ponytail: serialized once at the FFI boundary; box fields if this becomes long-lived.
#[allow(clippy::large_enum_variant)]
pub enum RoutingImport {
    Add {
        activate: bool,
        profile: HappRoutingProfile,
        route_model: RouteModel,
    },
    Off,
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RoutingError {
    #[error("routing input is empty")]
    Empty,
    #[error("routing input exceeds the size limit")]
    TooLarge,
    #[error("unsupported routing link")]
    UnsupportedLink,
    #[error("invalid routing base64")]
    InvalidBase64,
    #[error("invalid routing JSON")]
    InvalidJson,
    #[error("invalid routing field: {0}")]
    InvalidField(&'static str),
}

enum ExtractedRouting {
    Off,
    Payload { activate: bool, bytes: Vec<u8> },
}

fn extract_routing_payload(input: &str) -> Result<ExtractedRouting, RoutingError> {
    if input.len() > MAX_ROUTING_INPUT_BYTES {
        return Err(RoutingError::TooLarge);
    }
    let input = input.trim();
    if input.is_empty() {
        return Err(RoutingError::Empty);
    }
    // Providers also send the bare command and links without a scheme.
    let command = [
        "happ://routing/",
        "incy://routing/",
        "elarni://routing/",
        "://routing/",
    ]
    .iter()
    .find_map(|prefix| input.strip_prefix(prefix));
    if command == Some("off") || input.eq_ignore_ascii_case("off") {
        return Ok(ExtractedRouting::Off);
    }
    // Happ's query form: .../add?data=<base64>, the base64 possibly percent-encoded.
    let query = |value: &str| -> Result<Vec<u8>, RoutingError> {
        let data = percent_encoding::percent_decode_str(value)
            .decode_utf8()
            .map_err(|_| RoutingError::InvalidBase64)?;
        decode_base64(&data)
    };

    let (activate, bytes) =
        if let Some(payload) = command.and_then(|value| value.strip_prefix("add/")) {
            (false, decode_base64(payload)?)
        } else if let Some(payload) = command.and_then(|value| value.strip_prefix("onadd/")) {
            (true, decode_base64(payload)?)
        } else if let Some(payload) = command.and_then(|value| value.strip_prefix("add?data=")) {
            (false, query(payload)?)
        } else if let Some(payload) = command.and_then(|value| value.strip_prefix("onadd?data=")) {
            (true, query(payload)?)
        } else if command.is_some()
            || input.starts_with("happ://")
            || input.starts_with("incy://")
            || input.starts_with("elarni://")
        {
            return Err(RoutingError::UnsupportedLink);
        } else if input.starts_with('{') {
            (false, input.as_bytes().to_vec())
        } else {
            (false, decode_base64(input)?)
        };

    if bytes.len() > MAX_ROUTING_INPUT_BYTES {
        return Err(RoutingError::TooLarge);
    }
    Ok(ExtractedRouting::Payload { activate, bytes })
}

pub fn decode_routing(input: &str) -> Result<RoutingImport, RoutingError> {
    let (activate, payload) = match extract_routing_payload(input)? {
        ExtractedRouting::Off => return Ok(RoutingImport::Off),
        ExtractedRouting::Payload { activate, bytes } => (activate, bytes),
    };
    // Defaults fill missing fields and other fields are ignored, so JSON without one of the
    // profile's own fields (a server config, `{}`) would pass; every app tries pasted text as
    // routing first.
    let mut fields: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&payload).map_err(|_| RoutingError::InvalidJson)?;
    let own = profile_field_names();
    if !fields.keys().any(|key| own.contains(&key.as_str())) {
        return Err(RoutingError::InvalidJson);
    }
    // Nor is a client profile, or what only the apps may tell the core, a routing profile when it has such a field too: the
    // servers go to the client import, which checks these fields.
    if fields.keys().any(|key| {
        let key = crate::policy_manifest::fold_key(key);
        matches!(
            key.as_str(),
            "outbounds"
                | "elarnigroups"
                | "elarnipolicy"
                | "policymanifest"
                | "proxies"
                | "proxy-groups"
                | "proxy-providers"
                | "rule-providers"
        ) || crate::profile::is_forged_capability_key(&key)
    }) {
        return Err(RoutingError::InvalidJson);
    }
    canonical_values(&mut fields);
    let mut profile: HappRoutingProfile =
        serde_json::from_value(fields.into()).map_err(|_| RoutingError::InvalidJson)?;
    profile.fill_happ_defaults();
    let route_model = profile.to_route_model()?;
    crate::compiler::validate_routing_model(&route_model)
        .map_err(|_| RoutingError::InvalidField("compiler"))?;
    Ok(RoutingImport::Add {
        activate,
        profile,
        route_model,
    })
}

/// Strict versioned decoder for embedded routing profiles (Plan §3.5): rejects duplicate JSON
/// keys anywhere in the document, unknown or wrong-cased top-level keys, conflicting field
/// aliases (e.g. `FakeDNS` + `FakeDns`), and unrecognized enum spellings, while leaving legacy
/// v1 [`decode_routing`] untouched.
pub(crate) fn decode_routing_strict(input: &str) -> Result<RoutingImport, RoutingError> {
    let (activate, payload) = match extract_routing_payload(input)? {
        ExtractedRouting::Off => return Ok(RoutingImport::Off),
        ExtractedRouting::Payload { activate, bytes } => (activate, bytes),
    };
    let unique: crate::policy::UniqueJsonValue =
        serde_json::from_slice(&payload).map_err(|_| RoutingError::InvalidJson)?;
    let serde_json::Value::Object(fields) = unique.0 else {
        return Err(RoutingError::InvalidJson);
    };
    if fields.is_empty() {
        return Err(RoutingError::InvalidJson);
    }
    let own = profile_field_names();
    let mut folded_keys = BTreeSet::new();
    for key in fields.keys() {
        if !own.contains(&key.as_str()) {
            return Err(RoutingError::InvalidJson);
        }
        if !folded_keys.insert(key.to_ascii_lowercase()) {
            return Err(RoutingError::InvalidJson);
        }
    }
    let mut profile: HappRoutingProfile = serde_json::from_value(serde_json::Value::Object(fields))
        .map_err(|_| RoutingError::InvalidJson)?;
    validate_strict_embedded_dns(&profile)?;
    profile.fill_happ_defaults();
    let route_model = profile.to_route_model()?;
    crate::compiler::validate_routing_model(&route_model)
        .map_err(|_| RoutingError::InvalidField("compiler"))?;
    Ok(RoutingImport::Add {
        activate,
        profile,
        route_model,
    })
}

/// Validates every DNS field present on a strict embedded profile BEFORE `fill_happ_defaults()`
/// or `DnsLookups` precedence can drop legacy fields or ignore a `DoU` row's `Url`.
fn validate_strict_embedded_dns(profile: &HappRoutingProfile) -> Result<(), RoutingError> {
    for (domain, ip, legacy_ip, field) in [
        (
            &profile.remote_dns_domain,
            &profile.remote_dns_ip,
            &profile.legacy_remote_dns,
            "RemoteDNS",
        ),
        (
            &profile.domestic_dns_domain,
            &profile.domestic_dns_ip,
            &profile.legacy_domestic_dns,
            "DomesticDNS",
        ),
    ] {
        if !domain.is_empty() && crate::compiler::valid_doh_dns_server(domain).is_none() {
            return Err(RoutingError::InvalidField(field));
        }
        if (!ip.is_empty() && ip.parse::<IpAddr>().is_err())
            || (!legacy_ip.is_empty() && legacy_ip.parse::<IpAddr>().is_err())
        {
            return Err(RoutingError::InvalidField(field));
        }
    }
    if let Some(lookups) = &profile.dns_lookups {
        for row in &lookups.resolvers {
            match row.kind {
                DnsType::DoH => {
                    if crate::compiler::valid_doh_dns_server(&row.url).is_none() {
                        return Err(RoutingError::InvalidField("DnsLookups"));
                    }
                    if !row.ip.is_empty() && row.ip.parse::<IpAddr>().is_err() {
                        return Err(RoutingError::InvalidField("DnsLookups"));
                    }
                }
                DnsType::DoU => {
                    if !row.url.is_empty() || row.ip.parse::<IpAddr>().is_err() {
                        return Err(RoutingError::InvalidField("DnsLookups"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// [import] without the names asked of the network's own resolver
/// ([HappRoutingProfile::without_system_dns]), its route model compiled again without them.
pub fn without_system_dns(import: RoutingImport) -> Result<RoutingImport, RoutingError> {
    match import {
        RoutingImport::Add {
            activate,
            mut profile,
            route_model,
        } => {
            if !profile.without_system_dns() {
                return Ok(RoutingImport::Add {
                    activate,
                    profile,
                    route_model,
                });
            }
            let route_model = profile.to_route_model()?;
            Ok(RoutingImport::Add {
                activate,
                profile,
                route_model,
            })
        }
        RoutingImport::Off => Ok(RoutingImport::Off),
    }
}

/// Rewrites the profile's fixed-choice values to the spelling this client stores. Happ's default
/// profile "fills in missing or incorrect parameters", and other clients and builders write the
/// same choices in another letter case (`BLOCK_DIRECT_PROXY`, `doh`, `udp`). A DNS type this
/// client cannot speak (DoT, DoQ, TCP) gives its side the default resolver: plain DNS to the same
/// address would send the queries unencrypted.
fn canonical_values(fields: &mut serde_json::Map<String, serde_json::Value>) {
    use serde_json::Value;
    let text = |fields: &serde_json::Map<String, Value>, key: &str| {
        fields.get(key).and_then(Value::as_str).map(str::to_owned)
    };
    if let Some(order) = text(fields, "RouteOrder") {
        fields.insert(
            "RouteOrder".to_owned(),
            Value::String(order.to_ascii_lowercase().replace('_', "-")),
        );
    }
    if let Some(strategy) = text(fields, "DomainStrategy")
        && let Some(known) = ["AsIs", "IPIfNonMatch", "IPOnDemand"]
            .into_iter()
            .find(|known| known.eq_ignore_ascii_case(&strategy))
    {
        fields.insert("DomainStrategy".to_owned(), Value::String(known.to_owned()));
    }
    for (kind, own) in [
        (
            "RemoteDNSType",
            ["RemoteDNSDomain", "RemoteDNSIP", "RemoteDNSIp", "RemoteDns"],
        ),
        (
            "DomesticDNSType",
            [
                "DomesticDNSDomain",
                "DomesticDNSIP",
                "DomesticDNSIp",
                "DomesticDns",
            ],
        ),
    ] {
        let Some(written) = text(fields, kind) else {
            continue;
        };
        match written.to_ascii_lowercase().as_str() {
            "doh" => fields.insert(kind.to_owned(), Value::String("DoH".to_owned())),
            "dou" | "udp" => fields.insert(kind.to_owned(), Value::String("DoU".to_owned())),
            _ => {
                for key in own {
                    fields.remove(key);
                }
                fields.remove(kind)
            }
        };
    }
}

impl HappRoutingProfile {
    /// Happ's default profile "fills in missing or incorrect parameters"; its header example
    /// and routing builders leave the DNS fields out and the name empty.
    pub(crate) fn fill_happ_defaults(&mut self) {
        if self.name.as_deref() == Some("") {
            self.name = None;
        }
        fill_dns(
            &mut self.remote_dns_type,
            &mut self.remote_dns_domain,
            &mut self.remote_dns_ip,
            &self.legacy_remote_dns,
            ("https://cloudflare-dns.com/dns-query", "1.1.1.1"),
        );
        fill_dns(
            &mut self.domestic_dns_type,
            &mut self.domestic_dns_domain,
            &mut self.domestic_dns_ip,
            &self.legacy_domestic_dns,
            ("https://dns.google/dns-query", "8.8.8.8"),
        );
    }

    pub fn to_route_model(&self) -> Result<RouteModel, RoutingError> {
        self.validate()?;
        let mut rules = Vec::with_capacity(3);
        for action in self.route_order.actions() {
            let (domains, ips) = match action {
                RouteAction::Direct => (&self.direct_sites, &self.direct_ip),
                RouteAction::Proxy => (&self.proxy_sites, &self.proxy_ip),
                RouteAction::Block => (&self.block_sites, &self.block_ip),
            };
            let domains = deduplicate(
                &domains
                    .iter()
                    .map(|site| punycode_site(site))
                    .collect::<Vec<_>>(),
            );
            let ips = deduplicate(
                &ips.iter()
                    .map(|ip| negation_beside_code(ip))
                    .collect::<Vec<_>>(),
            );
            if !domains.is_empty() || !ips.is_empty() {
                rules.push(RouteRule {
                    action,
                    domains,
                    ips,
                });
            }
        }

        let resolver = |address: &String, ip: &str, kind: DnsType| crate::model::DnsResolver {
            address: address.clone(),
            bootstrap_ips: if kind == DnsType::DoH && !ip.is_empty() {
                vec![ip.to_owned()]
            } else {
                vec![]
            },
        };
        let (dns_servers, dns_policy) = if let Some(lookups) = &self.dns_lookups {
            let rows: Vec<crate::model::DnsLookup> = lookups
                .resolvers
                .iter()
                .map(|row| {
                    let address = dns_server(row.kind, &row.url, &row.ip);
                    let resolved = resolver(&address, &row.ip, row.kind);
                    crate::model::DnsLookup {
                        address,
                        bootstrap_ips: resolved.bootstrap_ips,
                        domains: row.domains.as_ref().map(|d| canonical_sites(d)),
                        lists: row.lists.clone(),
                    }
                })
                .collect();
            let first = |row: &crate::model::DnsLookup| crate::model::DnsResolver {
                address: row.address.clone(),
                bootstrap_ips: row.bootstrap_ips.clone(),
            };
            (
                rows.iter().map(|row| row.address.clone()).collect(),
                crate::model::DnsPolicy {
                    remote: first(&rows[0]),
                    domestic: first(rows.get(1).unwrap_or(&rows[0])),
                    domestic_domains: None,
                    system_domains: lookups
                        .system_domains
                        .iter()
                        .flatten()
                        .filter_map(|name| crate::dns_names::parse_dns_name(name))
                        .map(|name| name.key())
                        .collect(),
                    lookups: rows,
                },
            )
        } else {
            let remote_ip = preferred_ip(&self.remote_dns_ip, &self.legacy_remote_dns);
            let domestic_ip = preferred_ip(&self.domestic_dns_ip, &self.legacy_domestic_dns);
            let dns_servers = vec![
                dns_server(self.remote_dns_type, &self.remote_dns_domain, remote_ip),
                dns_server(
                    self.domestic_dns_type,
                    &self.domestic_dns_domain,
                    domestic_ip,
                ),
            ];
            let policy = crate::model::DnsPolicy {
                remote: resolver(&dns_servers[0], remote_ip, self.remote_dns_type),
                domestic: resolver(&dns_servers[1], domestic_ip, self.domestic_dns_type),
                domestic_domains: self
                    .domestic_dns_domains
                    .as_ref()
                    .map(|d| canonical_sites(d)),
                lookups: Vec::new(),
                system_domains: Vec::new(),
            };
            (dns_servers, policy)
        };
        let dns_policy = Some(dns_policy);
        let static_hosts = self
            .dns_hosts
            .iter()
            .map(|(host, address)| (host_key(host), vec![address.clone()]))
            .collect();
        Ok(RouteModel {
            rules,
            dns_servers,
            static_hosts,
            fallback_action: Some(if self.global_proxy {
                RouteAction::Proxy
            } else {
                RouteAction::Direct
            }),
            domain_strategy: Some(self.domain_strategy.into()),
            fake_dns: self.fake_dns,
            dns_policy,
        })
    }

    pub(crate) fn validate(&self) -> Result<(), RoutingError> {
        let mut source_ids = BTreeSet::new();
        if self.managed_sources.len() > 125 {
            return Err(RoutingError::TooLarge);
        }
        for source in &self.managed_sources {
            if source.id.is_empty()
                || source.id.len() > 128
                || !source
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || !source_ids.insert(&source.id)
                || source.url.is_empty()
            {
                return Err(RoutingError::InvalidField("ManagedSources"));
            }
            validate_url(&source.url, "ManagedSources")?;
        }
        if self.domestic_dns_domains.as_ref().is_some_and(|domains| {
            domains.len() > MAX_ROUTING_TARGETS || domains.iter().any(|domain| !dns_site(domain))
        }) {
            return Err(RoutingError::InvalidField("DomesticDNSDomains"));
        }
        if self
            .name
            .as_ref()
            .is_some_and(|name| name.is_empty() || name.len() > 128)
        {
            return Err(RoutingError::InvalidField("Name"));
        }
        validate_url(&self.geoip_url, "Geoipurl")?;
        validate_url(&self.geosite_url, "Geositeurl")?;
        validate_dns(
            self.remote_dns_type,
            &self.remote_dns_domain,
            preferred_ip(&self.remote_dns_ip, &self.legacy_remote_dns),
            "RemoteDNS",
        )?;
        validate_dns(
            self.domestic_dns_type,
            &self.domestic_dns_domain,
            preferred_ip(&self.domestic_dns_ip, &self.legacy_domestic_dns),
            "DomesticDNS",
        )?;
        if let Some(lookups) = &self.dns_lookups {
            self.validate_dns_lookups(lookups)?;
        }
        if self.dns_hosts.len() > MAX_DNS_HOSTS {
            return Err(RoutingError::InvalidField("DnsHosts"));
        }
        let mut seen = BTreeMap::new();
        for (host, address) in &self.dns_hosts {
            let bare = match host.split_once(':') {
                Some((prefix, name)) if prefix.eq_ignore_ascii_case("full") => name,
                _ => host.as_str(),
            };
            let name = crate::dns_names::parse_dns_name(bare);
            let legacy = crate::dns_names::has_rule_prefix(bare)
                || (host.is_ascii()
                    && !host.contains('*')
                    && !bare.starts_with('.')
                    && !bare.ends_with('.')
                    && !bare.contains(".."));
            if address.parse::<IpAddr>().is_err()
                || (legacy && (host.is_empty() || host.len() > 253 || !host.is_ascii()))
                || (!legacy && name.is_none())
            {
                return Err(RoutingError::InvalidField("DnsHosts"));
            }
            let key = name.map_or_else(|| host_key(host), |name| name.key());
            if let Some(previous) = seen.insert(key, address)
                && (!legacy || previous != address)
            {
                return Err(RoutingError::InvalidField("DnsHosts"));
            }
        }
        let lists = [
            &self.direct_sites,
            &self.direct_ip,
            &self.proxy_sites,
            &self.proxy_ip,
            &self.block_sites,
            &self.block_ip,
        ];
        if lists.iter().map(|items| items.len()).sum::<usize>()
            + self.domestic_dns_domains.as_ref().map_or(0, Vec::len)
            + self.dns_lookups.as_ref().map_or(0, |lookups| {
                lookups
                    .resolvers
                    .iter()
                    .map(|row| row.domains.as_ref().map_or(0, Vec::len))
                    .sum::<usize>()
            })
            > MAX_ROUTING_TARGETS
        {
            return Err(RoutingError::InvalidField("rules"));
        }
        if lists.iter().flat_map(|items| items.iter()).any(|target| {
            target.is_empty() || target.len() > 512 || target.chars().any(char::is_whitespace)
        }) {
            return Err(RoutingError::InvalidField("rules"));
        }
        for (field, ips) in [
            ("DirectIp", &self.direct_ip),
            ("ProxyIp", &self.proxy_ip),
            ("BlockIp", &self.block_ip),
        ] {
            if !ips.iter().all(|ip| crate::compiler::valid_ip_target(ip)) {
                return Err(RoutingError::InvalidField(field));
            }
        }
        Ok(())
    }
}

impl HappRoutingProfile {
    fn validate_dns_lookups(&self, lookups: &DnsLookups) -> Result<(), RoutingError> {
        let invalid = Err(RoutingError::InvalidField("DnsLookups"));
        if lookups.version != DNS_LOOKUPS_VERSION
            || lookups.resolvers.is_empty()
            || lookups.resolvers.len() > MAX_DNS_LOOKUPS
            // Some resolver answers the names no other one takes.
            || !lookups.resolvers.iter().any(|row| row.domains.is_none())
        {
            return invalid;
        }
        let dns_lists: BTreeSet<&String> = self
            .managed_sources
            .iter()
            .filter(|source| source.destination == ManagedDestination::Dns)
            .map(|source| &source.id)
            .collect();
        let mut named = BTreeSet::new();
        for row in &lookups.resolvers {
            validate_dns(row.kind, &row.url, &row.ip, "DnsLookups")?;
            if row.domains.as_ref().is_some_and(|domains| {
                domains.len() > MAX_ROUTING_TARGETS
                    || domains.iter().any(|domain| !dns_site(domain))
            }) {
                return invalid;
            }
            for list in &row.lists {
                // A list goes to one resolver that has sites of its own.
                if row.domains.is_none() || !dns_lists.contains(list) || !named.insert(list) {
                    return invalid;
                }
            }
        }
        if named != dns_lists {
            return invalid;
        }
        if let Some(names) = &lookups.system_domains {
            let mut seen = BTreeSet::new();
            if names.is_empty() || names.len() > MAX_SYSTEM_DNS_NAMES {
                return invalid;
            }
            for name in names {
                match crate::dns_names::parse_dns_name(name) {
                    Some(name) if seen.insert(name.clone()) => {}
                    _ => return invalid,
                }
            }
        }
        Ok(())
    }

    pub(crate) fn raw_target_count(&self) -> Option<usize> {
        let mut total = 0usize;
        for list in [
            &self.direct_sites,
            &self.direct_ip,
            &self.proxy_sites,
            &self.proxy_ip,
            &self.block_sites,
            &self.block_ip,
        ] {
            total = total.checked_add(list.len())?;
        }
        if let Some(domains) = &self.domestic_dns_domains {
            total = total.checked_add(domains.len())?;
        }
        if let Some(lookups) = &self.dns_lookups {
            for row in &lookups.resolvers {
                if let Some(domains) = &row.domains {
                    total = total.checked_add(domains.len())?;
                }
            }
        }
        Some(total)
    }

    /// Leaves out the names asked of the network's own resolver: only the user turns that on, so
    /// an imported or refreshed profile cannot. Whether there were any.
    pub fn without_system_dns(&mut self) -> bool {
        self.dns_lookups
            .as_mut()
            .is_some_and(|lookups| lookups.system_domains.take().is_some())
    }
}

/// A site rule of a resolver, as the compiler accepts one.
pub(crate) fn dns_site(domain: &str) -> bool {
    !(domain.is_empty()
        || domain.len() > 512
        || domain.chars().any(char::is_whitespace)
        || domain.parse::<IpAddr>().is_ok()
        || domain.contains('/'))
}

/// The key a `DnsHosts` name is compiled under: a name or "*." wildcard in its canonical
/// form; a key with a rule prefix (Xray's syntax), or one that is no name, in lower case.
pub(crate) fn host_key(host: &str) -> String {
    if !crate::dns_names::has_rule_prefix(host)
        && let Some(name) = crate::dns_names::parse_dns_name(host)
    {
        return name.key();
    }
    host.to_ascii_lowercase()
}

/// Xray reads a leading `!` like one before the code (`!geoip:ru` is
/// `geoip:!ru`), but geofile reducers find codes only after the prefix.
pub(crate) fn negation_beside_code(target: &str) -> String {
    let rest = target.trim_start_matches('!');
    let split = if rest.starts_with("geoip:") {
        Some("geoip:".len())
    } else if rest.starts_with("ext:") || rest.starts_with("ext-ip:") {
        // ext:<file>:<code>
        rest.find(':')
            .and_then(|first| rest[first + 1..].find(':').map(|second| first + second + 2))
    } else {
        None
    };
    let Some(split) = split else {
        return target.to_owned();
    };
    let (head, code) = rest.split_at(split);
    let bare = code.trim_start_matches('!');
    let negations = target.len() - rest.len() + code.len() - bare.len();
    format!("{head}{}{bare}", if negations % 2 == 1 { "!" } else { "" })
}

/// TLS and DNS carry punycode names, so a non-ASCII site never matches as
/// written; managed lists convert the same way.
pub(crate) fn punycode_site(target: &str) -> String {
    if target.is_ascii() {
        return target.to_owned();
    }
    let (prefix, name) = match target.split_once(':') {
        Some((prefix @ ("domain" | "full" | "keyword"), name)) => (format!("{prefix}:"), name),
        None => (String::new(), target),
        Some(_) => return target.to_owned(),
    };
    // Happ suffix lists write domain:.рф.
    let (dot, name) = name
        .strip_prefix('.')
        .map_or(("", name), |name| (".", name));
    match url::Host::parse(name) {
        Ok(url::Host::Domain(domain)) => format!("{prefix}{dot}{domain}"),
        _ => target.to_owned(),
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>, RoutingError> {
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(input) {
            return Ok(decoded);
        }
    }
    Err(RoutingError::InvalidBase64)
}

/// Provider "base64:" texts (titles, announcements) in any alphabet or padding.
pub fn decode_base64_text(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    String::from_utf8(decode_base64(input).ok()?).ok()
}

fn validate_url(value: &str, field: &'static str) -> Result<(), RoutingError> {
    if value.is_empty() {
        return Ok(());
    }
    if value.len() > MAX_URL_BYTES {
        return Err(RoutingError::InvalidField(field));
    }
    let url = Url::parse(value).map_err(|_| RoutingError::InvalidField(field))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(RoutingError::InvalidField(field));
    }
    Ok(())
}

pub(crate) fn validate_dns(
    kind: DnsType,
    domain: &str,
    ip: &str,
    field: &'static str,
) -> Result<(), RoutingError> {
    // For DoH the IP only spares resolving the server's own name.
    if (kind == DnsType::DoU || !ip.is_empty()) && ip.parse::<IpAddr>().is_err() {
        return Err(RoutingError::InvalidField(field));
    }
    if kind == DnsType::DoH {
        let url = Url::parse(domain).map_err(|_| RoutingError::InvalidField(field))?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(RoutingError::InvalidField(field));
        }
    }
    Ok(())
}

/// The names serde reads for the profile's fields, aliases included, exactly as spelled. The
/// derived code passes them to `deserialize_struct`; this deserializer stops there.
pub(crate) fn profile_field_names() -> &'static [&'static str] {
    use serde::de::Visitor;
    struct Names;
    #[derive(Debug)]
    struct Found(&'static [&'static str]);
    impl std::fmt::Display for Found {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("routing profile field names")
        }
    }
    impl std::error::Error for Found {}
    impl serde::de::Error for Found {
        fn custom<T: std::fmt::Display>(_: T) -> Self {
            Found(&[])
        }
    }
    impl<'de> Deserializer<'de> for Names {
        type Error = Found;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Found> {
            Err(Found(&[]))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Found> {
            Err(Found(fields))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map enum
            identifier ignored_any
        }
    }
    match HappRoutingProfile::deserialize(Names) {
        Err(Found(names)) => names,
        Ok(_) => &[],
    }
}

/// One DNS side: a type without its value takes the value that is there (old profiles carry
/// only the legacy IP), and a side with neither takes Happ's default. Values that are there
/// are validated as written.
fn fill_dns(
    kind: &mut DnsType,
    domain: &mut String,
    ip: &mut String,
    legacy_ip: &str,
    (default_domain, default_ip): (&str, &str),
) {
    let has_ip = !preferred_ip(ip, legacy_ip).is_empty();
    match kind {
        DnsType::DoH if domain.is_empty() && has_ip => *kind = DnsType::DoU,
        DnsType::DoU if !has_ip && !domain.is_empty() => *kind = DnsType::DoH,
        _ if domain.is_empty() && !has_ip => {
            *kind = DnsType::DoH;
            *domain = default_domain.to_owned();
            *ip = default_ip.to_owned();
        }
        _ => {}
    }
}

fn dns_server(kind: DnsType, domain: &str, ip: &str) -> String {
    match kind {
        DnsType::DoH => domain.to_owned(),
        DnsType::DoU => ip.to_owned(),
    }
}

pub(crate) fn preferred_ip<'a>(current: &'a str, legacy: &'a str) -> &'a str {
    if current.is_empty() { legacy } else { current }
}

pub(crate) fn canonical_sites(domains: &[String]) -> Vec<String> {
    deduplicate(
        &domains
            .iter()
            .map(|site| punycode_site(site))
            .collect::<Vec<_>>(),
    )
}

pub(crate) fn deduplicate(values: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values
        .iter()
        .filter(|value| seen.insert((*value).clone()))
        .cloned()
        .collect()
}

fn default_true() -> bool {
    true
}

fn default_dns_type() -> DnsType {
    DnsType::DoH
}

fn default_domain_strategy() -> DomainStrategy {
    DomainStrategy::IPIfNonMatch
}

fn deserialize_text_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Bool(bool),
        Text(String),
    }
    match Value::deserialize(deserializer)? {
        Value::Bool(value) => Ok(value),
        Value::Text(value) if value == "true" => Ok(true),
        Value::Text(value) if value == "false" => Ok(false),
        Value::Text(_) => Err(serde::de::Error::custom("expected true or false")),
    }
}

pub(crate) fn serialize_text_bool<S>(value: &bool, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(if *value { "true" } else { "false" })
}

/// Platform path conventions for [`version_folder_candidate_root`] and [`version_folder_rule`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VersionFolderPlatform {
    Windows,
    Linux,
    Macos,
}

/// Caller-supplied filesystem facts for the candidate version-folder root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VersionFolderDirectory {
    /// Directory listing succeeded with the given entry names.
    Entries(Vec<String>),
    /// Listing failed with permission denied (macOS App Sandbox `CocoaError.fileReadNoPermission`).
    PermissionDenied,
    /// Directory is missing or unreadable for another reason.
    Unavailable,
}

/// True when `name` is a dotted ASCII numeric version (e.g. `"1.0"`, `"2.1.314"`), matching
/// `native/shared/version_folder.h` (`elarni::version_folder::IsVersionName`).
pub fn is_version_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && name.contains('.')
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
}

fn is_version_folder_separator(byte: u8, windows_style: bool) -> bool {
    byte == b'/' || (windows_style && byte == b'\\')
}

/// Finds the unique candidate version-folder root (without trailing separator) for `path`,
/// matching `native/shared/version_folder.h` (`elarni::version_folder::CandidateRoot`):
/// - Windows: drive-rooted (`[A-Za-z]:\` or `[A-Za-z]:/`), checks up to 4 parents above the file.
/// - Linux: `/`-rooted, checks the file itself plus its 4 parents (5 levels).
/// - macOS: `/`-rooted, checks up to 4 parents above the app or executable.
///
/// Requires at least two non-empty, non-dot folder components below the drive or `/`.
pub fn version_folder_candidate_root(
    platform: VersionFolderPlatform,
    path: &str,
) -> Option<String> {
    let windows_style = platform == VersionFolderPlatform::Windows;
    let include_leaf = platform == VersionFolderPlatform::Linux;
    let bytes = path.as_bytes();
    let prefix_len = if windows_style {
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || !is_version_folder_separator(bytes[2], true)
        {
            return None;
        }
        2
    } else {
        if bytes.first() != Some(&b'/') {
            return None;
        }
        0
    };

    let mut end = bytes.len();
    while end > prefix_len && is_version_folder_separator(bytes[end - 1], windows_style) {
        end -= 1;
    }
    if end <= prefix_len {
        return None;
    }

    // A Windows saved folder rule ending in a separator (for example C:\a\b\1.0\2.0\) already
    // names a directory rather than an executable file, so its last folder must be checked first.
    let ended_with_sep = end < bytes.len();
    if !include_leaf && !(windows_style && ended_with_sep) {
        while end > prefix_len && !is_version_folder_separator(bytes[end - 1], windows_style) {
            end -= 1;
        }
        while end > prefix_len && is_version_folder_separator(bytes[end - 1], windows_style) {
            end -= 1;
        }
        if end <= prefix_len {
            return None;
        }
    }

    let levels = if include_leaf { 5 } else { 4 };
    for _ in 0..levels {
        if end <= prefix_len {
            return None;
        }
        let mut comp_start = end;
        while comp_start > prefix_len
            && !is_version_folder_separator(bytes[comp_start - 1], windows_style)
        {
            comp_start -= 1;
        }
        let mut root_end = comp_start;
        while root_end > prefix_len
            && is_version_folder_separator(bytes[root_end - 1], windows_style)
        {
            root_end -= 1;
        }
        if is_version_name(&path[comp_start..end]) {
            let mut depth = 0usize;
            let mut index = prefix_len;
            while index < root_end {
                while index < root_end && is_version_folder_separator(bytes[index], windows_style) {
                    index += 1;
                }
                let seg_start = index;
                while index < root_end && !is_version_folder_separator(bytes[index], windows_style)
                {
                    index += 1;
                }
                if index > seg_start {
                    let segment = &path[seg_start..index];
                    if segment == "." || segment == ".." {
                        return None;
                    }
                    depth += 1;
                }
            }
            if depth < 2 {
                return None;
            }
            return Some(path[..root_end].to_owned());
        }
        end = root_end;
    }
    None
}

/// Resolves the folder-of-versions rule (with trailing `\` on Windows or `/` on Linux/macOS)
/// for `path` using caller-supplied filesystem facts for its candidate root.
pub fn version_folder_rule(
    platform: VersionFolderPlatform,
    path: &str,
    directory: &VersionFolderDirectory,
    home: Option<&str>,
) -> Option<String> {
    let root = version_folder_candidate_root(platform, path)?;
    let allowed = match directory {
        VersionFolderDirectory::Entries(entries) => entries
            .iter()
            .all(|entry| !entry.is_empty() && (entry.starts_with('.') || is_version_name(entry))),
        VersionFolderDirectory::PermissionDenied => {
            platform == VersionFolderPlatform::Macos
                && home.is_some_and(|home| {
                    let trimmed = home.trim_end_matches('/');
                    !trimmed.is_empty()
                        && trimmed.starts_with('/')
                        && root.starts_with(trimmed)
                        && root[trimmed.len()..].starts_with("/Library/")
                })
        }
        VersionFolderDirectory::Unavailable => false,
    };
    if !allowed {
        return None;
    }
    let separator = if platform == VersionFolderPlatform::Windows {
        '\\'
    } else {
        '/'
    };
    Some(format!("{root}{separator}"))
}
