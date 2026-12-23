//! Provider configurations retain their routing graph; Elarni owns local resources.
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::ops::Bound;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::compiler::{
    CompileError, FNV_PRIME, apply_outbound_runtime, compile_owned_config, compile_routes,
    fallback_rule, fnv1a_64_from, is_client_protocol, normalize_legacy_reality_names,
};
use crate::dns_names::{DnsName, canonical_query_name, parse_dns_name};
use crate::model::{
    PacketBackend, PreferredIp, ProfileDnsMode, RouteModel, RouteModelV2, RuntimeOptions,
};

pub use crate::policy_manifest::PolicyGroupPreparationStatus;
pub use crate::rule_sets::FailoverLeftOut;

/// Logical responsibility domain that owns an outbound / endpoint path (Plan §2.2 F1/F2,
/// §2.4 F3, §4.3 PR 11). Matches [`crate::outbound_registry::OwnershipDomain`] wire names.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum EndpointOwnerKind {
    #[default]
    DefaultPrimary,
    Provider,
    Recovery,
    PerApp,
    PolicyFixed,
    PolicyGroup,
    Helper,
}

impl EndpointOwnerKind {
    /// Whether the tunnel starts without this server: only one app, rule or failure needs it.
    pub(crate) const fn is_optional(self) -> bool {
        matches!(
            self,
            Self::Recovery | Self::PerApp | Self::PolicyFixed | Self::PolicyGroup
        )
    }
}

/// Identifies one `(group, member)` slot pair in a [`crate::policy_manifest::PolicyManifest`]
/// that owns a shared physical endpoint.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroupMemberRef {
    pub group: u32,
    pub member: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileEndpoint {
    pub host: String,
    pub port: u16,
    pub address_path: String,
    pub stream_path: Option<String>,
    pub endpoint_string: bool,
    pub physical: bool,
    pub supports_tcp_probe: bool,
    pub addresses: Vec<String>,
    pub domain_strategy: String,
    /// `XDNS_RESOLVER` for an address an XDNS outbound sends its questions to: one of several
    /// the outbound can do without, written as it stays. None for the server an outbound dials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outbound_tag: String,
    #[serde(default)]
    pub owner_kind: EndpointOwnerKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_slots: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_slots: Vec<PolicyGroupMemberRef>,
    /// The tunnel starts without this server ([`EndpointOwnerKind::is_optional`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    /// Which of [`ProfileEndpoints::dns_sections`] names the host; none when no hosts do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_section: Option<usize>,
}

/// What `profileEndpoints` answers.
pub struct ProfileEndpoints {
    pub endpoints: Vec<ProfileEndpoint>,
    pub probe_lanes: Vec<String>,
    /// The hosts the endpoints are found by, each as the config the core's `profileHostMappings`
    /// takes: `{"dns": {"hosts": …}}`.
    pub dns_sections: Vec<String>,
}

/// Optional authoritative ownership context supplied to [`profile_endpoints_with_context`].
#[derive(Default)]
pub struct EndpointContext<'a> {
    pub policy_manifest: Option<&'a crate::policy_manifest::PolicyManifest>,
    pub failover: Option<&'a ProfileFailover>,
    pub reserve_failover: Option<(&'a str, &'a BTreeSet<String>)>,
    pub raw_config_bytes: Option<&'a [u8]>,
}

/// Per-endpoint preparation status emitted by [`evaluate_prepare_config_with_reserve`] (Plan §2.4 F3, §3.5, §4.3 PR 11).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EndpointPreparationStatus {
    Prepared,
    Failed,
    ClosedByDependency,
    Skipped,
}

/// Per-path endpoint outcome returned by preparation (F3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointPreparationOutcome {
    pub address_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outbound_tag: String,
    pub host: String,
    pub port: u16,
    pub physical: bool,
    pub owner_kind: EndpointOwnerKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_slots: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_slots: Vec<PolicyGroupMemberRef>,
    pub status: EndpointPreparationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_address: Option<String>,
    pub pinned: bool,
    pub domain_strategy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_addresses: Vec<String>,
}

/// Strict responsibility-based readiness evaluation for a prepared configuration (F2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparationReadiness {
    pub requires_default_proxy: bool,
    pub default_ready: bool,
    pub primary_usable: bool,
    pub recovery_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usable_recovery_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_recovery_tag: Option<String>,
    pub explicit_direct_fallback: bool,
    pub prepared_policy_groups: usize,
    pub total_policy_groups: usize,
}

/// Optional policy/recovery controls passed to [`evaluate_prepare_config_with_reserve`].
#[derive(Default)]
pub struct PrepareOptions<'a> {
    pub policy_manifest: Option<&'a crate::policy_manifest::PolicyManifest>,
    pub failover: Option<&'a ProfileFailover>,
    /// When `true` and primary Default Proxy fails, promote the first compatible prepared
    /// Recovery replacement into the failover balancer (and `elarniRuleSets.start` if it owns a
    /// rule set). Legacy v1 `prepare_config` leaves this `false` unless `elarniRuleSets.start`
    /// or the failover balancer already selects a surviving Recovery member.
    pub allow_recovery_fallback: bool,
    pub raw_config_bytes: Option<&'a [u8]>,
}

/// Full F2/F3 preparation result returned by [`evaluate_prepare_config_with_reserve`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedConfigReport {
    pub config: Value,
    pub config_bytes: Vec<u8>,
    pub policy_manifest: Option<crate::policy_manifest::PolicyManifest>,
    pub path_outcomes: Vec<EndpointPreparationOutcome>,
    pub readiness: PreparationReadiness,
    pub closed_outbounds: Vec<String>,
    pub closed_groups: Vec<u32>,
    pub group_statuses: Vec<PolicyGroupPreparationStatus>,
    pub preparation_digest: String,
}

/// The `ProfileEndpoint::role` of an XDNS resolver.
pub(crate) const XDNS_RESOLVER: &str = "xdnsResolver";

pub struct CompiledProfile {
    pub config: Vec<u8>,
    pub endpoints: Vec<ProfileEndpoint>,
    /// Set when servers stand in for the first outbound (RuntimeOptions::failover_servers and
    /// failover_candidates).
    pub failover: Option<ProfileFailover>,
    /// The failover candidates that do not stand in, each with the reason.
    pub left_out: Vec<FailoverLeftOut>,
    /// Supplemental policy manifest emitted whenever policy routing (`RouteModelV2`) is compiled.
    pub policy_manifest: Option<crate::policy_manifest::PolicyManifest>,
    /// Finalized resource budget summary paired with `policy_manifest`.
    pub budget: Option<crate::policy_manifest::PolicyBudgetReport>,
    /// Structured DNS warnings (e.g. suppressed `SystemDomains` overlapping a protected rule).
    pub dns_warnings: Vec<crate::compiler::PolicyDnsWarning>,
    /// The prefix of the tags that are Elarni's in `config` (`Tunnel::prefix`).
    pub(crate) prefix: String,
}

/// Result of [`compile_profile_with_retained`]: the compiled profile alongside the in-memory
/// retained-outbound snapshot for subsequent compiles and the F4 [`ReconciliationReport`].
pub struct CompiledProfileReconciled {
    pub profile: CompiledProfile,
    pub retained: Vec<crate::outbound_registry::RetainedOutbound>,
    pub reconciliation: crate::outbound_registry::ReconciliationReport,
}

impl std::fmt::Debug for CompiledProfileReconciled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CompiledProfileReconciled(endpoints={}, retained={}, reconciliation={:?})",
            self.profile.endpoints.len(),
            self.retained.len(),
            self.reconciliation
        )
    }
}

/// Canonical effective DNS-host view for a physical outbound: captures exact-key entries
/// (including literal IPs, domain aliases, and blocked answers like `#3` or `[]`) along the
/// alias chain starting from the outbound's hostnames, plus all pattern-based host keys
/// (`domain:`, `regexp:`, `keyword:`, `geosite:`, `ext:`, ...) whenever the outbound dials a
/// hostname. Empty for IP-literal outbounds.
///
/// Pattern rules are held behind an `Arc` built once per `dns.hosts` table via
/// [`DnsHostViewIndex`] so multiple hostname outbounds and speculative rule-set clones share one
/// immutable copy instead of cloning the full pattern table per outbound. So are the exact entries,
/// of which a view holds only which ones are its own: a table may hold long lists.
#[derive(Clone, Default)]
pub struct OutboundDnsView {
    hosts: Arc<ExactHosts>,
    /// The places of its entries in `hosts`, a bit for each.
    places: Arc<[u64]>,
    pub patterns: Arc<BTreeMap<String, Value>>,
}

/// The exact entries of a `dns.hosts` table in the order of their names, and the text of the table
/// as far as the views were hashed.
#[derive(Default)]
struct ExactHosts {
    entries: Vec<(String, Vec<Value>)>,
    /// The entries as JSON.
    texts: OnceLock<Vec<String>>,
    /// For each word of `OutboundDnsView::places` the entries of the first view that had any there.
    words: Vec<OnceLock<(u64, HashedText)>>,
    patterns: OnceLock<HashedText>,
}

impl ExactHosts {
    /// The entries at the `places` of one word as JSON.
    fn texts(&self, word: usize, places: u64) -> impl Iterator<Item = &str> {
        let texts = self.texts.get_or_init(|| {
            let entries = self.entries.iter();
            entries
                .map(|(name, values)| format!("{}:{}", json!(name), json!(values)))
                .collect()
        });
        places_in(word, places).map(|place| texts[place].as_str())
    }
}

fn places_in(word: usize, places: u64) -> impl Iterator<Item = usize> {
    let bits = (0..64).filter(move |bit| places >> bit & 1 == 1);
    bits.map(move |bit| word * 64 + bit)
}

/// A text that many hashes take in. FNV-1a changes the low byte of its state by each byte and
/// multiplies the state, so a state leads over a text to where its low byte alone leads, plus the rest
/// of it times the power of the prime: one pass over the text for each low byte it is reached with.
struct HashedText {
    text: String,
    power: u64,
    from: [OnceLock<u64>; 256],
}

impl HashedText {
    fn new(text: String) -> Self {
        let power = text
            .bytes()
            .fold(1, |power: u64, _| power.wrapping_mul(FNV_PRIME));
        Self {
            text,
            power,
            from: [const { OnceLock::new() }; 256],
        }
    }

    fn hash(&self, state: u64) -> u64 {
        let low = state & 0xff;
        let led = self.from[low as usize].get_or_init(|| fnv1a_64_from(low, self.text.as_bytes()));
        (state - low).wrapping_mul(self.power).wrapping_add(*led)
    }
}

impl OutboundDnsView {
    pub fn is_empty(&self) -> bool {
        self.places.iter().all(|word| *word == 0) && self.patterns.is_empty()
    }

    /// Its exact entries, in the order of their names.
    pub(crate) fn exact(&self) -> impl Iterator<Item = &(String, Vec<Value>)> {
        let words = self.places.iter().enumerate();
        words
            .flat_map(|(word, places)| places_in(word, *places))
            .map(|place| &self.hosts.entries[place])
    }

    /// The FNV-1a `state` after this view as JSON: `{"exact":{...},"patterns":{...}}`.
    pub(crate) fn hash(&self, state: u64) -> u64 {
        let mut state = fnv1a_64_from(state, br#"{"exact":{"#);
        let words = self.places.iter().enumerate();
        let joined = |state, (index, text): (usize, &str)| {
            let state = if index == 0 {
                state
            } else {
                fnv1a_64_from(state, b",")
            };
            fnv1a_64_from(state, text.as_bytes())
        };
        for (index, (word, &places)) in words.filter(|(_, places)| **places != 0).enumerate() {
            if index != 0 {
                state = fnv1a_64_from(state, b",");
            }
            let (known, hashed) = self.hosts.words[word].get_or_init(|| {
                let texts: Vec<_> = self.hosts.texts(word, places).collect();
                (places, HashedText::new(texts.join(",")))
            });
            state = if *known == places {
                hashed.hash(state)
            } else {
                let texts = self.hosts.texts(word, places).enumerate();
                texts.fold(state, joined)
            };
        }
        let patterns = self.hosts.patterns.get_or_init(|| {
            HashedText::new(format!(r#"}},"patterns":{}}}"#, json!(*self.patterns)))
        });
        patterns.hash(state)
    }
}

impl PartialEq for OutboundDnsView {
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.hosts, &other.hosts) {
            return self.places == other.places;
        }
        self.patterns == other.patterns && self.exact().eq(other.exact())
    }
}

impl Eq for OutboundDnsView {}

impl std::fmt::Debug for OutboundDnsView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "OutboundDnsView(exact={}, patterns={})",
            self.exact().count(),
            self.patterns.len()
        )
    }
}

/// Server identity for failover deduplication: the standing outbound (without tag) paired with
/// its effective DNS-host resolution view (exact IPs, aliases, blocked answers, and pattern keys).
pub(crate) type ServerIdentity = (Value, OutboundDnsView);

/// Returns the normalized exact hostname if `key` is a bare domain or `full:` key; returns `None`
/// for pattern/matcher keys (`domain:`, `regexp:`, `geosite:`, `keyword:`, `dotless:`, `ext:`, ...).
/// Preserves trailing dots because Xray's `FullMatcherGroup` matches configured keys verbatim
/// (case-insensitively) without stripping trailing dots.
pub(crate) fn exact_host_key(key: &str) -> Option<String> {
    let bare = key.strip_prefix("full:").unwrap_or(key);
    if bare.contains(':') || bare.starts_with("*.") {
        return None;
    }
    Some(bare.to_ascii_lowercase())
}

fn normalize_host_entry(entry: &str) -> String {
    if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        ip.to_string()
    } else {
        entry.to_ascii_lowercase()
    }
}

fn normalize_host_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::Array(vec![Value::String(normalize_host_entry(s))]),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::String(s) => Value::String(normalize_host_entry(s)),
                    other => other.clone(),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The other names a normalized hosts value leads to.
fn alias_targets(value: &Value) -> impl Iterator<Item = &str> {
    let values = json_array(value).iter().filter_map(Value::as_str);
    values.filter(|target| {
        !target.is_empty()
            && !target.starts_with('#')
            && target.parse::<std::net::IpAddr>().is_err()
    })
}

fn canonicalize_dns_host_name(name: String, wildcards: bool) -> String {
    if wildcards {
        let bare = name.strip_suffix('.').unwrap_or(&name);
        if let Ok(url::Host::Domain(domain)) = url::Host::parse(bare) {
            return domain;
        }
        return bare.to_owned();
    }
    name
}

/// Pre-indexed normalized `dns.hosts` table built once per DNS map so every hostname-based
/// outbound shares a single `Arc<BTreeMap<String, Value>>` of pattern rules and resolves exact
/// alias chains without cloning or rescanning the full `dns.hosts` table per outbound.
pub(crate) struct DnsHostViewIndex {
    wildcards: bool,
    patterns: Arc<BTreeMap<String, Value>>,
    hosts: Arc<ExactHosts>,
    /// The places of the names each entry of `hosts` leads to.
    leads: Vec<Vec<usize>>,
    /// The places the patterns lead to, which every view has: a bit for each.
    led: Vec<u64>,
}

impl DnsHostViewIndex {
    pub(crate) fn new(dns_hosts: &Value) -> Self {
        let none = serde_json::Map::new();
        let map = dns_hosts.as_object().unwrap_or(&none);
        // With wildcard hosts, Xray canonicalizes exact names, including alias targets.
        // Without wildcards the legacy full matcher still distinguishes a trailing dot.
        let wildcards = map
            .keys()
            .any(|key| key.strip_prefix("full:").unwrap_or(key).starts_with("*."));
        let mut patterns = BTreeMap::new();
        let mut exact_by_canonical: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for (key, value) in map {
            let normalized = normalize_host_value(value);
            if let Some(exact_name) = exact_host_key(key) {
                let canonical = canonicalize_dns_host_name(exact_name, wildcards);
                exact_by_canonical
                    .entry(canonical)
                    .or_default()
                    .push(normalized);
            } else {
                // Preserve pattern key casing verbatim (e.g. `regexp:^edge\d` vs `regexp:^edge\D`).
                patterns.insert(key.clone(), normalized);
            }
        }
        for matched in exact_by_canonical.values_mut() {
            matched.sort_by_cached_key(Value::to_string);
        }
        let entries: Vec<_> = exact_by_canonical.into_iter().collect();
        let words = entries.len().div_ceil(64);
        let mut index = Self {
            wildcards,
            patterns: Arc::new(patterns),
            hosts: Arc::new(ExactHosts {
                entries,
                texts: OnceLock::new(),
                words: (0..words).map(|_| OnceLock::new()).collect(),
                patterns: OnceLock::new(),
            }),
            leads: Vec::new(),
            led: vec![0; words],
        };
        let places = |values: &mut dyn Iterator<Item = &Value>| {
            let names = values.flat_map(alias_targets);
            names.filter_map(|name| index.place(name)).collect()
        };
        let entries = index.hosts.entries.iter();
        let leads = entries.map(|(_, values)| places(&mut values.iter()));
        let leads = leads.collect();
        let led = places(&mut index.patterns.values());
        index.leads = leads;
        index.led = index.follow(led);
        index
    }

    /// Where the entry of a name is.
    fn place(&self, name: &str) -> Option<usize> {
        let name = canonicalize_dns_host_name(name.to_owned(), self.wildcards);
        let entries = &self.hosts.entries;
        entries.binary_search_by(|(known, _)| known.cmp(&name)).ok()
    }

    /// The places the patterns lead to, the `next` ones and those they lead to.
    fn follow(&self, mut next: Vec<usize>) -> Vec<u64> {
        let mut found = self.led.clone();
        while let Some(place) = next.pop() {
            let (word, bit) = (&mut found[place / 64], 1 << (place % 64));
            if *word & bit == 0 {
                *word |= bit;
                next.extend(&self.leads[place]);
            }
        }
        found
    }

    pub(crate) fn view_for(&self, endpoints: &[ProfileEndpoint], index: usize) -> OutboundDnsView {
        let base = format!("/outbounds/{index}/");
        let names: BTreeSet<String> = endpoints
            .iter()
            .filter(|endpoint| endpoint.physical && endpoint.address_path.starts_with(&base))
            .map(|endpoint| endpoint.host.trim_end_matches('.').to_ascii_lowercase())
            .filter(|host| !host.is_empty() && host.parse::<std::net::IpAddr>().is_err())
            .collect();
        if names.is_empty() {
            return OutboundDnsView::default();
        }
        let places = names.iter().filter_map(|name| self.place(name)).collect();
        OutboundDnsView {
            hosts: Arc::clone(&self.hosts),
            places: self.follow(places).into(),
            patterns: Arc::clone(&self.patterns),
        }
    }
}

/// Computes the effective DNS-host view affecting physical endpoints of outbound `index`.
pub(crate) fn outbound_dns_view(
    endpoints: &[ProfileEndpoint],
    index: usize,
    dns_hosts: &Value,
) -> OutboundDnsView {
    let base = format!("/outbounds/{index}/");
    let has_hostname = endpoints.iter().any(|endpoint| {
        endpoint.physical
            && endpoint.address_path.starts_with(&base)
            && !endpoint.host.trim_end_matches('.').is_empty()
            && endpoint
                .host
                .trim_end_matches('.')
                .parse::<std::net::IpAddr>()
                .is_err()
    });
    if !has_hostname || !dns_hosts.is_object() {
        return OutboundDnsView::default();
    }
    DnsHostViewIndex::new(dns_hosts).view_for(endpoints, index)
}

/// A tunnel as one profile compiles to, before the servers of other rules join it (rule_sets.rs).
pub(crate) struct Tunnel {
    pub(crate) config: Value,
    pub(crate) failover: Option<ProfileFailover>,
    /// The tag of its first outbound, and the prefix of the tags that are Elarni's in it.
    pub(crate) first: String,
    pub(crate) prefix: String,
    /// Whether a server can stand in for its first outbound: that is a server, and the
    /// profile's rules do not choose among its servers.
    pub(crate) led: bool,
    /// Its servers as their profiles give them (without tags) together with their effective
    /// bootstrap addresses: the first outbound's and those of `failover`.
    pub(crate) servers: Vec<ServerIdentity>,
    /// What the primary profile says beyond its first server, for fast-path sharing on
    /// `same_routes` candidates.
    pub(crate) own_rules: OwnRules,
    pub(crate) preferred_ip: Option<PreferredIp>,
    /// Compile-scoped outbound ownership registry tracking permanently reserved primary/Recovery
    /// tags, placed outbounds, full effective configurations, endpoints, and logical owners.
    pub(crate) registry: crate::outbound_registry::OutboundRegistry,
    /// Committed combined input bytes and charged policy server/group slots accounted against
    /// the active device-class input budget.
    pub(crate) charged_inputs: crate::compiler::ChargedPolicyInputs,
    /// Un-digested policy manifest draft carried from v2 compilation until final JSON bytes exist.
    pub(crate) policy_draft: Option<crate::policy_manifest::PolicyManifestDraft>,
    /// Structured DNS warnings carried from v2 compilation.
    pub(crate) dns_warnings: Vec<crate::compiler::PolicyDnsWarning>,
}

impl Tunnel {
    pub(crate) fn retained_outbounds(&self) -> Vec<crate::outbound_registry::RetainedOutbound> {
        self.registry.retained_snapshot()
    }
}

/// What the core's failover (libXray's failover.go) is started with: the balancer that holds the
/// server in use, and the servers' outbounds in the order they are tried, the profile's first
/// outbound first.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFailover {
    pub balancer: String,
    pub members: Vec<ProfileFailoverMember>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFailoverMember {
    pub tag: String,
    /// The server's place in RuntimeOptions::failover_servers, or in failover_candidates; neither
    /// for the first outbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<usize>,
    /// The rule set the tunnel runs under on this server (the config's "elarniRuleSets"); none
    /// for the tunnel's own rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
}

/// How many servers stand in for the first outbound; the rest of the list is not compiled. Each
/// is an outbound whose address is resolved before the start.
pub(crate) const FAILOVER_SERVERS: usize = 8;

/// Whether the profile's own rules choose among its servers: one sends its traffic to a balancer,
/// or to a server that is not the first outbound. The core's failover moves only what goes to the
/// first outbound: it would report a backup such a rule's traffic never reaches, and the app,
/// which leaves a failed server to a core that selects, would stay on it. The app changes the
/// servers of such a profile itself.
pub(crate) fn chooses_among_servers(profile: &Value, outbounds: &[Value]) -> bool {
    let servers: BTreeSet<&str> = outbounds
        .iter()
        .skip(1)
        .filter(|outbound| {
            outbound["protocol"]
                .as_str()
                .is_some_and(is_client_protocol)
        })
        .filter_map(|outbound| outbound["tag"].as_str())
        .collect();
    profile
        .pointer("/routing/rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|rule| {
            rule.get("balancerTag")
                .is_some_and(|tag| !tag.is_null() && tag != "")
                || rule["outboundTag"]
                    .as_str()
                    .is_some_and(|tag| servers.contains(tag))
        })
}

pub(crate) fn chooses_among_servers_with_imported(
    profile: &Value,
    outbounds: &[Value],
    imported: &ImportedGroupPlan,
) -> bool {
    if chooses_among_servers(profile, outbounds) {
        return true;
    }
    if imported.tag_to_auto_group.is_empty() {
        return false;
    }
    if outbounds
        .first()
        .and_then(|outbound| outbound["tag"].as_str())
        .is_some_and(|tag| imported.tag_to_auto_group.contains_key(tag))
    {
        return true;
    }
    profile
        .pointer("/routing/rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|rule| {
            rule["outboundTag"]
                .as_str()
                .is_some_and(|tag| imported.tag_to_auto_group.contains_key(tag))
        })
}

/// What a profile says beyond its first server: its DNS, its rules, the outbounds those rules
/// lead to and the other sections the compile reads. The tunnel that runs is the first
/// outbound's, so a server stands in for it only when its own profile says the same of these
/// (`same`): behind that tunnel it would otherwise run under rules that are not its own, and the
/// app, whose selection follows the core to it, would name a tunnel that the next start changes.
/// What it says counts as far as the tunnel reads it: two profiles that differ in what the
/// compile drops are the same tunnel.
pub(crate) struct OwnRules {
    /// The sections as the tunnel reads them, without the hosts of its DNS.
    rules: Value,
    /// Whether the tunnel takes a profile's own DNS (`reads_profile_dns`).
    pub(crate) reads_dns: bool,
    /// The hosts of its DNS: they answer the apps, and they hold its server's address.
    hosts: serde_json::Map<String, Value>,
    /// The names its first outbound connects to and the names its hosts lead those through.
    names: BTreeSet<String>,
}

impl OwnRules {
    /// Whether two profiles say the same. Their hosts may differ only in what they say of the two
    /// servers' own names: a failover server's address is kept for it (`failover_outbound`).
    pub(crate) fn same(&self, other: &Self) -> bool {
        let rest = |own: &Self| -> BTreeMap<String, Value> {
            own.hosts
                .iter()
                .filter(|(key, _)| {
                    let name = host_key(key);
                    !self.names.contains(&name) && !other.names.contains(&name)
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        };
        self.rules == other.rules && rest(self) == rest(other)
    }
}

/// The name a hosts key answers by itself, as `profile_endpoints` reads it.
pub(crate) fn host_key(key: &str) -> String {
    key.strip_prefix("full:")
        .unwrap_or(key)
        .to_ascii_lowercase()
}

/// The hosts by the name each answers. The first matching key wins, as in a linear search.
fn hosts_by_name<'a>(
    hosts: impl IntoIterator<Item = (&'a String, &'a Value)>,
) -> BTreeMap<String, &'a Value> {
    let mut by_name = BTreeMap::new();
    for (key, value) in hosts {
        by_name.entry(host_key(key)).or_insert(value);
    }
    by_name
}

/// How many names a lookup in the hosts follows, and how many addresses it takes.
const MAX_LED_NAMES: usize = 64;
const MAX_BOOTSTRAP_ADDRESSES: usize = 64;

/// What a name leads to, as far as a lookup reads it.
pub(crate) struct HostAnswer {
    /// Addresses, or (as errors) names in lower case, in order and each once.
    values: Vec<Result<String, String>>,
    /// The names again as `led_names` takes them: from the last on.
    names: Vec<String>,
}

fn host_answer(value: &Value) -> HostAnswer {
    let values = match value {
        Value::String(_) => std::slice::from_ref(value),
        value => json_array(value),
    };
    let read = |value: &Value| {
        let value = value.as_str()?;
        Some(match value.parse::<std::net::IpAddr>() {
            Ok(address) => Ok(address.to_string()),
            Err(_) => Err(value.to_ascii_lowercase()),
        })
    };
    let (mut seen, mut addresses, mut names) = (BTreeSet::new(), 0, 0);
    let taken = values.iter().filter_map(read).filter(|found| {
        let (count, most) = match found {
            Ok(_) => (&mut addresses, MAX_BOOTSTRAP_ADDRESSES),
            Err(_) => (&mut names, MAX_LED_NAMES),
        };
        let taken = *count < most && seen.insert(found.clone());
        *count += usize::from(taken);
        taken
    });
    let mut seen_last = BTreeSet::new();
    let last = values.iter().rev().filter_map(|value| read(value)?.err());
    HostAnswer {
        values: taken.collect(),
        names: last
            .filter(|name| seen_last.insert(name.clone()))
            .take(MAX_LED_NAMES)
            .collect(),
    }
}

pub(crate) fn host_answers<'a>(
    hosts: impl IntoIterator<Item = (&'a String, &'a Value)>,
) -> BTreeMap<String, HostAnswer> {
    let by_name = hosts_by_name(hosts).into_iter();
    by_name
        .map(|(name, value)| (name, host_answer(value)))
        .collect()
}

/// Adds the [own] hosts whose name no key of [hosts] answers.
pub(crate) fn add_missing_hosts(
    hosts: &mut serde_json::Map<String, Value>,
    own: impl IntoIterator<Item = (String, Value)>,
) {
    let mut named: BTreeSet<String> = hosts.keys().map(|key| host_key(key)).collect();
    for (name, value) in own {
        if named.insert(host_key(&name)) {
            hosts.insert(name, value);
        }
    }
}

/// Puts the [own] hosts in place of every key of [hosts] for the same name; the last of one name
/// stays.
pub(crate) fn replace_hosts(
    hosts: &mut serde_json::Map<String, Value>,
    own: impl IntoIterator<Item = (String, Value)>,
) {
    let own: BTreeMap<String, (String, Value)> = own
        .into_iter()
        .map(|(name, value)| (host_key(&name), (name, value)))
        .collect();
    hosts.retain(|name, _| !own.contains_key(&host_key(name)));
    hosts.extend(own.into_values());
}

/// Whether the tunnel takes a profile's own DNS, its resolvers and its fake DNS pool: not with
/// the app's resolvers in force, and not under a routing profile's own DNS, which outranks the
/// provider's, as in Happ.
fn reads_profile_dns(runtime: &RuntimeOptions, routes: Option<&RouteModel>) -> bool {
    runtime.profile_dns_mode == ProfileDnsMode::Inherit
        && runtime.use_dns_from_json
        && routes.is_none_or(|routes| routes.dns_policy.is_none())
}

pub(crate) fn own_rules(profile: &Value, reads_dns: bool) -> OwnRules {
    let mut rules = serde_json::Map::new();
    let mut hosts = serde_json::Map::new();
    for key in [
        "inbounds",
        "dns",
        "routing",
        "observatory",
        "burstObservatory",
        "policy",
        "stats",
        "fakeDns",
        "fakedns",
    ] {
        let Some(mut value) = profile.get(key).filter(|value| !value.is_null()).cloned() else {
            continue;
        };
        if key == "dns"
            && let Some(Value::Object(own)) = value.get_mut("hosts").map(Value::take)
        {
            hosts = own;
            value.as_object_mut().unwrap().remove("hosts");
        }
        // The rest of its DNS is the tunnel's only where the compile takes it: with resolvers
        // of its own left, and not under the app's or a routing profile's.
        if key == "dns" && value.is_object() {
            value = with_usable_resolvers(&value);
            if !reads_dns
                || value["servers"]
                    .as_array()
                    .is_none_or(|servers| servers.is_empty())
            {
                continue;
            }
        }
        if matches!(key, "fakeDns" | "fakedns") && !reads_dns {
            continue;
        }
        // Elarni's listeners replace a profile's own: of those the compile reads the tags, and
        // only for rules that name a listener.
        if key == "inbounds" {
            let named = profile
                .pointer("/routing/rules")
                .and_then(Value::as_array)
                .is_some_and(|rules| rules.iter().any(|rule| rule.get("inboundTag").is_some()));
            if !named {
                continue;
            }
            let tags: BTreeSet<&str> = value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item["tag"].as_str())
                .collect();
            value = json!(tags);
        }
        if value.as_object().is_some_and(serde_json::Map::is_empty)
            || value.as_array().is_some_and(Vec::is_empty)
        {
            continue;
        }
        rules.insert(key.to_ascii_lowercase(), value);
    }
    let outbounds = profile["outbounds"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    // What the rules name, where the profile has something that names outbounds: the other
    // outbounds as they are, and the first one's tag.
    if ["routing", "observatory", "burstobservatory"]
        .iter()
        .any(|key| rules.contains_key(*key))
    {
        if outbounds.len() > 1 {
            rules.insert("outbounds".into(), json!(outbounds[1..]));
        }
        if let Some(tag) = outbounds
            .first()
            .and_then(|first| first["tag"].as_str())
            .filter(|tag| !tag.is_empty())
        {
            rules.insert("first".into(), json!(tag));
        }
    }
    let mut names = BTreeSet::new();
    if !hosts.is_empty()
        && let Some(first) = outbounds.first()
    {
        let mut own = json!({"outbounds": [first]});
        let read = normalize_legacy_reality_names(&mut own).is_ok()
            && migrate_removed_keys(&mut own).is_ok();
        names = led_names(
            read.then(|| profile_endpoints(&own).ok())
                .flatten()
                .into_iter()
                .flatten()
                .map(|endpoint| endpoint.host.to_ascii_lowercase())
                .collect(),
            &host_answers(&hosts),
        );
    }
    OwnRules {
        rules: Value::Object(rules),
        reads_dns,
        hosts,
        names,
    }
}

/// The names a server connects to (`next`) and the names the hosts lead those through.
pub(crate) fn led_names(
    mut next: Vec<String>,
    hosts: &BTreeMap<String, HostAnswer>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    while let Some(name) = next.pop() {
        if name.parse::<std::net::IpAddr>().is_ok() || !names.insert(name.clone()) {
            continue;
        }
        if names.len() >= MAX_LED_NAMES {
            break;
        }
        let led = hosts.get(&name).into_iter().flat_map(|led| &led.names);
        next.extend(led.rev().cloned());
    }
    names
}

/// A name a failover server connects to and the addresses its profile's own hosts give it.
pub(crate) type FailoverHost = (String, Vec<String>);

/// A server as a profile: a node's outbound is a profile of one.
pub(crate) fn server_profile(server: &Value) -> Value {
    if server.get("outbounds").is_some() {
        server.clone()
    } else {
        json!({"outbounds": [server]})
    }
}

/// A profile's first outbound without its tag, taken out of the profile and read as a profile's
/// own outbounds are. None for what cannot stand in for another server: no client, one that
/// names no server, or one that dials through another outbound, which is not copied with it.
pub(crate) fn standing_outbound(profile: &mut Value) -> Option<Value> {
    let first = profile["outbounds"].get_mut(0)?.take();
    let mut profile = json!({"outbounds": [first]});
    validate_provider_policy(&profile).ok()?;
    normalize_legacy_reality_names(&mut profile).ok()?;
    migrate_removed_keys(&mut profile).ok()?;
    let mut outbound = profile["outbounds"][0].take();
    crate::compiler::strip_vless_reverse(&mut outbound);
    let object = outbound.as_object_mut()?;
    object.remove("tag");
    object.remove("sendThrough");
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .filter(|protocol| is_client_protocol(protocol))?
        .to_owned();
    let settings = object.get_mut("settings").and_then(Value::as_object_mut)?;
    if matches!(protocol.as_str(), "wireguard" | "amneziawg") {
        settings.insert("noKernelTun".to_owned(), json!(true));
    }
    if !outbound_dependencies(&outbound).is_empty() {
        return None;
    }
    Some(outbound)
}

/// The names of a tunnel's servers that its hosts give addresses, with those addresses: the
/// endpoints of the outbound at `index`, as `profile_endpoints` read them.
pub(crate) fn own_hosts(endpoints: &[ProfileEndpoint], index: usize) -> Vec<FailoverHost> {
    let base = format!("/outbounds/{index}/");
    endpoints
        .iter()
        .filter(|endpoint| {
            endpoint.address_path.starts_with(&base)
                && !endpoint.addresses.is_empty()
                && endpoint.host.parse::<std::net::IpAddr>().is_err()
        })
        .map(|endpoint| {
            (
                endpoint.host.to_ascii_lowercase(),
                endpoint.addresses.clone(),
            )
        })
        .collect()
}

/// The key of the addresses the backups of `RuntimeOptions::failover_servers` have of their own
/// servers, by the backup's outbound tag: `{tag: {name: [address]}}`. A backup's own hosts may hold
/// the only address of its server, as the first outbound's do; they stay out of the tunnel's DNS,
/// where they would answer that name for every app before any move, and a backup of another
/// subscription would choose where the apps' lookups of, say, a bank lead. `profile_endpoints`
/// reads them for that backup's endpoints alone, and `prepare_config` takes the key out: the core
/// never sees it.
pub(crate) const FAILOVER_HOSTS_KEY: &str = "elarniFailoverHosts";

/// Per-outbound scoped endpoint DNS hosts for compiled policy targets (`{tag: {host: [ip]}}`).
/// Overrides tunnel `dns.hosts` strictly for that policy target's endpoints without mutating or
/// polluting `config["dns"]["hosts"]`. `profile_endpoints` reads it and `prepare_config` removes it.
pub(crate) const POLICY_HOSTS_KEY: &str = "elarniPolicyHosts";

/// Per-outbound IP-family strategy override for policy targets whose protocol cannot carry
/// `streamSettings.sockopt.domainStrategy` (`shadowquic`): `{tag: "ForceIPv4" | "ForceIPv6"}`.
/// `profile_endpoints` reads it and `prepare_config` removes it.
pub(crate) const POLICY_STRATEGIES_KEY: &str = "elarniPolicyStrategies";

/// What went to the first outbound goes to a balancer that selects only it; the core's failover
/// overrides that selection with a server that stands in. A provider's balancer may have the name.
///
/// Enforces F1 by rewriting ONLY default-owned rules (`classify_rule_ownership`), leaving
/// Per-App, PolicyFixed, PolicyGroup, and explicit non-default rules untouched.
pub(crate) fn lead_to_balancer(
    rules: &mut [Value],
    routing: &mut serde_json::Map<String, Value>,
    first: &str,
    prefix: &str,
    registry: Option<&crate::outbound_registry::OutboundRegistry>,
) -> Result<String, CompileError> {
    lead_to_balancer_scoped(rules, routing, first, prefix, |_, rule| {
        crate::outbound_registry::classify_rule_ownership(rule, registry).allows_recovery_rewrite()
    })
}

/// Ownership-scoped variant of [`lead_to_balancer`] that rewrites `outboundTag == first` to the
/// Recovery failover balancer ONLY for rules where `is_default_owned(index, rule)` returns `true`
/// (F1).
pub(crate) fn lead_to_balancer_scoped<F>(
    rules: &mut [Value],
    routing: &mut serde_json::Map<String, Value>,
    first: &str,
    prefix: &str,
    is_default_owned: F,
) -> Result<String, CompileError>
where
    F: Fn(usize, &Value) -> bool,
{
    let balancers = routing.entry("balancers").or_insert_with(|| json!([]));
    if balancers.is_null() {
        *balancers = json!([]);
    }
    let balancers = balancers.as_array_mut().ok_or(CompileError::InvalidRoute)?;
    let mut balancer = format!("{prefix}failover");
    while balancers
        .iter()
        .any(|item| item["tag"] == balancer.as_str())
    {
        balancer.push('-');
    }
    for (index, rule) in rules.iter_mut().enumerate() {
        if rule["outboundTag"] == first
            && is_default_owned(index, rule)
            && let Some(rule) = rule.as_object_mut()
        {
            rule.remove("outboundTag");
            rule.insert("balancerTag".into(), json!(balancer));
        }
    }
    balancers.push(json!({"tag": balancer, "selector": [format!("elarni-exact:{first}")]}));
    Ok(balancer)
}

/// A failover server's outbound without its tag, read as a profile's own outbounds are: a node's
/// outbound, or its profile's first one after the user's group choices; and the addresses its
/// profile's own hosts give the names it connects to. None for what cannot stand in: no client,
/// one that names no server, one that dials through another outbound, which is not copied
/// with it, or one whose profile says otherwise than `rules`, the first outbound's `own_rules`.
fn failover_outbound(
    server: &Value,
    rules: &OwnRules,
    policy_group_import_version: u32,
) -> Option<(Value, Vec<FailoverHost>)> {
    let mut profile = server_profile(server);
    crate::compiler::reject_ambiguous_keys(&profile).ok()?;
    let imported =
        apply_group_selections_with_version(&mut profile, policy_group_import_version).ok()?;
    if chooses_among_servers_with_imported(
        &profile,
        profile["outbounds"]
            .as_array()
            .map_or(&[][..], Vec::as_slice),
        &imported,
    ) {
        return None;
    }
    if !own_rules(&profile, rules.reads_dns).same(rules) {
        return None;
    }
    let outbound = standing_outbound(&mut profile)?;
    // Read as the compiled config's endpoints are: a backup they cannot be read of would fail the
    // compile of the server it stands behind.
    let endpoints = profile_endpoints(
        &json!({"outbounds": [outbound], "dns": {"hosts": server.pointer("/dns/hosts")}}),
    )
    .ok()?;
    let hosts = own_hosts(&endpoints, 0);
    Some((outbound, hosts))
}

// Normalizes a DNS server address the way Xray's net.ParseAddress does before
// app/dns.NewServer parses it as a URL: strips one enclosing `[...]` pair, then
// trims Unicode boundary whitespace.
fn normalize_xray_dns_address(address: &str) -> &str {
    let stripped = address
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(address);
    stripped.trim()
}

// Xray's "localhost" server asks the system resolver, and its "+local" schemes dial outside
// routing, over sockets the platform keeps outside the tunnel: lookups would reach the ISP.
// Xray normalizes each address via net.ParseAddress and parses it with Go's url.Parse (where
// an empty trailing `#` fragment is omitted from u.String(), and non-ASCII runes are
// percent-encoded so only ASCII case variants match "localhost").
pub(crate) fn is_system_dns_address(address: &str) -> bool {
    let normalized = normalize_xray_dns_address(address);
    let bare = normalized.strip_suffix('#').unwrap_or(normalized);
    bare.eq_ignore_ascii_case("localhost")
        || normalized
            .split_once(':')
            .is_some_and(|(scheme, _)| scheme.to_ascii_lowercase().ends_with("+local"))
}

/// The host and port of a UDP resolver written "udp://HOST[:PORT]" or "HOST[:PORT]".
fn plain_dns_server(text: &str) -> Option<(&str, Option<u16>)> {
    let text = match text.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("udp") => {
            rest.strip_suffix('/').unwrap_or(rest)
        }
        _ => text,
    };
    if text.parse::<IpAddr>().is_ok() {
        return Some((text, None));
    }
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            match port {
                "" => (host, None),
                port => (host, Some(port.strip_prefix(':')?)),
            }
        }
        None => text
            .split_once(':')
            .map_or((text, None), |(host, port)| (host, Some(port))),
    };
    let port = match port {
        Some(port) => Some(crate::compiler::parse_strict_decimal_port(port)?),
        None => None,
    };
    let stops = |c: char| c.is_whitespace() || c.is_control() || "/?#@\\%:[]".contains(c);
    (!host.is_empty() && (host.contains(':') || !host.contains(stops))).then_some((host, port))
}

/// One of a provider's DNS servers as the tunnel takes it over. The core takes any address without a
/// scheme it knows for the host name of a UDP resolver, port and scheme included, or does not start with
/// it: "udp://" and a port in the address are read here, and any other such address is left out.
fn usable_resolver(server: &Value) -> Option<Value> {
    let Some(address) = server.as_str().or_else(|| server["address"].as_str()) else {
        return Some(server.clone());
    };
    if is_system_dns_address(address) {
        return None;
    }
    if uses_fake_dns(&json!({"servers": [address]})) {
        return Some(server.clone());
    }
    let text = normalize_xray_dns_address(address);
    let scheme = text.split_once(':').map_or("", |(scheme, _)| scheme);
    let url;
    // Hosts come before the schemes: "tcp:5353" is a host with a port.
    let (host, port) = if let Some(plain) = plain_dns_server(text) {
        plain
    } else if scheme.eq_ignore_ascii_case("h2c") {
        return Some(server.clone());
    } else if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("tcp") {
        url = crate::compiler::dns_server_text(text);
        (url.as_str(), None)
    } else {
        return None;
    };
    if host == address {
        return Some(server.clone());
    }
    // Without its port, such a name would be the system resolver or FakeDNS.
    if is_system_dns_address(host) || uses_fake_dns(&json!({"servers": [host]})) {
        return None;
    }
    if server.is_string() && port.is_none() {
        return Some(json!(host));
    }
    let mut server = if server.is_string() {
        json!({})
    } else {
        server.clone()
    };
    server["address"] = json!(host);
    if let Some(port) = port {
        server["port"] = json!(port);
    }
    Some(server)
}

/// A provider's DNS with the resolvers that the tunnel can take over.
fn with_usable_resolvers(dns: &Value) -> Value {
    let mut dns = dns.clone();
    // Only the user's own routing profile asks the network's resolver first (System DNS).
    if let Some(dns) = dns.as_object_mut() {
        dns.remove("systemLookup");
    }
    if let Some(servers) = dns.get_mut("servers").and_then(Value::as_array_mut) {
        *servers = servers.iter().filter_map(usable_resolver).collect();
    }
    dns
}

/// Sections the app supplies itself, never activated from a subscription. Reverse would let
/// the provider open connections into this device.
const APP_SECTIONS: &[&str] = &["log", "api", "env", "transport", "metrics", "reverse"];

/// Top-level sections a subscription's profile supplies.
const SUPPORTED: &[&str] = &[
    "remarks",
    "name",
    "inbounds",
    "outbounds",
    "dns",
    "routing",
    "observatory",
    "burstObservatory",
    "policy",
    "stats",
    "fakeDns",
    "fakedns",
];

/// A top-level profile key `compile_profile` drops: Xray and the Go importer ignore keys they
/// do not know (Happ's "meta", Xray's "version" and "geodata"). Known keys in another case
/// are not among them: Xray reads those.
pub(crate) fn ignored_top_level_key(key: &str) -> bool {
    key != "elarniGroups"
        && !SUPPORTED
            .iter()
            .chain(APP_SECTIONS)
            .any(|known| known.eq_ignore_ascii_case(key))
}

pub fn compile_profile(
    profile: Value,
    routes: Option<&RouteModel>,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
) -> Result<CompiledProfile, CompileError> {
    compile_profile_with_retained(
        profile,
        routes,
        socks_port,
        backend,
        mtu,
        runtime,
        preferred_ip,
        &[],
    )
    .map(|compiled| compiled.profile)
}

/// Compiles a profile with a v2 effective route model and optional
/// [`crate::model::PolicyRoutingRuntime`] (fixed targets and policy groups;
/// Plan §§2.2, 3.2, 3.5, 4.3 PRs 08–09).
pub fn compile_profile_v2(
    profile: Value,
    routes_v2: &RouteModelV2,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
) -> Result<CompiledProfile, CompileError> {
    compile_profile_v2_with_retained(
        profile,
        routes_v2,
        socks_port,
        backend,
        mtu,
        runtime,
        preferred_ip,
        &[],
    )
    .map(|compiled| compiled.profile)
}

/// Compiles a profile with a v2 effective route model and optional fixed-server policy targets
/// while reconciling placed outbound tags against an in-memory `retained` snapshot (F1 & F4).
#[allow(clippy::too_many_arguments)]
pub fn compile_profile_v2_with_retained(
    profile: Value,
    routes_v2: &RouteModelV2,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
    retained: &[crate::outbound_registry::RetainedOutbound],
) -> Result<CompiledProfileReconciled, CompileError> {
    compile_profile_internal(
        profile,
        None,
        Some(routes_v2),
        socks_port,
        backend,
        mtu,
        runtime,
        preferred_ip,
        retained,
    )
}

/// Compiles a profile while reconciling placed outbound tags against an in-memory `retained`
/// snapshot from a previous compile (F4), returning the compiled profile, the new retained
/// snapshot, and the [`crate::outbound_registry::ReconciliationReport`].
#[allow(clippy::too_many_arguments)]
pub fn compile_profile_with_retained(
    profile: Value,
    routes: Option<&RouteModel>,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
    retained: &[crate::outbound_registry::RetainedOutbound],
) -> Result<CompiledProfileReconciled, CompileError> {
    compile_profile_internal(
        profile,
        routes,
        None,
        socks_port,
        backend,
        mtu,
        runtime,
        preferred_ip,
        retained,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_profile_internal(
    profile: Value,
    routes: Option<&RouteModel>,
    routes_v2: Option<&RouteModelV2>,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
    retained: &[crate::outbound_registry::RetainedOutbound],
) -> Result<CompiledProfileReconciled, CompileError> {
    if !matches!(
        runtime.policy_group_import_version,
        POLICY_GROUP_IMPORT_DISABLED | POLICY_GROUP_IMPORT_V1
    ) {
        return Err(CompileError::InvalidOutbound);
    }
    if let Some(v2) = routes_v2 {
        crate::policy::validate_policy_routing_structure(v2, runtime.policy_routing.as_ref())
            .map_err(crate::compiler::policy_error_to_compile)?;
        if let Some(pr) = &runtime.policy_routing {
            crate::compiler::check_policy_input_budget(&profile, v2, runtime, pr.budget_class)?;
        }
    } else if runtime.policy_routing.is_some() {
        return Err(CompileError::InvalidPolicy("routesV2"));
    }
    let prefix;
    let policy_draft;
    let policy_servers;
    let dns_warnings;
    let (config, failover, left_out, next_retained, reconciliation) = if runtime
        .failover_candidates
        .is_empty()
    {
        let (tunnel, restart_reasons) = compile_tunnel_internal(
            profile,
            routes,
            routes_v2,
            socks_port,
            backend,
            mtu,
            runtime,
            preferred_ip,
            retained,
        )?;
        let reconciliation = tunnel
            .registry
            .finalize_reconciliation(retained, &restart_reasons);
        let next_retained = tunnel.retained_outbounds();
        let summary = tunnel
            .registry
            .budget_summary()
            .map_err(crate::compiler::budget_error_to_compile)?;
        policy_servers = summary
            .policy_fixed_outbounds
            .saturating_add(summary.policy_group_outbounds);
        policy_draft = tunnel.policy_draft;
        dns_warnings = tunnel.dns_warnings;
        prefix = tunnel.prefix;
        (
            tunnel.config,
            tunnel.failover,
            Vec::new(),
            next_retained,
            reconciliation,
        )
    } else {
        // A candidate's own tunnel is compiled as the tunnel is, by itself: the request its
        // server would be started with has no servers behind it.
        let mut own = runtime.clone();
        let candidates = std::mem::take(&mut own.failover_candidates);
        let requested_budget = own.failover_budget.take();
        let budget = match (requested_budget, own.policy_routing.as_ref()) {
            (Some(req), Some(pr)) => Some(req.intersect(
                crate::model::FailoverBudget::for_device_class(pr.budget_class, true),
            )),
            (None, Some(pr)) => Some(crate::model::FailoverBudget::for_device_class(
                pr.budget_class,
                true,
            )),
            (req, None) => req,
        };
        let policy_limits = own.policy_routing.as_ref().map(|pr| {
            crate::policy_budget::PolicyBudgetLimits::for_device_class(pr.budget_class, true)
        });
        let (mut tunnel, restart_reasons) = compile_tunnel_internal(
            profile,
            routes,
            routes_v2,
            socks_port,
            backend,
            mtu,
            &own,
            preferred_ip,
            retained,
        )?;
        policy_draft = tunnel.policy_draft.take();
        dns_warnings = std::mem::take(&mut tunnel.dns_warnings);
        let has_policy_groups = policy_draft
            .as_ref()
            .is_some_and(|draft| !draft.groups.is_empty());
        prefix = tunnel.prefix.clone();
        own.failover_servers.clear();
        let mut v1_candidate_own = own.clone();
        v1_candidate_own.policy_routing = None;
        let (config, failover, left_out, registry, reconciliation) = crate::rule_sets::stand_in(
            tunnel,
            &candidates,
            budget,
            policy_limits,
            own.policy_routing.as_ref(),
            policy_draft.as_ref(),
            own.policy_group_import_version,
            retained,
            restart_reasons,
            |server, candidate_routes, candidate_routes_v2, same_routes, candidate_preferred_ip| {
                if candidate_routes.is_some() && candidate_routes_v2.is_some() {
                    return Err(CompileError::InvalidRoute);
                }
                if same_routes && candidate_routes_v2.is_some() {
                    return Err(CompileError::InvalidRoute);
                }
                if same_routes {
                    compile_tunnel_internal(
                        server,
                        routes,
                        routes_v2,
                        socks_port,
                        backend,
                        mtu,
                        &own,
                        candidate_preferred_ip,
                        retained,
                    )
                } else if candidate_routes_v2.is_some() {
                    if routes_v2.is_none() {
                        Err(CompileError::UnsupportedPolicyTarget)
                    } else {
                        compile_tunnel_internal(
                            server,
                            None,
                            candidate_routes_v2,
                            socks_port,
                            backend,
                            mtu,
                            &own,
                            candidate_preferred_ip,
                            retained,
                        )
                    }
                } else if has_policy_groups {
                    Err(CompileError::UnsupportedPolicyTarget)
                } else {
                    compile_tunnel_internal(
                        server,
                        candidate_routes,
                        None,
                        socks_port,
                        backend,
                        mtu,
                        &v1_candidate_own,
                        candidate_preferred_ip,
                        retained,
                    )
                }
                .map(|(candidate_tunnel, _)| candidate_tunnel)
            },
        );
        let summary = registry
            .budget_summary()
            .map_err(crate::compiler::budget_error_to_compile)?;
        policy_servers = summary
            .policy_fixed_outbounds
            .saturating_add(summary.policy_group_outbounds);
        let next_retained = registry.retained_snapshot();
        (config, failover, left_out, next_retained, reconciliation)
    };
    let config_bytes = serde_json::to_vec(&config).map_err(|_| CompileError::InvalidOutbound)?;
    let (policy_manifest, budget) = match policy_draft {
        Some(draft) => {
            let (manifest, report) = draft
                .finalize(&config_bytes, &config, policy_servers)
                .map_err(|_| CompileError::InvalidPolicy("policyManifest"))?;
            (Some(manifest), Some(report))
        }
        None => (None, None),
    };
    let ProfileEndpoints { endpoints, .. } = profile_endpoints_internal(
        &config,
        false,
        &EndpointContext {
            policy_manifest: policy_manifest.as_ref(),
            failover: failover.as_ref(),
            reserve_failover: None,
            raw_config_bytes: Some(&config_bytes),
        },
        false,
    )?;
    Ok(CompiledProfileReconciled {
        profile: CompiledProfile {
            config: config_bytes,
            endpoints,
            failover,
            left_out,
            policy_manifest,
            budget,
            dns_warnings,
            prefix,
        },
        retained: next_retained,
        reconciliation,
    })
}

/// One profile's tunnel, with the servers of `RuntimeOptions::failover_servers` behind its first
/// outbound; `failover_candidates` are not read here.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn compile_tunnel(
    profile: Value,
    routes: Option<&RouteModel>,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
) -> Result<Tunnel, CompileError> {
    compile_tunnel_with_retained(
        profile,
        routes,
        socks_port,
        backend,
        mtu,
        runtime,
        preferred_ip,
        &[],
    )
    .map(|(tunnel, _)| tunnel)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_tunnel_with_retained(
    profile: Value,
    routes: Option<&RouteModel>,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
    retained: &[crate::outbound_registry::RetainedOutbound],
) -> Result<(Tunnel, Vec<crate::outbound_registry::RestartReason>), CompileError> {
    compile_tunnel_internal(
        profile,
        routes,
        None,
        socks_port,
        backend,
        mtu,
        runtime,
        preferred_ip,
        retained,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_tunnel_internal(
    mut profile: Value,
    routes: Option<&RouteModel>,
    routes_v2: Option<&RouteModelV2>,
    socks_port: u16,
    backend: PacketBackend,
    mtu: u16,
    runtime: &RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
    retained: &[crate::outbound_registry::RetainedOutbound],
) -> Result<(Tunnel, Vec<crate::outbound_registry::RestartReason>), CompileError> {
    if !matches!(
        runtime.policy_group_import_version,
        POLICY_GROUP_IMPORT_DISABLED | POLICY_GROUP_IMPORT_V1
    ) {
        return Err(CompileError::InvalidOutbound);
    }
    let mut charged_inputs = crate::compiler::ChargedPolicyInputs::default();
    let policy_limits = if let Some(v2) = routes_v2 {
        crate::policy::validate_policy_routing_structure(v2, runtime.policy_routing.as_ref())
            .map_err(crate::compiler::policy_error_to_compile)?;
        if let Some(pr) = &runtime.policy_routing {
            charged_inputs =
                crate::compiler::check_policy_input_budget(&profile, v2, runtime, pr.budget_class)?;
            Some(crate::policy_budget::PolicyBudgetLimits::for_device_class(
                pr.budget_class,
                true,
            ))
        } else {
            None
        }
    } else if runtime.policy_routing.is_some() {
        return Err(CompileError::InvalidPolicy("routesV2"));
    } else {
        None
    };
    let scaffold_routes = routes_v2.map(RouteModelV2::dns_scaffold);
    let routes = scaffold_routes.as_ref().or(routes);
    crate::compiler::reject_ambiguous_keys(&profile)?;
    let imported_plan =
        apply_group_selections_with_version(&mut profile, runtime.policy_group_import_version)?;
    let inherit_dns_settings = reads_profile_dns(runtime, routes);
    let profile_own_rules = own_rules(&profile, inherit_dns_settings);
    let root = profile
        .as_object_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    if root.get("transport").is_some_and(|value| {
        !value.is_null() && value.as_object().is_none_or(|object| !object.is_empty())
    }) {
        return Err(CompileError::InvalidOutbound);
    }
    for field in APP_SECTIONS {
        root.remove(*field);
    }
    root.retain(|key, _| !ignored_top_level_key(key));
    // Xray reads a known key in any case; a miscased one would slip past the checks here.
    if root.keys().any(|key| !SUPPORTED.contains(&key.as_str())) {
        return Err(CompileError::InvalidOutbound);
    }
    normalize_legacy_reality_names(&mut profile)?;
    migrate_removed_keys(&mut profile)?;
    validate_provider_policy_profile(&profile)?;
    let mut outbounds = profile["outbounds"]
        .as_array()
        .cloned()
        .filter(|items| !items.is_empty() && items.len() <= 1024)
        .ok_or(CompileError::InvalidOutbound)?;
    let reserved_tags: BTreeSet<String> = outbounds
        .iter()
        .filter_map(|outbound| outbound["tag"].as_str().map(str::to_owned))
        .collect();
    let mut tags = BTreeSet::new();
    for (index, outbound) in outbounds.iter_mut().enumerate() {
        crate::compiler::strip_vless_reverse(outbound);
        let object = outbound
            .as_object_mut()
            .ok_or(CompileError::InvalidOutbound)?;
        object.remove("sendThrough");
        let protocol = object
            .get("protocol")
            .and_then(Value::as_str)
            .ok_or(CompileError::InvalidOutbound)?
            .to_owned();
        if !is_client_protocol(&protocol)
            && !matches!(
                protocol.as_str(),
                "freedom" | "blackhole" | "dns" | "loopback"
            )
        {
            return Err(CompileError::InvalidOutbound);
        }
        if matches!(protocol.as_str(), "wireguard" | "amneziawg") {
            let settings = object
                .get_mut("settings")
                .and_then(Value::as_object_mut)
                .ok_or(CompileError::InvalidOutbound)?;
            settings.insert("noKernelTun".to_owned(), json!(true));
        }
        if object
            .get("tag")
            .is_none_or(|value| value.is_null() || value == "")
        {
            let mut tag = format!("provider-{index}");
            while reserved_tags.contains(&tag) || tags.contains(&tag) {
                tag.push('-');
            }
            object.insert("tag".into(), json!(tag));
        }
        let tag = object["tag"]
            .as_str()
            .filter(|tag| !tag.is_empty() && tag.len() <= 256 && !tag.chars().any(char::is_control))
            .ok_or(CompileError::InvalidOutbound)?;
        if !tags.insert(tag.to_owned()) {
            return Err(CompileError::InvalidOutbound);
        }
    }
    validate_dependencies(&outbounds, &tags)?;
    let first_tag = outbounds[0]["tag"].clone();
    let prefix = (0..)
        .map(|index| {
            if index == 0 {
                "elarni-".to_owned()
            } else {
                format!("elarni{index}-")
            }
        })
        .find(|prefix| tags.iter().all(|tag| !tag.starts_with(prefix)))
        .unwrap();
    // The servers that stand in for the first outbound join the outbounds here, so each connects
    // as the first does: the same hello, fragments and mux. They are no provider members: the
    // provider's selectors and rules do not see them.
    let mut failover_members = Vec::new();
    // Each backup's own server names with their addresses, by its tag (`FAILOVER_HOSTS_KEY`).
    let mut failover_hosts = serde_json::Map::new();
    let led = outbounds[0]["protocol"]
        .as_str()
        .is_some_and(is_client_protocol)
        && !chooses_among_servers_with_imported(&profile, &outbounds, &imported_plan);
    let mut known: Vec<ServerIdentity> = Vec::new();
    // Effective tunnel DNS hosts for server-identity bootstrap resolution: app/routing static hosts
    // win when the tunnel does not inherit the provider's DNS; provider hosts fill the rest.
    let tunnel_dns_hosts: serde_json::Map<String, Value> = {
        let mut hosts = serde_json::Map::new();
        let provider_servers_present = profile
            .get("dns")
            .filter(|value| !value.is_null())
            .map(with_usable_resolvers)
            .is_some_and(|dns| {
                dns["servers"]
                    .as_array()
                    .is_some_and(|servers| !servers.is_empty())
            });
        let will_inherit = inherit_dns_settings && provider_servers_present;
        if !will_inherit && let Some(routes) = routes {
            for (name, address) in &routes.static_hosts {
                hosts.insert(name.clone(), json!(address));
            }
        }
        if let Some(provider_hosts) = profile.pointer("/dns/hosts").and_then(Value::as_object) {
            for (name, address) in provider_hosts {
                hosts.entry(name.clone()).or_insert_with(|| address.clone());
            }
        }
        hosts
    };
    let effective_preferred_ip = preferred_ip.unwrap_or(PreferredIp::Automatic);
    let tunnel_dns_hosts_value = Value::Object(tunnel_dns_hosts.clone());
    let mut restart_reasons: Vec<crate::outbound_registry::RestartReason> = Vec::new();
    // Compile-scoped OutboundRegistry (F1 & F4): permanently reserves the primary first outbound
    // and all Recovery members while tracking provider outbounds, helpers, and Per-App targets.
    // Provider balancer/observatory wildcards are expanded to `elarni-exact:` below before helpers
    // are added, so we seed the namespace with occupied provider tags and strings here and sync
    // the expanded config namespace before placing Per-App targets.
    let mut provider_ns =
        crate::outbound_registry::ProviderNamespace::from_config_ignoring_wildcards(&profile);
    for tag in &tags {
        provider_ns.add_occupied(tag.clone());
    }
    let mut registry = crate::outbound_registry::OutboundRegistry::new(prefix.clone(), provider_ns)
        .map_err(|_| CompileError::InvalidOutbound)?;
    let provider_outbound_count = outbounds.len();
    // Initial primary and provider registrations carry empty DNS views/endpoints and are populated
    // once from the finalized full-graph `profile_endpoints(&owned)` pass below, avoiding duplicate
    // DNS-view construction and single-outbound synthetic endpoint drops (`dialerProxy` chains).
    let first_effective = crate::outbound_registry::EffectiveOutboundConfig::new(
        outbounds[0].clone(),
        effective_preferred_ip,
        OutboundDnsView::default(),
        BTreeMap::new(),
    )
    .map_err(|_| CompileError::InvalidOutbound)?;
    registry
        .reserve_primary(
            first_tag.as_str().unwrap().to_owned(),
            first_effective,
            Vec::new(),
        )
        .map_err(|_| CompileError::InvalidOutbound)?;
    for outbound in outbounds.iter().skip(1) {
        let tag = outbound["tag"].as_str().unwrap().to_owned();
        let is_client = outbound["protocol"]
            .as_str()
            .is_some_and(is_client_protocol);
        let provider_eff = crate::outbound_registry::EffectiveOutboundConfig::new(
            outbound.clone(),
            if is_client {
                effective_preferred_ip
            } else {
                PreferredIp::Automatic
            },
            OutboundDnsView::default(),
            BTreeMap::new(),
        )
        .map_err(|_| CompileError::InvalidOutbound)?;
        registry
            .register_provider_outbound(tag, provider_eff, Vec::new())
            .map_err(|_| CompileError::InvalidOutbound)?;
    }
    struct AdmittedRecoveryServer {
        outbound_index: usize,
        server_index: usize,
        hosts: Vec<(String, Vec<String>)>,
    }
    let required_inputs = charged_inputs.clone();
    let max_input_bytes = policy_limits
        .and_then(|limits| limits.input_bytes)
        .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    let mut tunnel_dns_index = None;
    if led {
        let initial_endpoints = profile_endpoints(&json!({
            "outbounds": &outbounds,
            "dns": {"hosts": &tunnel_dns_hosts_value},
        }))
        .unwrap_or_default();
        let index = DnsHostViewIndex::new(&tunnel_dns_hosts_value);
        let first_dns_view = index.view_for(&initial_endpoints, 0);
        let mut first = outbounds[0].clone();
        first.as_object_mut().unwrap().remove("tag");
        known.push((first, first_dns_view));
        tunnel_dns_index = Some(index);
    }

    let mut outbound_runtime = runtime.clone();
    outbound_runtime.preferred_ip = preferred_ip.unwrap_or(PreferredIp::Automatic);
    let mut unfragmented = outbound_runtime.clone();
    unfragmented.fragmentation_enabled = false;
    let apply_runtime_to_outbound =
        |outbound: &mut Value, index: usize| -> Result<Option<Value>, CompileError> {
            crate::compiler::apply_tls_fingerprint(outbound, runtime);
            if !(runtime.fragmentation_enabled || runtime.mux_enabled)
                || !outbound["protocol"]
                    .as_str()
                    .is_some_and(is_client_protocol)
            {
                return Ok(None);
            }
            let tag = format!("{prefix}fragment-{index}");
            // A failed attempt may have changed part of the outbound.
            let mut candidate = outbound.clone();
            match apply_outbound_runtime(&mut candidate, &outbound_runtime, &tag) {
                Ok(fragment) => {
                    *outbound = candidate;
                    Ok(fragment)
                }
                // Fragmentation is best effort: a server that cannot carry fragments, the
                // primary or a backup, connects without them and keeps the other settings.
                Err(CompileError::UnsupportedFragmentation) => {
                    apply_outbound_runtime(outbound, &unfragmented, &tag)?;
                    Ok(None)
                }
                Err(error) => Err(error),
            }
        };

    let mut fragments = Vec::new();
    for (index, outbound) in outbounds.iter_mut().enumerate() {
        fragments.extend(apply_runtime_to_outbound(outbound, index)?);
    }
    // Keep the compile-scoped registry synchronized with post-fingerprint/fragmentation/mux
    // primary and provider outbounds, then admit and permanently reserve Recovery members.
    for outbound in &outbounds[..provider_outbound_count] {
        let tag = outbound["tag"]
            .as_str()
            .ok_or(CompileError::InvalidOutbound)?;
        registry
            .update_effective_outbound(tag, outbound.clone())
            .map_err(|_| CompileError::InvalidOutbound)?;
    }
    if led {
        let tunnel_dns_index = tunnel_dns_index.as_ref().expect("seeded when led");
        let mut admitted_pending: Vec<AdmittedRecoveryServer> = Vec::new();
        let mut admitted_effectives: Vec<crate::outbound_registry::EffectiveOutboundConfig> =
            Vec::new();
        let mut recovery_requests = Vec::new();
        for (index, server) in runtime.failover_servers.iter().enumerate() {
            if admitted_pending.len() == FAILOVER_SERVERS {
                break;
            }
            let server_input_bytes = match policy_limits {
                Some(limits) => match crate::compiler::stage_optional_policy_input_bytes(
                    &required_inputs,
                    &server.0,
                    None,
                    None,
                    None,
                    &limits,
                ) {
                    Ok(staged) => staged.bytes.saturating_sub(required_inputs.bytes),
                    Err(_) => continue,
                },
                None => 0,
            };
            let Some((outbound, hosts)) = failover_outbound(
                &server.0,
                &profile_own_rules,
                runtime.policy_group_import_version,
            ) else {
                continue;
            };
            // Effective bootstrap addresses for this backup as `profile_endpoints` resolves it
            // (tunnel hosts first, then the backup's own hosts for names the tunnel does not give).
            let backup_dns_view = if hosts.is_empty() {
                let backup_endpoints = profile_endpoints(&json!({
                    "outbounds": [&outbound],
                    "dns": {"hosts": &tunnel_dns_hosts_value},
                }))
                .unwrap_or_default();
                tunnel_dns_index.view_for(&backup_endpoints, 0)
            } else {
                let mut merged = tunnel_dns_hosts.clone();
                add_missing_hosts(
                    &mut merged,
                    hosts
                        .iter()
                        .map(|(name, addresses)| (name.clone(), json!(addresses))),
                );
                let merged_value = Value::Object(merged);
                let backup_endpoints = profile_endpoints(&json!({
                    "outbounds": [&outbound],
                    "dns": {"hosts": &merged_value},
                }))
                .unwrap_or_default();
                outbound_dns_view(&backup_endpoints, 0, &merged_value)
            };
            let identity = (outbound.clone(), backup_dns_view.clone());
            if known.contains(&identity) {
                continue;
            }
            let pre_runtime_hash = crate::outbound_registry::sanitized_outbound_hash(&outbound);
            let outbound_index = outbounds.len();
            let mut transformed = outbound;
            let candidate_fragment = apply_runtime_to_outbound(&mut transformed, outbound_index)?;
            let backup_bootstrap: BTreeMap<String, Vec<String>> = hosts.iter().cloned().collect();
            let backup_effective = crate::outbound_registry::EffectiveOutboundConfig::new(
                transformed.clone(),
                effective_preferred_ip,
                backup_dns_view,
                backup_bootstrap,
            )
            .map_err(|_| CompileError::InvalidOutbound)?;
            // Runtime transforms (for example `runtime.tls_fingerprint`) can collapse distinct
            // backups onto identical effective configs. Drop duplicates and over-budget backups
            // before committing `used_input_bytes`, `known`, `outbounds`, or `fragments`.
            if admitted_effectives.contains(&backup_effective) {
                continue;
            }
            if let Some(limit) = max_input_bytes {
                let Some(next_used) = charged_inputs
                    .bytes
                    .checked_add(server_input_bytes)
                    .filter(|&total| total <= limit)
                else {
                    continue;
                };
                charged_inputs.bytes = next_used;
            }
            known.push(identity);
            outbounds.push(transformed);
            fragments.extend(candidate_fragment);
            recovery_requests.push(
                crate::outbound_registry::PlacementRequest::new(
                    crate::outbound_registry::OwnershipDomain::Recovery,
                    backup_effective.clone(),
                    crate::outbound_registry::LogicalOwner::RecoveryMember {
                        server_index: Some(index),
                        candidate_index: None,
                        rule_set: None,
                    },
                    Vec::new(),
                )
                .with_naming_hash(pre_runtime_hash),
            );
            admitted_effectives.push(backup_effective);
            admitted_pending.push(AdmittedRecoveryServer {
                outbound_index,
                server_index: index,
                hosts,
            });
        }
        if !recovery_requests.is_empty() {
            let recovery_tags = registry
                .reconcile_retained_step(&recovery_requests, retained, &mut restart_reasons)
                .map_err(|_| CompileError::InvalidOutbound)?;
            for (pending, tag) in admitted_pending.into_iter().zip(recovery_tags) {
                if !pending.hosts.is_empty() {
                    let hosts = pending
                        .hosts
                        .into_iter()
                        .map(|(name, addresses)| (name, json!(addresses)));
                    failover_hosts.insert(tag.clone(), Value::Object(hosts.collect()));
                }
                outbounds[pending.outbound_index]["tag"] = json!(tag);
                failover_members.push(ProfileFailoverMember {
                    tag,
                    server: Some(pending.server_index),
                    candidate: None,
                    set: None,
                });
            }
        }
    }
    let proxy_tag = format!("{prefix}proxy");
    let reentry_tag = format!("{prefix}provider");
    let defaults: RouteModel =
        serde_json::from_value(json!({"rules": [], "dnsServers": ["1.1.1.1"]}))
            .map_err(|_| CompileError::InvalidRoute)?;
    // No provider outbound is passed to this builder: standalone defaults must
    // not overwrite its mux, target strategy, DNS or default route.
    let mut owned_runtime = runtime.clone();
    // Apply the process gate and policy targets only after the provider graph and app overlay merge.
    owned_runtime.per_app_mode = crate::model::PerAppMode::Off;
    owned_runtime.fragmentation_enabled = false;
    owned_runtime.preferred_ip = preferred_ip.unwrap_or(PreferredIp::Automatic);
    owned_runtime.policy_routing = None;
    // Custom without resolvers takes the app's default, as Default does.
    if matches!(
        runtime.profile_dns_mode,
        ProfileDnsMode::Default | ProfileDnsMode::Custom
    ) {
        owned_runtime.use_dns_from_json = false;
    }
    let provider_dns = profile
        .get("dns")
        .filter(|value| !value.is_null())
        .map(with_usable_resolvers);
    let provider_dns = provider_dns.as_ref();
    // With no server left, Xray falls back to the system resolver too.
    let inherit_dns = inherit_dns_settings
        && provider_dns.is_some_and(|dns| {
            dns["servers"]
                .as_array()
                .is_some_and(|servers| !servers.is_empty())
        });
    let mut dns_proxy =
        effective_dns_proxy_with_imported(&profile, &outbounds, led, &imported_plan);
    let dns_proxy_protocol = dns_proxy
        .as_ref()
        .map_or("http", DnsProxyTarget::protocol_hint);
    let dns_proxy_is_http = dns_proxy_protocol == "http";
    let bytes = compile_owned_config(
        json!({"tag": "elarni-proxy", "protocol": dns_proxy_protocol, "settings": {}}),
        if inherit_dns {
            &defaults
        } else {
            routes.unwrap_or(&defaults)
        },
        socks_port,
        backend,
        mtu,
        &owned_runtime,
    )?;
    let mut owned: Value =
        serde_json::from_slice(&bytes).map_err(|_| CompileError::InvalidOutbound)?;
    let ingress: Vec<Value> = owned["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["tag"].clone())
        .collect();
    let mut provider_ingress = ingress.clone();
    provider_ingress.push(json!(reentry_tag));
    let old_ingress: BTreeSet<String> = profile["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["tag"].as_str().map(str::to_owned))
        .collect();

    let mut routing = profile
        .get("routing")
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let routing_object = routing.as_object_mut().ok_or(CompileError::InvalidRoute)?;
    // Routing policy is independent of the provider DNS inheritance mode.
    if let Some(strategy) = routes.and_then(|routes| routes.domain_strategy) {
        routing_object.insert("domainStrategy".into(), json!(strategy));
    }
    let emits_policy = routes_v2.is_some() || !imported_plan.auto_groups.is_empty();
    let mut original_balancer_tags = BTreeSet::new();
    let mut final_balancer_tags = BTreeSet::new();
    let mut renamed_balancers: BTreeMap<String, String> = BTreeMap::new();
    if let Some(balancers) = routing_object
        .get("balancers")
        .filter(|value| !value.is_null())
    {
        for balancer in balancers.as_array().ok_or(CompileError::InvalidRoute)? {
            let tag = balancer["tag"]
                .as_str()
                .filter(|tag| {
                    !tag.is_empty()
                        && (!emits_policy
                            || (tag.len() <= 256 && !tag.chars().any(char::is_control)))
                })
                .ok_or(CompileError::InvalidRoute)?;
            if !original_balancer_tags.insert(tag.to_owned()) {
                return Err(CompileError::InvalidRoute);
            }
            if let Some(fallback) = balancer
                .get("fallbackTag")
                .filter(|value| !value.is_null() && *value != "")
                && !fallback.as_str().is_some_and(|tag| tags.contains(tag))
            {
                return Err(CompileError::InvalidRoute);
            }
        }
    }
    final_balancer_tags.extend(original_balancer_tags.iter().cloned());
    if emits_policy
        && let Some(balancers) = routing_object
            .get_mut("balancers")
            .filter(|value| !value.is_null())
    {
        for balancer in balancers.as_array_mut().ok_or(CompileError::InvalidRoute)? {
            let tag = balancer["tag"].as_str().unwrap().to_owned();
            // Untrusted provider balancers may never occupy the reserved `elarni-policy-*`
            // namespace (which PolicyManifest validation reserves exclusively for managed
            // Elarni policy groups). Rename colliding provider balancers cleanly and update
            // referencing provider rules below.
            if crate::policy_manifest::has_policy_prefix_fold(&tag) {
                let mut renamed = format!("provider-{tag}");
                while final_balancer_tags.contains(&renamed) || tags.contains(&renamed) {
                    renamed.push('-');
                }
                final_balancer_tags.remove(&tag);
                final_balancer_tags.insert(renamed.clone());
                balancer["tag"] = json!(renamed);
                renamed_balancers.insert(tag, renamed);
            }
        }
    }
    if let Some(DnsProxyTarget::Balancer { ref mut tag, .. }) = dns_proxy
        && let Some(new_tag) = renamed_balancers.get(tag.as_str())
    {
        *tag = new_tag.clone();
    }
    let mut provider_rules = match routing_object.remove("rules") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(rules)) => rules,
        _ => return Err(CompileError::InvalidRoute),
    };
    let mut rule_tags: BTreeSet<String> = provider_rules
        .iter()
        .filter_map(|rule| rule.get("ruleTag").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    // Rules of one name get longer and longer ones.
    let mut free_names = FreeNames::default();
    for tag in rule_tags.iter().filter(|tag| tag.starts_with("provider-")) {
        free_names.take(tag);
    }
    let mut name_bytes = 0;
    for rule in &mut provider_rules {
        let rule = rule.as_object_mut().ok_or(CompileError::InvalidRoute)?;
        // Elarni's per-app and policy rules own their names: Xray refuses a config with two rules
        // of one tag, and a provider's rule under such a name would spoof an Elarni decision or
        // bypass default-owned Recovery rewrites.
        if let Some(tag) = rule.get("ruleTag").and_then(Value::as_str).filter(|tag| {
            tag.starts_with(crate::compiler::PER_APP_RULE_PREFIX)
                || tag.starts_with(crate::outbound_registry::POLICY_RULE_PREFIX)
                || (emits_policy && crate::policy_manifest::has_policy_prefix_fold(tag))
        }) {
            let renamed = free_names.take(&format!("provider-{tag}"));
            within(&mut name_bytes, renamed.len())?;
            rule_tags.insert(renamed.clone());
            rule.insert("ruleTag".into(), json!(renamed));
        }
        // A webhook makes the core POST to any URL or local socket, and only Elarni's own
        // catch-all is a fallback. Xray matches keys case-insensitively and also folds
        // U+212A (Kelvin sign) to k.
        rule.retain(|key, _| {
            let key: String = key.chars().flat_map(char::to_lowercase).collect();
            key != "webhook" && key != "fallback"
        });
        let outbound = rule
            .get("outboundTag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty());
        let balancer = rule
            .get("balancerTag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty());
        if !matches!((outbound, balancer), (Some(tag), None) if tags.contains(tag))
            && !matches!((outbound, balancer), (None, Some(tag)) if original_balancer_tags.contains(tag))
        {
            return Err(CompileError::InvalidRoute);
        }
        if let Some(new_balancer) = balancer.and_then(|tag| renamed_balancers.get(tag)).cloned() {
            rule.insert("balancerTag".into(), json!(new_balancer));
        }
        if let Some(inbound_tags) = rule.get("inboundTag") {
            let inbound_tags = inbound_tags.as_array().ok_or(CompileError::InvalidRoute)?;
            let listener = |tag: &Value| tag.as_str().is_some_and(|tag| old_ingress.contains(tag));
            let listed: BTreeSet<&str> = inbound_tags.iter().filter_map(Value::as_str).collect();
            if inbound_tags.iter().any(listener) {
                // Elarni's listeners replace the provider's as a whole: a rule for
                // every provider listener covers all Elarni traffic, while one for
                // only some of them has no Elarni counterpart.
                let every = old_ingress.iter().all(|old| listed.contains(old.as_str()));
                let mut mapped: Vec<Value> = inbound_tags
                    .iter()
                    .filter(|tag| !listener(tag))
                    .cloned()
                    .collect();
                if every {
                    mapped.extend(provider_ingress.clone());
                }
                if mapped.is_empty() {
                    // Removed below; an empty inboundTag would match every inbound.
                    rule.clear();
                    continue;
                }
                rule.insert("inboundTag".into(), json!(mapped));
            }
        }
    }
    provider_rules.retain(|rule| rule != &json!({}));
    let reachable_auto_groups = collect_reachable_imported_auto_groups(
        &imported_plan,
        &first_tag,
        &provider_rules,
        &dns_proxy,
    );
    // Expand selectors against provider members before app helper outbounds are added.
    if let Some(balancers) = routing_object
        .get_mut("balancers")
        .filter(|value| !value.is_null())
    {
        // A short balancer may pick every server.
        let mut expanded_bytes = 0;
        for balancer in balancers.as_array_mut().ok_or(CompileError::InvalidRoute)? {
            let selectors = balancer["selector"]
                .as_array()
                .ok_or(CompileError::InvalidRoute)?;
            if emits_policy && selectors.iter().any(|selector| !selector.is_string()) {
                return Err(CompileError::InvalidRoute);
            }
            let members = selected_tags(
                |from| tags.range::<str, _>(from).map(String::as_str),
                selectors.iter().filter_map(Value::as_str),
            );
            if members.is_empty() {
                return Err(CompileError::InvalidRoute);
            }
            let bytes = members
                .iter()
                .map(|tag| r#""elarni-exact:""#.len() + tag.len())
                .sum::<usize>();
            within(&mut expanded_bytes, bytes)?;
            balancer["selector"] = json!(
                members
                    .into_iter()
                    .map(|tag| format!("elarni-exact:{tag}"))
                    .collect::<Vec<_>>()
            );
        }
    }
    let mut rules = Vec::new();
    let mut has_dns_bootstrap = false;
    let owned_has_forward_target = owned["dns"]["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|server| crate::compiler::dns_forward_target(server).is_some());
    // Keep DNS interception, explicit DoH bootstrap routing, and remote plain-IP DNS pinning
    // from the owned configuration, binding remote DNS directly to the effective proxy outbound
    // (or failover balancer) so provider DIRECT / MATCH,DIRECT rules cannot leak DNS.
    for rule in owned["routing"]["rules"].as_array().unwrap() {
        if rule["outboundTag"] == "elarni-dns" {
            let mut rule = rule.clone();
            rename_owned_refs(&mut rule, &prefix);
            rules.push(rule);
        } else if !inherit_dns
            && rule["outboundTag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("elarni-dns-bootstrap-"))
        {
            has_dns_bootstrap = true;
            let mut rule = rule.clone();
            rename_owned_refs(&mut rule, &prefix);
            rules.push(rule);
        } else if !inherit_dns
            && rule["outboundTag"] == "elarni-proxy"
            && rule["inboundTag"] == json!(["elarni-dns-client"])
            && let Some(ref target) = dns_proxy
        {
            // In policy v2, never carry over legacy v1's synthetic 1.1.1.1:53 fallback pin
            // when no configured plain/TCP forwarding IP exists (e.g., named DoH only).
            if routes_v2.is_some()
                && !owned_has_forward_target
                && rule["port"] == 53
                && rule["ip"] == json!(["1.1.1.1"])
            {
                continue;
            }
            let mut rule = rule.clone();
            rename_owned_refs(&mut rule, &prefix);
            target.apply_to_rule(&mut rule);
            if routes_v2.is_some()
                && dns_proxy_is_http
                && rule["network"] == "tcp"
                && rule["port"] == 53
                && rule.get("ip").is_some()
            {
                let mut udp_block = rule.clone();
                if let Some(obj) = udp_block.as_object_mut() {
                    obj.remove("balancerTag");
                    obj.insert("network".into(), json!("udp"));
                    obj.insert("outboundTag".into(), json!(format!("{prefix}block")));
                }
                rules.push(udp_block);
            }
            rules.push(rule);
        } else if !inherit_dns
            && routes_v2.is_some()
            && rule["outboundTag"] == "elarni-block"
            && rule["inboundTag"] == json!(["elarni-dns-client"])
        {
            let mut rule = rule.clone();
            rename_owned_refs(&mut rule, &prefix);
            rules.push(rule);
        }
    }
    let dns_proxy_tag = format!("{prefix}dns-proxy");
    let dns_reentry_tag = format!("{prefix}dns-reentry");
    if has_dns_bootstrap && let Some(ref target) = dns_proxy {
        let mut reentry = json!({
            "type": "field",
            "network": "tcp,udp",
            "inboundTag": [dns_reentry_tag],
        });
        target.apply_to_rule(&mut reentry);
        rules.push(reentry);
    }

    // Prepare helper outbounds and finalized tunnel DNS hosts before placing fixed policy targets
    // so PolicyFixed tags avoid every helper tag and compute their effective DNS view against
    // the exact finalized tunnel dns.hosts.
    let bootstrap_prefix = format!("{prefix}dns-bootstrap-");
    let mut helper_outbounds = Vec::new();
    for helper in owned["outbounds"].as_array().unwrap().iter().skip(1) {
        let mut helper = helper.clone();
        rename_owned_refs(&mut helper, &prefix);
        if has_dns_bootstrap
            && dns_proxy.is_some()
            && helper["tag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with(&bootstrap_prefix))
            && let Some(dialer) = helper.pointer_mut("/streamSettings/sockopt/dialerProxy")
        {
            *dialer = json!(dns_proxy_tag);
        }
        helper_outbounds.push(helper);
    }
    if has_dns_bootstrap && dns_proxy.is_some() {
        helper_outbounds.push(json!({
            "tag": dns_proxy_tag,
            "protocol": "loopback",
            "settings": {"inboundTag": dns_reentry_tag}
        }));
    }
    helper_outbounds.extend(fragments);
    helper_outbounds.push(
        json!({"tag": proxy_tag, "protocol": "loopback", "settings": {"inboundTag": reentry_tag}}),
    );
    if inherit_dns && let Some(dns) = provider_dns {
        if !dns.is_object() {
            return Err(CompileError::InvalidDns);
        }
        if routes_v2.is_some() {
            let servers = dns
                .get("servers")
                .and_then(Value::as_array)
                .ok_or(CompileError::InvalidDns)?;
            for server in servers {
                crate::compiler::validate_dns_server_entry(server, true)?;
            }
        }
        owned["dns"] = dns.clone();
        // A provider DNS without a tag takes the tag of Elarni's compiled DNS client: the two
        // then forward their lookups alike, so a server under either stands in for one under
        // the other without a restart. No rule of an inheriting tunnel names that tag. A
        // provider's own tag stays, as its rules may name it.
        if nonempty_tag(dns.get("tag")).is_none() {
            owned["dns"]["tag"] = json!("elarni-dns-client");
        }
        let dns_tag = owned["dns"]["tag"].clone();
        // Lookups other than A and AAAA follow the inherited resolvers too.
        let (forwarder, forward) = (format!("{prefix}dns"), format!("{prefix}dns-forward"));
        for outbound in &mut helper_outbounds {
            if outbound["tag"] == forwarder.as_str() {
                outbound["settings"] = if routes_v2.is_some() {
                    crate::compiler::dns_forward_settings_v2(
                        &dns["servers"],
                        effective_preferred_ip,
                        dns_proxy_is_http,
                    )
                } else {
                    crate::compiler::dns_forward_settings(
                        &dns["servers"],
                        owned_runtime.preferred_ip,
                    )
                };
            } else if outbound["tag"] == forward.as_str() {
                outbound["settings"]["inboundTag"] = dns_tag.clone();
            }
        }
    } else {
        if routes_v2.is_some() {
            let forwarder = format!("{prefix}dns");
            for outbound in &mut helper_outbounds {
                if outbound["tag"] == forwarder.as_str() {
                    outbound["settings"] = crate::compiler::dns_forward_settings_v2(
                        &owned["dns"]["servers"],
                        effective_preferred_ip,
                        dns_proxy_is_http,
                    );
                }
            }
        }
        if let Some(dns) = provider_dns {
            // Provider hosts may be the only address of its own servers, whichever DNS
            // replaces the provider's; the app's and routing profile's hosts still win.
            let hosts = dns
                .as_object()
                .ok_or(CompileError::InvalidDns)?
                .get("hosts");
            if let Some(hosts) = hosts.filter(|hosts| !hosts.is_null()) {
                if !owned["dns"]["hosts"].is_object() {
                    owned["dns"]["hosts"] = json!({});
                }
                let owned_hosts = owned["dns"]["hosts"].as_object_mut().unwrap();
                for (name, address) in hosts.as_object().ok_or(CompileError::InvalidDns)? {
                    owned_hosts
                        .entry(name.clone())
                        .or_insert_with(|| address.clone());
                }
            }
        }
    }

    let mut policy_outbounds = Vec::new();
    let mut policy_hosts = serde_json::Map::new();
    let mut policy_strategies = serde_json::Map::new();
    let mut policy_marker = None;
    let mut policy_draft = None;
    let mut policy_reachable_groups = 0usize;
    let mut policy_max_members_per_group = 0usize;
    let mut dns_warnings = Vec::new();
    if routes_v2.is_some() || !reachable_auto_groups.is_empty() {
        for helper in &helper_outbounds {
            if let Some(tag) = helper["tag"].as_str() {
                registry.namespace_mut().add_occupied(tag.to_owned());
            }
        }
        for bal_tag in &final_balancer_tags {
            registry.namespace_mut().add_occupied(bal_tag.clone());
        }
    }
    if let Some(v2) = routes_v2 {
        if let Some(raw_sys) = owned
            .pointer("/dns/systemLookup/domains")
            .and_then(Value::as_array)
        {
            let sys_names: Vec<String> = raw_sys
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            let (kept, warnings) = crate::compiler::resolve_system_domains_v2(
                v2,
                &sys_names,
                runtime.system_dns_unavailable,
            )?;
            dns_warnings = warnings;
            if let Some(dns_obj) = owned["dns"].as_object_mut() {
                if kept.is_empty() {
                    dns_obj.remove("systemLookup");
                } else {
                    dns_obj.insert("systemLookup".to_owned(), json!({"domains": kept}));
                }
            }
        }
        if let Some(ref target) = dns_proxy {
            let effective_dns_tag = owned["dns"]["tag"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("elarni-dns-client")
                .to_owned();
            let mut direct_tags: BTreeSet<String> = BTreeSet::from([format!("{prefix}direct")]);
            for ob in &outbounds[..provider_outbound_count] {
                if ob["protocol"].as_str() == Some("freedom")
                    && let Some(tag) = ob["tag"].as_str()
                {
                    direct_tags.insert(tag.to_owned());
                }
            }
            let mut direct_balancers: BTreeSet<String> = BTreeSet::new();
            if let Some(bals) = routing_object.get("balancers").and_then(Value::as_array) {
                for bal in bals {
                    let Some(bal_tag) = bal["tag"].as_str().filter(|t| !t.is_empty()) else {
                        continue;
                    };
                    let fb_direct = bal["fallbackTag"]
                        .as_str()
                        .is_some_and(|fb| direct_tags.contains(fb));
                    let sel_direct = !selected_tags(
                        |from| direct_tags.range::<str, _>(from).map(String::as_str),
                        json_array(&bal["selector"])
                            .iter()
                            .filter_map(Value::as_str),
                    )
                    .is_empty();
                    if fb_direct || sel_direct {
                        direct_balancers.insert(bal_tag.to_owned());
                    }
                }
            }
            let block_tag_for_dns = format!("{prefix}block");
            crate::compiler::ensure_protected_dns_pin_rules(
                &owned["dns"],
                &mut rules,
                &provider_rules,
                &direct_tags,
                &direct_balancers,
                &effective_dns_tag,
                dns_proxy_is_http,
                |rule| target.apply_to_rule(rule),
                &block_tag_for_dns,
            )?;
        }
        let provider_graph_has_client = provider_graph_has_client(
            &outbounds[..provider_outbound_count],
            routing_object.get("balancers").and_then(Value::as_array),
            &provider_rules,
        ) || !reachable_auto_groups.is_empty();
        let direct_tag = format!("{prefix}direct");
        let block_tag = format!("{prefix}block");
        let finalized_tunnel_hosts = owned["dns"]["hosts"].clone();
        let layer = crate::compiler::compile_policy_layer(
            v2,
            runtime.policy_routing.as_ref(),
            runtime,
            effective_preferred_ip,
            &finalized_tunnel_hosts,
            &mut registry,
            retained,
            &mut restart_reasons,
            crate::compiler::PolicyRouteTargets {
                proxy_tag: &proxy_tag,
                direct_tag: &direct_tag,
                block_tag: &block_tag,
                // Always close the ingress overlay with a loopback fallback into provider routing
                // so a provider MATCH / catch-all rule can never hijack pass-2 IP rules on ingress.
                fallback_when_none: &proxy_tag,
                fallback_when_none_uses_proxy: true,
                default_graph_has_client: provider_graph_has_client,
            },
        )?;
        let mut overlay = layer.routes.xray_rules();
        for rule in &mut overlay {
            rule["inboundTag"] = json!(ingress);
        }
        rules.extend(overlay);
        if !layer.balancers.is_empty() {
            let balancers = routing_object
                .entry("balancers")
                .or_insert_with(|| json!([]));
            if balancers.is_null() {
                *balancers = json!([]);
            }
            balancers
                .as_array_mut()
                .ok_or(CompileError::InvalidRoute)?
                .extend(layer.balancers);
        }
        policy_outbounds = layer
            .extra_outbounds
            .into_iter()
            .map(|(_, ob)| ob)
            .collect();
        policy_hosts = layer.policy_hosts;
        policy_strategies = layer.policy_strategies;
        policy_marker = Some(layer.policy_marker);
        policy_draft = Some(layer.manifest_draft);
        policy_reachable_groups = layer.reachable_groups;
        policy_max_members_per_group = layer.max_members_per_group;
    } else if let Some(routes) = routes {
        let mut overlay = compile_routes(&routes.rules, routes.fallback_action)?;
        if routes.fallback_action.is_none() {
            overlay.pop();
        }
        for rule in &mut overlay {
            rule["inboundTag"] = json!(ingress);
            rename_owned_refs(rule, &prefix);
        }
        rules.extend(overlay);
    }
    let provider_has_ip_rule = provider_rules.iter().any(|rule| {
        rule.get("ip")
            .and_then(Value::as_array)
            .is_some_and(|ips| !ips.is_empty())
    });
    let mut imported_http_balancers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let trailing_fallback_rules = if reachable_auto_groups.is_empty() {
        vec![fallback_rule(first_tag.clone())]
    } else {
        let finalized_tunnel_hosts = owned["dns"]["hosts"].clone();
        let compiled_imported = compile_imported_auto_groups(
            &imported_plan,
            &reachable_auto_groups,
            &outbounds[..provider_outbound_count],
            &first_tag,
            &finalized_tunnel_hosts,
            effective_preferred_ip,
            routes,
            routes_v2.is_some(),
            &mut registry,
            retained,
            &mut restart_reasons,
            routing_object,
            &mut rules,
            provider_rules,
            &mut rule_tags,
            &mut dns_proxy,
            &mut policy_outbounds,
            &mut policy_marker,
            &mut policy_draft,
            &mut policy_reachable_groups,
            &mut policy_max_members_per_group,
        )?;
        provider_rules = compiled_imported.provider_rules;
        imported_http_balancers = compiled_imported.http_balancers;
        compiled_imported.fallback_rules
    };
    rules.extend(provider_rules);
    // An explicit rule preserves Xray's original first-outbound fallback even
    // after generated helpers are appended, including after loopback re-entry.
    rules.extend(trailing_fallback_rules);
    let failover = if failover_members.is_empty() {
        None
    } else {
        let first = first_tag.as_str().unwrap().to_owned();
        let balancer =
            lead_to_balancer(&mut rules, routing_object, &first, &prefix, Some(&registry))?;
        failover_members.insert(
            0,
            ProfileFailoverMember {
                tag: first,
                server: None,
                candidate: None,
                set: None,
            },
        );
        Some(ProfileFailover {
            balancer,
            members: failover_members,
        })
    };
    routing_object.insert("rules".into(), json!(rules));

    outbounds.extend(helper_outbounds);
    outbounds.extend(policy_outbounds);
    owned["outbounds"] = json!(outbounds);
    owned["routing"] = routing;
    if !failover_hosts.is_empty() {
        owned[FAILOVER_HOSTS_KEY] = Value::Object(failover_hosts);
    }
    if !policy_hosts.is_empty() {
        owned[POLICY_HOSTS_KEY] = Value::Object(policy_hosts);
    }
    if !policy_strategies.is_empty() {
        owned[POLICY_STRATEGIES_KEY] = Value::Object(policy_strategies);
    }
    if let Some(marker) = policy_marker {
        owned[crate::policy_manifest::POLICY_MARKER_KEY] = marker;
    }
    if let Some(v2) = routes_v2 {
        let dns_outbound_tag = format!("{prefix}dns");
        crate::compiler::apply_policy_preferred_ip_dns(
            &mut owned,
            v2,
            runtime.policy_routing.as_ref(),
            effective_preferred_ip,
            &dns_outbound_tag,
        )?;
        let strategy_resolves = matches!(
            owned
                .pointer("/routing/domainStrategy")
                .and_then(Value::as_str),
            Some("IPIfNonMatch" | "IPOnDemand")
        );
        let needs_preliminary_dns = strategy_resolves
            && (v2.rules.iter().any(|r| !r.ips.is_empty()) || provider_has_ip_rule);
        let needs_default_dns = policy_draft
            .as_ref()
            .is_some_and(|draft| draft.requires_default_proxy)
            || needs_preliminary_dns;
        if needs_preliminary_dns && dns_proxy.is_none() {
            return Err(CompileError::PolicyDnsConflict(
                "preliminary DNS lookup has no protected proxy outbound",
            ));
        }
        let default_http_tags: Vec<String> = if needs_default_dns {
            let mut tags_http = Vec::new();
            if let Some(obs) = owned["outbounds"].as_array() {
                let mut ob_by_tag: BTreeMap<&str, &Value> = BTreeMap::new();
                for ob in obs {
                    if let Some(tag) = ob["tag"].as_str() {
                        ob_by_tag.insert(tag, ob);
                    }
                }
                let mut bal_by_tag: BTreeMap<&str, &Value> = BTreeMap::new();
                if let Some(balancers) = owned["routing"]["balancers"].as_array() {
                    for bal in balancers {
                        if let Some(tag) = bal["tag"].as_str() {
                            bal_by_tag.insert(tag, bal);
                        }
                    }
                }
                let mut queue: std::collections::VecDeque<String> =
                    std::collections::VecDeque::new();
                let mut visited_obs: BTreeSet<String> = BTreeSet::new();
                let mut visited_bals: BTreeSet<String> = BTreeSet::new();

                let enqueue_ob = |tag: &str,
                                  queue: &mut std::collections::VecDeque<String>,
                                  visited: &mut BTreeSet<String>| {
                    if !tag.is_empty() && visited.insert(tag.to_owned()) {
                        queue.push_back(tag.to_owned());
                    }
                };
                if let Some(first) = obs.first().and_then(|o| o["tag"].as_str()) {
                    enqueue_ob(first, &mut queue, &mut visited_obs);
                }
                if let Some(ref fo) = failover {
                    for member in &fo.members {
                        enqueue_ob(&member.tag, &mut queue, &mut visited_obs);
                    }
                }
                if let Some(ref target) = dns_proxy {
                    match target {
                        DnsProxyTarget::Outbound { tag, .. } => {
                            enqueue_ob(tag, &mut queue, &mut visited_obs);
                        }
                        DnsProxyTarget::Balancer { tag, .. } => {
                            if let Some(http_tags) = imported_http_balancers.get(tag) {
                                tags_http.extend(http_tags.iter().cloned());
                            } else {
                                visited_bals.insert(tag.clone());
                            }
                        }
                    }
                }
                if let Some(r_arr) = owned["routing"]["rules"].as_array() {
                    for rule in r_arr {
                        if let Some(t) = rule["outboundTag"].as_str()
                            && !crate::policy_manifest::has_policy_prefix_fold(t)
                        {
                            enqueue_ob(t, &mut queue, &mut visited_obs);
                        }
                        if let Some(b) = rule["balancerTag"].as_str() {
                            if let Some(http_tags) = imported_http_balancers.get(b) {
                                tags_http.extend(http_tags.iter().cloned());
                            } else if !crate::policy_manifest::has_policy_prefix_fold(b) {
                                visited_bals.insert(b.to_owned());
                            }
                        }
                    }
                }

                // Expand all reached balancers (selectors AND fallbackTag) and transitive outbound
                // dependencies (`proxySettings.tag` and `dialerProxy`). The targets of every rule are
                // there already, also those a `loopback` leads to.
                for bal_tag in &visited_bals {
                    let Some(bal) = bal_by_tag.get(bal_tag.as_str()) else {
                        continue;
                    };
                    if let Some(sels) = bal["selector"].as_array() {
                        for s in sels.iter().filter_map(Value::as_str) {
                            if let Some(exact) =
                                s.strip_prefix(crate::policy_manifest::EXACT_SELECTOR_PREFIX)
                            {
                                enqueue_ob(exact, &mut queue, &mut visited_obs);
                            } else {
                                for ob in &obs[..provider_outbound_count] {
                                    if let Some(tag) = ob["tag"].as_str()
                                        && tag.starts_with(s)
                                    {
                                        enqueue_ob(tag, &mut queue, &mut visited_obs);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(fb) = bal["fallbackTag"].as_str().filter(|fb| !fb.is_empty()) {
                        enqueue_ob(fb, &mut queue, &mut visited_obs);
                    }
                }
                while let Some(tag) = queue.pop_front() {
                    let Some(ob) = ob_by_tag.get(tag.as_str()) else {
                        continue;
                    };
                    if let Some(dep) = ob
                        .pointer("/proxySettings/tag")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        enqueue_ob(dep, &mut queue, &mut visited_obs);
                    }
                    if let Some(dep) = ob
                        .pointer("/streamSettings/sockopt/dialerProxy")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        enqueue_ob(dep, &mut queue, &mut visited_obs);
                    }
                }

                for tag in visited_obs {
                    if let Some(ob) = ob_by_tag.get(tag.as_str())
                        && ob["protocol"].as_str() == Some("http")
                        && !crate::policy_manifest::has_policy_prefix_fold(&tag)
                    {
                        tags_http.push(tag);
                    }
                }
            }
            tags_http
        } else {
            Vec::new()
        };
        let default_http_refs: Vec<&str> = default_http_tags.iter().map(String::as_str).collect();
        crate::compiler::validate_policy_dns_compatibility(
            &owned["dns"],
            v2,
            runtime.policy_routing.as_ref(),
            &default_http_refs,
            inherit_dns,
        )?;
    }
    for section in [
        "observatory",
        "burstObservatory",
        "policy",
        "stats",
        "fakeDns",
        "fakedns",
    ] {
        if matches!(section, "fakeDns" | "fakedns") && !inherit_dns_settings {
            continue;
        }
        if let Some(value) = profile.get(section).filter(|value| !value.is_null()) {
            if !matches!(section, "fakeDns" | "fakedns") && !value.is_object() {
                return Err(CompileError::InvalidOutbound);
            }
            if section == "policy" {
                // The tunnel's inbound counters win; the provider's other system stats stay.
                let system = owned["policy"].get("system").cloned();
                owned[section] = value.clone();
                if let Some(Value::Object(system)) = system {
                    if !owned[section]["system"].is_object() {
                        owned[section]["system"] = json!({});
                    }
                    for (key, flag) in system {
                        owned[section]["system"][key] = flag;
                    }
                }
                // Elarni's listeners use level 0; the user's idle timeout outlives the copy.
                if !owned[section]["levels"].is_object() {
                    owned[section]["levels"] = json!({});
                }
                if !owned[section]["levels"]["0"].is_object() {
                    owned[section]["levels"]["0"] = json!({});
                }
                owned[section]["levels"]["0"]["connIdle"] = json!(runtime.connection_idle_seconds);
            } else {
                // One spelling only: Xray folds both to the same field and keeps the last.
                let target = if section == "fakedns" {
                    "fakeDns"
                } else {
                    section
                };
                owned[target] = value.clone();
            }
        }
    }
    validate_and_rewrite_observatory(&mut owned, &tags)?;
    if routes_v2.is_some() {
        // Re-enforce dual-stack FakeDNS pools AFTER inherited provider `fakedns`/`fakeDns`
        // sections have been copied so an inherited IPv4-only pool cannot overwrite dual-stack.
        crate::compiler::ensure_dual_stack_fakedns(&mut owned);
    }
    if uses_fake_dns(&owned["dns"]) {
        for inbound in owned["inbounds"].as_array_mut().unwrap() {
            inbound["sniffing"] = fake_dns_sniffing();
        }
    }
    crate::compiler::close_with_app(&mut owned);
    // Register finalized helper outbounds and populate full-graph DNS views/endpoints once
    // before placing Per-App outbounds into the same compile-scoped registry.
    registry.sync_namespace_from_config(&owned);
    let final_endpoints = profile_endpoints(&owned).unwrap_or_default();
    let final_dns_index = DnsHostViewIndex::new(&owned["dns"]["hosts"]);
    if let Some(final_outbounds) = owned["outbounds"].as_array() {
        for (idx, outbound) in final_outbounds.iter().enumerate() {
            let Some(tag) = outbound["tag"].as_str() else {
                continue;
            };
            let placed_eps = crate::outbound_registry::placed_endpoints_for_outbound(
                &final_endpoints,
                idx,
                Some(idx),
            );
            match registry.entry(tag).map(|entry| entry.domain) {
                None => {
                    let dns_view = final_dns_index.view_for(&final_endpoints, idx);
                    let effective = crate::outbound_registry::EffectiveOutboundConfig::new(
                        outbound.clone(),
                        PreferredIp::Automatic,
                        dns_view,
                        BTreeMap::new(),
                    )
                    .map_err(|_| CompileError::InvalidOutbound)?;
                    let kind =
                        crate::outbound_registry::classify_helper_kind(tag, outbound, &prefix);
                    registry
                        .register_helper_with_tag(tag.to_owned(), effective, kind, placed_eps)
                        .map_err(|err| match err {
                            crate::outbound_registry::OutboundRegistryError::BudgetExceeded(b)
                                if runtime.policy_routing.is_some() =>
                            {
                                crate::compiler::budget_error_to_compile(b)
                            }
                            _ => CompileError::InvalidOutbound,
                        })?;
                }
                Some(crate::outbound_registry::OwnershipDomain::Provider) => {
                    let is_client = outbound["protocol"]
                        .as_str()
                        .is_some_and(is_client_protocol);
                    let dns_view = final_dns_index.view_for(&final_endpoints, idx);
                    let effective = crate::outbound_registry::EffectiveOutboundConfig::new(
                        outbound.clone(),
                        if is_client {
                            effective_preferred_ip
                        } else {
                            PreferredIp::Automatic
                        },
                        dns_view,
                        BTreeMap::new(),
                    )
                    .map_err(|_| CompileError::InvalidOutbound)?;
                    registry
                        .update_entry_effective(tag, effective, placed_eps)
                        .map_err(|_| CompileError::InvalidOutbound)?;
                }
                Some(crate::outbound_registry::OwnershipDomain::DefaultPrimary) => {
                    let dns_view = final_dns_index.view_for(&final_endpoints, idx);
                    let effective = crate::outbound_registry::EffectiveOutboundConfig::new(
                        outbound.clone(),
                        effective_preferred_ip,
                        dns_view,
                        BTreeMap::new(),
                    )
                    .map_err(|_| CompileError::InvalidOutbound)?;
                    registry
                        .update_entry_effective(tag, effective, placed_eps)
                        .map_err(|_| CompileError::InvalidOutbound)?;
                }
                Some(_) => {
                    registry
                        .set_endpoints(tag, placed_eps)
                        .map_err(|_| CompileError::InvalidOutbound)?;
                }
            }
        }
    }
    crate::compiler::apply_per_app_routing_with_registry(
        &mut owned,
        runtime,
        &prefix,
        crate::compiler::PerAppSystem::THIS,
        Some(&mut registry),
        retained,
        Some(&mut restart_reasons),
    )?;
    crate::compiler::block_tun_own_subnets(&mut owned, &format!("{prefix}block"), backend);
    if let Some(pr) = &runtime.policy_routing {
        crate::compiler::enforce_policy_compile_budget(
            &registry,
            &owned,
            pr.budget_class,
            policy_reachable_groups,
            policy_max_members_per_group,
        )?;
    } else if owned["outbounds"]
        .as_array()
        .is_none_or(|items| items.len() > crate::policy_budget::COMMON_MAX_OUTBOUNDS)
    {
        return Err(CompileError::InvalidOutbound);
    }
    Ok((
        Tunnel {
            config: owned,
            failover,
            first: first_tag.as_str().unwrap().to_owned(),
            prefix,
            led,
            servers: known,
            own_rules: profile_own_rules,
            preferred_ip,
            registry,
            charged_inputs,
            policy_draft,
            dns_warnings,
        },
        restart_reasons,
    ))
}

/// Whether a DNS section has the FakeDNS server. Xray normalizes each address via
/// `net.ParseAddress` and `url.Parse` (dropping an empty trailing `#` and percent-encoding
/// non-ASCII runes), then compares `u.String()` case-insensitively.
pub(crate) fn uses_fake_dns(dns: &Value) -> bool {
    let fake_dns = |name: Option<&str>| {
        name.is_some_and(|name| {
            let normalized = normalize_xray_dns_address(name);
            let bare = normalized.strip_suffix('#').unwrap_or(normalized);
            bare.eq_ignore_ascii_case("fakedns")
        })
    };
    dns["servers"].as_array().is_some_and(|servers| {
        servers
            .iter()
            .any(|server| fake_dns(server.as_str()) || fake_dns(server["address"].as_str()))
    })
}

// Domestic and AAAA answers stay real IPs, so domain rules need the other
// sniffers too. Xray overrides fake IPs fully even with routeOnly.
pub(crate) fn fake_dns_sniffing() -> Value {
    json!({"enabled": true, "destOverride": ["fakedns", "http", "tls", "quic"], "routeOnly": true})
}

pub(crate) const POLICY_GROUP_IMPORT_DISABLED: u32 = 0;
pub(crate) const POLICY_GROUP_IMPORT_V1: u32 = 1;
pub(crate) const MIN_CLASH_GROUP_INTERVAL_SECONDS: u32 = 60;
pub(crate) const MAX_CLASH_GROUP_INTERVAL_SECONDS: u32 = 3_600;
pub(crate) const MAX_CLASH_GROUP_TOLERANCE_MS: u32 = 60_000;

/// Strategy of an imported Clash/Mihomo provider-local policy group (Plan §3.7 F7).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportedGroupType {
    Select,
    Fallback,
    UrlTest,
}

/// Validated provider-local `elarniGroups` entry parsed behind the F7 import capability gate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedPolicyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ImportedGroupType,
    pub options: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tolerance_ms: Option<u32>,
}

fn is_reserved_clash_tag(tag: &str) -> bool {
    let folded = crate::policy_manifest::fold_key(tag);
    folded.starts_with("elarni-policy-") || folded.starts_with("elarni-exact:")
}

pub(crate) fn is_forged_capability_key(folded: &str) -> bool {
    matches!(
        folded,
        "policygroupimportversion" | "allowbuiltinprobesubstitution" | "clashgroupimport"
    )
}

/// Reports whether a decoded config JSON value contains any non-headers, non-top-level-inbounds
/// object key that folds to `elarniGroups` or an internal F7 capability field.
pub(crate) fn config_mentions_elarni_groups_or_capabilities(value: &Value) -> bool {
    fn walk(value: &Value, field: &str, nested: bool) -> bool {
        match value {
            Value::Object(object) => {
                if field == "headers" {
                    return false;
                }
                for (key, child) in object {
                    if !nested && (key == "remarks" || key == "name") {
                        continue;
                    }
                    let folded = crate::policy_manifest::fold_key(key);
                    if !nested && folded == "inbounds" {
                        continue;
                    }
                    if folded == "elarnigroups" || is_forged_capability_key(&folded) {
                        return true;
                    }
                    let next_field = if folded == "headers" { "headers" } else { "" };
                    if walk(child, next_field, true) {
                        return true;
                    }
                }
                false
            }
            Value::Array(items) => items.iter().any(|item| walk(item, field, true)),
            _ => false,
        }
    }
    walk(value, "", false)
}

fn folded_object_value<'a>(
    object: &'a serde_json::Map<String, Value>,
    want: &str,
) -> Option<&'a Value> {
    object
        .iter()
        .find(|(key, _)| crate::policy_manifest::fold_key(key) == want)
        .map(|(_, value)| value)
}

fn validate_no_forged_capabilities_or_nested_groups(
    value: &Value,
    field: &str,
    nested: bool,
) -> Result<(), CompileError> {
    match value {
        Value::Object(object) => {
            if field == "headers" {
                return Ok(());
            }
            for (key, child) in object {
                if !nested && (key == "remarks" || key == "name" || key == "inbounds") {
                    continue;
                }
                let folded = fold_key(key);
                if is_forged_capability_key(&folded) {
                    return Err(CompileError::InvalidOutbound);
                }
                if folded == "elarnigroups" && (nested || key != "elarniGroups") {
                    return Err(CompileError::InvalidOutbound);
                }
                let next_field = if folded == "headers" { "headers" } else { "" };
                validate_no_forged_capabilities_or_nested_groups(child, next_field, true)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_no_forged_capabilities_or_nested_groups(item, field, true)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn collect_outbound_dialer_targets(
    outbound: &serde_json::Map<String, Value>,
) -> Result<Vec<&str>, CompileError> {
    let mut targets = Vec::new();
    if let Some(proxy) = folded_object_value(outbound, "proxysettings").filter(|v| !v.is_null()) {
        let proxy_obj = proxy.as_object().ok_or(CompileError::InvalidOutbound)?;
        if let Some(tag_val) = folded_object_value(proxy_obj, "tag").filter(|v| !v.is_null()) {
            let tag = tag_val.as_str().ok_or(CompileError::InvalidOutbound)?;
            if !tag.is_empty() {
                targets.push(tag);
            }
        }
    }
    fn walk<'a>(
        value: &'a Value,
        field: &str,
        targets: &mut Vec<&'a str>,
    ) -> Result<(), CompileError> {
        match value {
            Value::Object(object) => {
                if field == "headers" {
                    return Ok(());
                }
                for (key, child) in object {
                    let folded = fold_key(key);
                    if folded == "dialerproxy" {
                        if !child.is_null() {
                            let tag = child.as_str().ok_or(CompileError::InvalidOutbound)?;
                            if !tag.is_empty() {
                                targets.push(tag);
                            }
                        }
                        continue;
                    }
                    let next_field = if folded == "headers" { "headers" } else { "" };
                    walk(child, next_field, targets)?;
                }
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, field, targets)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    for (key, child) in outbound {
        let folded = fold_key(key);
        if folded == "dialerproxy" {
            if !child.is_null() {
                let tag = child.as_str().ok_or(CompileError::InvalidOutbound)?;
                if !tag.is_empty() {
                    targets.push(tag);
                }
            }
            continue;
        }
        let next_field = if folded == "headers" { "headers" } else { "" };
        walk(child, next_field, &mut targets)?;
    }
    Ok(targets)
}

fn selector_matches_any_tag(raw_selector: &Value, targets: &BTreeSet<&str>) -> bool {
    let selectors: Vec<&str> = match raw_selector {
        Value::String(text) => text.split(',').collect(),
        Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
        _ => return false,
    };
    !selected_tags(|from| targets.range::<str, _>(from).copied(), selectors).is_empty()
}

/// Validates and gates provider-local `elarniGroups` DTOs in a decoded profile under the trusted
/// F7 capability (`0` = select-only default; `1` = allow supported `fallback`/`url-test` DTOs).
/// Validates all branches (including unselected ones) and rejects forged capabilities, cycles,
/// dangling references, nested automatic groups, `DIRECT`/`REJECT` inside automatic groups,
/// chained automatic members, and unsafe selector/dialer references targeting automatic groups.
pub fn validate_elarni_groups(
    profile: &Value,
    policy_group_import_version: u32,
) -> Result<Vec<ImportedPolicyGroup>, CompileError> {
    if !matches!(
        policy_group_import_version,
        POLICY_GROUP_IMPORT_DISABLED | POLICY_GROUP_IMPORT_V1
    ) {
        return Err(CompileError::InvalidOutbound);
    }
    crate::compiler::reject_ambiguous_keys(profile)?;
    validate_no_forged_capabilities_or_nested_groups(profile, "", false)?;
    let root = profile.as_object().ok_or(CompileError::InvalidOutbound)?;
    let Some(raw_groups) = root.get("elarniGroups") else {
        return Ok(Vec::new());
    };
    let groups = raw_groups.as_array().ok_or(CompileError::InvalidOutbound)?;
    if groups.len() > 1024 {
        return Err(CompileError::InvalidOutbound);
    }
    if groups.is_empty() {
        if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
            for outbound in outbounds {
                if let Some(tag) = outbound.get("tag").and_then(Value::as_str)
                    && is_reserved_clash_tag(tag)
                {
                    return Err(CompileError::InvalidOutbound);
                }
            }
        }
        return Ok(Vec::new());
    }
    let outbounds = root
        .get("outbounds")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty() && items.len() <= 1024)
        .ok_or(CompileError::InvalidOutbound)?;
    let mut outbound_by_tag: BTreeMap<&str, &serde_json::Map<String, Value>> = BTreeMap::new();
    let mut outbound_proto: BTreeMap<&str, String> = BTreeMap::new();
    for outbound in outbounds {
        let obj = outbound.as_object().ok_or(CompileError::InvalidOutbound)?;
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .filter(|t| {
                !t.is_empty()
                    && t.len() <= 256
                    && !t.chars().any(char::is_control)
                    && !is_reserved_clash_tag(t)
            })
            .ok_or(CompileError::InvalidOutbound)?;
        let proto = obj
            .get("protocol")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .ok_or(CompileError::InvalidOutbound)?;
        if outbound_by_tag.insert(tag, obj).is_some() {
            return Err(CompileError::InvalidOutbound);
        }
        outbound_proto.insert(tag, proto.to_ascii_lowercase());
    }

    let mut parsed_groups = Vec::with_capacity(groups.len());
    let mut group_types: BTreeMap<&str, ImportedGroupType> = BTreeMap::new();
    let mut group_options: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut auto_groups: BTreeSet<&str> = BTreeSet::new();

    for raw_group in groups {
        let obj = raw_group.as_object().ok_or(CompileError::InvalidOutbound)?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "name" | "type" | "options" | "selected" | "intervalSeconds" | "toleranceMs"
            ) {
                return Err(CompileError::InvalidOutbound);
            }
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| {
                !n.is_empty()
                    && n.len() <= 256
                    && !n.chars().any(char::is_control)
                    && !is_reserved_clash_tag(n)
            })
            .ok_or(CompileError::InvalidOutbound)?;
        if group_types.contains_key(name) || !outbound_by_tag.contains_key(name) {
            return Err(CompileError::InvalidOutbound);
        }
        let kind_str = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or(CompileError::InvalidOutbound)?;
        let kind = match kind_str {
            "select" => ImportedGroupType::Select,
            "fallback" if policy_group_import_version == POLICY_GROUP_IMPORT_V1 => {
                auto_groups.insert(name);
                ImportedGroupType::Fallback
            }
            "url-test" if policy_group_import_version == POLICY_GROUP_IMPORT_V1 => {
                auto_groups.insert(name);
                ImportedGroupType::UrlTest
            }
            _ => return Err(CompileError::InvalidOutbound),
        };
        let raw_opts = obj
            .get("options")
            .and_then(Value::as_array)
            .filter(|arr| !arr.is_empty() && arr.len() <= 1024)
            .ok_or(CompileError::InvalidOutbound)?;
        let mut opts = Vec::with_capacity(raw_opts.len());
        for item in raw_opts {
            let opt = item
                .as_str()
                .filter(|o| {
                    !o.is_empty()
                        && o.len() <= 256
                        && !o.chars().any(char::is_control)
                        && !is_reserved_clash_tag(o)
                })
                .ok_or(CompileError::InvalidOutbound)?;
            if !outbound_by_tag.contains_key(opt) {
                return Err(CompileError::InvalidOutbound);
            }
            opts.push(opt);
        }
        let selected_val = obj.get("selected");
        let interval_val = obj.get("intervalSeconds");
        let tolerance_val = obj.get("toleranceMs");
        let (selected, interval_seconds, tolerance_ms) = match kind {
            ImportedGroupType::Select => {
                if interval_val.is_some() || tolerance_val.is_some() {
                    return Err(CompileError::InvalidOutbound);
                }
                let sel = selected_val
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && opts.contains(s))
                    .ok_or(CompileError::InvalidOutbound)?;
                (Some(sel.to_owned()), None, None)
            }
            ImportedGroupType::Fallback | ImportedGroupType::UrlTest => {
                if selected_val.is_some() {
                    return Err(CompileError::InvalidOutbound);
                }
                let interval = match interval_val {
                    None => None,
                    Some(v) => {
                        let n = v.as_u64().ok_or(CompileError::InvalidOutbound)?;
                        let n = u32::try_from(n).map_err(|_| CompileError::InvalidOutbound)?;
                        if !(MIN_CLASH_GROUP_INTERVAL_SECONDS..=MAX_CLASH_GROUP_INTERVAL_SECONDS)
                            .contains(&n)
                        {
                            return Err(CompileError::InvalidOutbound);
                        }
                        Some(n)
                    }
                };
                let tolerance = match tolerance_val {
                    None => None,
                    Some(_) if kind != ImportedGroupType::UrlTest => {
                        return Err(CompileError::InvalidOutbound);
                    }
                    Some(v) => {
                        let n = v.as_u64().ok_or(CompileError::InvalidOutbound)?;
                        let n = u32::try_from(n).map_err(|_| CompileError::InvalidOutbound)?;
                        if n > MAX_CLASH_GROUP_TOLERANCE_MS {
                            return Err(CompileError::InvalidOutbound);
                        }
                        Some(n)
                    }
                };
                (None, interval, tolerance)
            }
        };
        group_types.insert(name, kind);
        group_options.insert(name, opts.clone());
        parsed_groups.push(ImportedPolicyGroup {
            name: name.to_owned(),
            kind,
            options: opts.into_iter().map(str::to_owned).collect(),
            selected,
            interval_seconds,
            tolerance_ms,
        });
    }

    fn visit<'a>(
        name: &'a str,
        groups: &'a BTreeMap<&'a str, Vec<&'a str>>,
        stack: &mut BTreeSet<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Result<(), CompileError> {
        if done.contains(name) {
            return Ok(());
        }
        if !stack.insert(name) {
            return Err(CompileError::InvalidOutbound);
        }
        if let Some(options) = groups.get(name) {
            for &next in options {
                if groups.contains_key(next) {
                    visit(next, groups, stack, done)?;
                }
            }
        }
        stack.remove(name);
        done.insert(name);
        Ok(())
    }
    let mut done = BTreeSet::new();
    for &name in group_options.keys() {
        visit(name, &group_options, &mut BTreeSet::new(), &mut done)?;
    }

    // Members read already: one may stand in every group.
    let mut unchained = BTreeSet::new();
    for &name in &auto_groups {
        if outbound_proto.get(name).map(String::as_str) != Some("blackhole") {
            return Err(CompileError::InvalidOutbound);
        }
        let mut seen = BTreeSet::new();
        for &opt in &group_options[name] {
            if !seen.insert(opt) {
                return Err(CompileError::InvalidOutbound);
            }
            if group_types.contains_key(opt) {
                return Err(CompileError::InvalidOutbound);
            }
            if matches!(opt, "DIRECT" | "REJECT" | "REJECT-DROP") {
                return Err(CompileError::InvalidOutbound);
            }
            let proto = outbound_proto
                .get(opt)
                .map(String::as_str)
                .ok_or(CompileError::InvalidOutbound)?;
            if !is_client_protocol(proto) {
                return Err(CompileError::InvalidOutbound);
            }
            if unchained.insert(opt)
                && !collect_outbound_dialer_targets(outbound_by_tag[opt])?.is_empty()
            {
                return Err(CompileError::InvalidOutbound);
            }
        }
    }

    if !auto_groups.is_empty() {
        // Backwards from the automatic groups: each group is followed once, however deep they nest.
        let mut named_in: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (&name, options) in &group_options {
            for &option in options {
                if group_types.contains_key(option) {
                    named_in.entry(option).or_default().push(name);
                }
            }
        }
        let mut auto_reaching: BTreeSet<&str> = auto_groups.clone();
        let mut pending: Vec<&str> = auto_groups.iter().copied().collect();
        while let Some(name) = pending.pop() {
            for &outer in named_in.get(name).into_iter().flatten() {
                if auto_reaching.insert(outer) {
                    pending.push(outer);
                }
            }
        }
        for &ob in outbound_by_tag.values() {
            let targets = collect_outbound_dialer_targets(ob)?;
            if targets.iter().any(|target| auto_reaching.contains(target)) {
                return Err(CompileError::InvalidOutbound);
            }
        }
        if let Some(routing) = root.get("routing").and_then(Value::as_object)
            && let Some(balancers) = routing.get("balancers").and_then(Value::as_array)
        {
            for balancer in balancers {
                let Some(bal_obj) = balancer.as_object() else {
                    continue;
                };
                if let Some(fb) = bal_obj.get("fallbackTag").and_then(Value::as_str)
                    && auto_reaching.contains(fb)
                {
                    return Err(CompileError::InvalidOutbound);
                }
                if let Some(sel) = bal_obj.get("selector")
                    && selector_matches_any_tag(sel, &auto_reaching)
                {
                    return Err(CompileError::InvalidOutbound);
                }
            }
        }
        for section_key in ["observatory", "burstObservatory"] {
            if let Some(section) = root.get(section_key).and_then(Value::as_object)
                && let Some(sel) = section.get("subjectSelector")
                && selector_matches_any_tag(sel, &auto_reaching)
            {
                return Err(CompileError::InvalidOutbound);
            }
        }
    }

    Ok(parsed_groups)
}

/// Provider-local imported automatic group plan resolved from `elarniGroups` under the trusted F7
/// capability gate.
#[derive(Clone, Debug, Default)]
pub(crate) struct ImportedGroupPlan {
    pub(crate) auto_groups: Vec<ImportedPolicyGroup>,
    pub(crate) tag_to_auto_group: BTreeMap<String, String>,
}

const IMPORTED_AUTO_DNS_PREFIX: &str = "\0elarni-imported-auto:";

struct CompiledImportedAutoGroups {
    provider_rules: Vec<Value>,
    fallback_rules: Vec<Value>,
    http_balancers: BTreeMap<String, Vec<String>>,
}

fn collect_reachable_imported_auto_groups<'a>(
    imported_plan: &'a ImportedGroupPlan,
    first_tag: &Value,
    provider_rules: &[Value],
    dns_proxy: &Option<DnsProxyTarget>,
) -> Vec<&'a ImportedPolicyGroup> {
    if imported_plan.tag_to_auto_group.is_empty() {
        return Vec::new();
    }
    let mut reachable: BTreeSet<&str> = BTreeSet::new();
    if let Some(tag) = first_tag.as_str()
        && let Some(auto_name) = imported_plan.tag_to_auto_group.get(tag)
    {
        reachable.insert(auto_name.as_str());
    }
    for rule in provider_rules {
        if let Some(tag) = rule.get("outboundTag").and_then(Value::as_str)
            && let Some(auto_name) = imported_plan.tag_to_auto_group.get(tag)
        {
            reachable.insert(auto_name.as_str());
        }
    }
    if let Some(DnsProxyTarget::Balancer { tag, .. }) = dns_proxy
        && let Some(auto_name) = tag.strip_prefix(IMPORTED_AUTO_DNS_PREFIX)
    {
        reachable.insert(auto_name);
    }
    imported_plan
        .auto_groups
        .iter()
        .filter(|group| reachable.contains(group.name.as_str()))
        .collect()
}

fn rule_tcp_udp_coverage(rule: &Value) -> (bool, bool) {
    match rule.get("network") {
        None | Some(Value::Null) => (true, true),
        Some(Value::String(s)) => {
            let (mut tcp, mut udp) = (false, false);
            for part in s.split(',') {
                match part.to_ascii_lowercase().as_str() {
                    "tcp" => tcp = true,
                    "udp" => udp = true,
                    _ => {}
                }
            }
            (tcp, udp)
        }
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return (true, true);
            }
            let (mut tcp, mut udp) = (false, false);
            for item in arr {
                if let Some(s) = item.as_str() {
                    match s.to_ascii_lowercase().as_str() {
                        "tcp" => tcp = true,
                        "udp" => udp = true,
                        _ => {}
                    }
                }
            }
            (tcp, udp)
        }
        _ => (false, false),
    }
}

fn parse_xray_port_u16(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok()
}

fn port_value_covers_all_ports(v: &Value, require_zero: bool) -> bool {
    match v {
        Value::Null => true,
        Value::String(raw) => {
            let mut ranges: Vec<(u32, u32)> = Vec::new();
            for part in raw.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (from, to) = if let Some((a, b)) = trimmed.split_once('-') {
                    let Some(from) = parse_xray_port_u16(a) else {
                        return false;
                    };
                    let Some(to) = parse_xray_port_u16(b) else {
                        return false;
                    };
                    if from > to {
                        return false;
                    }
                    (u32::from(from), u32::from(to))
                } else {
                    let Some(port) = parse_xray_port_u16(trimmed) else {
                        return false;
                    };
                    (u32::from(port), u32::from(port))
                };
                ranges.push((from, to));
            }
            if ranges.is_empty() {
                return false;
            }
            ranges.sort_unstable();
            let min_port = if require_zero { 0 } else { 1 };
            let mut cur_start = ranges[0].0;
            let mut cur_end = ranges[0].1;
            for (start, end) in ranges.into_iter().skip(1) {
                if start <= cur_end.saturating_add(1) {
                    cur_end = cur_end.max(end);
                } else {
                    if cur_start <= min_port && cur_end >= 65_535 {
                        return true;
                    }
                    cur_start = start;
                    cur_end = end;
                }
            }
            cur_start <= min_port && cur_end >= 65_535
        }
        _ => false,
    }
}

fn provider_default_target_uses_proxy(
    provider_outbounds: &[Value],
    balancers: Option<&Vec<Value>>,
    provider_rules: &[Value],
    first_tag: &Value,
    imported_plan: &ImportedGroupPlan,
) -> bool {
    let by_tag: BTreeMap<&str, &Value> = provider_outbounds
        .iter()
        .filter_map(|ob| ob["tag"].as_str().map(|tag| (tag, ob)))
        .collect();
    let outbound_uses_client = |root_tag: &str| -> bool {
        if imported_plan.tag_to_auto_group.contains_key(root_tag) {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut stack = vec![root_tag];
        while let Some(tag) = stack.pop() {
            if !visited.insert(tag) {
                continue;
            }
            let Some(ob) = by_tag.get(tag) else {
                continue;
            };
            if ob["protocol"].as_str().is_some_and(is_client_protocol) {
                return true;
            }
            for dep in outbound_dependencies(ob) {
                stack.push(dep);
            }
            if let Some(dep) = nonempty_tag(ob.pointer("/proxySettings/tag")) {
                stack.push(dep);
            }
        }
        false
    };
    let catchall = provider_rules.iter().find(|rule| {
        rule_is_unconditional_catchall(rule)
            && rule.get("inboundTag").is_none_or(value_is_empty_condition)
    });
    if let Some(rule) = catchall {
        if let Some(out_tag) = nonempty_tag(rule.get("outboundTag")) {
            return outbound_uses_client(out_tag);
        }
        if let Some(bal_tag) = nonempty_tag(rule.get("balancerTag")) {
            return balancers
                .into_iter()
                .flatten()
                .find(|bal| bal["tag"].as_str() == Some(bal_tag))
                .is_some_and(|bal| {
                    bal["fallbackTag"]
                        .as_str()
                        .is_some_and(&outbound_uses_client)
                        || selected_tags(
                            |from| by_tag.range::<str, _>(from).map(|(tag, _)| *tag),
                            json_array(&bal["selector"])
                                .iter()
                                .filter_map(Value::as_str),
                        )
                        .into_iter()
                        .any(&outbound_uses_client)
                });
        }
        return false;
    }
    first_tag.as_str().is_some_and(outbound_uses_client)
}

#[allow(clippy::too_many_arguments)]
fn compile_imported_auto_groups(
    imported_plan: &ImportedGroupPlan,
    reachable_auto_groups: &[&ImportedPolicyGroup],
    provider_outbounds: &[Value],
    first_tag: &Value,
    finalized_tunnel_hosts: &Value,
    effective_preferred_ip: PreferredIp,
    routes: Option<&RouteModel>,
    routes_v2_present: bool,
    registry: &mut crate::outbound_registry::OutboundRegistry,
    retained: &[crate::outbound_registry::RetainedOutbound],
    restart_reasons: &mut Vec<crate::outbound_registry::RestartReason>,
    routing_object: &mut serde_json::Map<String, Value>,
    rules: &mut [Value],
    provider_rules: Vec<Value>,
    rule_tags: &mut BTreeSet<String>,
    dns_proxy: &mut Option<DnsProxyTarget>,
    policy_outbounds: &mut Vec<Value>,
    policy_marker: &mut Option<Value>,
    policy_draft: &mut Option<crate::policy_manifest::PolicyManifestDraft>,
    policy_reachable_groups: &mut usize,
    policy_max_members_per_group: &mut usize,
) -> Result<CompiledImportedAutoGroups, CompileError> {
    use crate::model::RouteAction;
    use crate::outbound_registry::{
        EffectiveOutboundConfig, LogicalOwner, OutboundRegistryError, OwnershipDomain,
        POLICY_PROVIDER_GROUP_RULE_PREFIX, PlacementRequest, placed_endpoints_for_outbound,
    };
    use crate::policy::PolicyGroupStrategy;
    use crate::policy_manifest::{
        EXACT_SELECTOR_PREFIX, MAX_MANIFEST_GROUPS, MAX_MANIFEST_MEMBERS_PER_GROUP,
        MAX_MANIFEST_OWNERS, MAX_MANIFEST_RULES, PolicyGroupManifest, PolicyManifestDraft,
        PolicyMemberManifest, PolicyOwnerManifest, PolicyRuleManifest, policy_marker_json,
    };

    let map_reg_err = |err: OutboundRegistryError| match err {
        OutboundRegistryError::BudgetExceeded(b) => crate::compiler::budget_error_to_compile(b),
        OutboundRegistryError::InvalidOutbound => CompileError::InvalidOutbound,
        _ => CompileError::InvalidRoute,
    };

    // Ensure fail-closed PolicyBlock, elarniPolicy marker, and PolicyManifestDraft exist.
    let policy_block_tag = if let Some(draft) = policy_draft.as_ref() {
        draft.block_tag.clone()
    } else {
        let had_block = registry.entries().any(|entry| {
            entry.domain == OwnershipDomain::Helper
                && entry.owners.contains(&LogicalOwner::Helper {
                    kind: crate::outbound_registry::HelperOwnerKind::PolicyBlock,
                })
        });
        let block_tag = registry.allocate_policy_block().map_err(map_reg_err)?;
        if !had_block
            && !policy_outbounds
                .iter()
                .any(|ob| ob["tag"].as_str() == Some(block_tag.as_str()))
        {
            policy_outbounds.push(json!({
                "tag": block_tag,
                "protocol": "blackhole",
                "settings": {"response": {"type": "none"}}
            }));
        }
        *policy_marker = Some(policy_marker_json(0, &block_tag));
        let v1_routes_use_proxy = match routes {
            None => true,
            Some(r) => {
                matches!(r.fallback_action, None | Some(RouteAction::Proxy))
                    || r.rules.iter().any(|rule| rule.action == RouteAction::Proxy)
            }
        };
        let provider_uses_proxy = provider_default_target_uses_proxy(
            provider_outbounds,
            routing_object.get("balancers").and_then(Value::as_array),
            &provider_rules,
            first_tag,
            imported_plan,
        );
        *policy_draft = Some(PolicyManifestDraft {
            revision: 0,
            block_tag: block_tag.clone(),
            requires_default_proxy: v1_routes_use_proxy && provider_uses_proxy,
            groups: Vec::new(),
            rules: Vec::new(),
            owners: Vec::new(),
        });
        block_tag
    };

    let draft = policy_draft
        .as_mut()
        .expect("policy_draft initialized above");
    let base_group_slot = draft.groups.len() as u32;
    if draft
        .groups
        .len()
        .saturating_add(reachable_auto_groups.len())
        > MAX_MANIFEST_GROUPS
    {
        return Err(CompileError::PolicyLimitExceeded {
            dimension: "groups",
            actual: draft.groups.len() + reachable_auto_groups.len(),
            allowed: MAX_MANIFEST_GROUPS,
        });
    }

    let provider_by_tag: BTreeMap<&str, &Value> = provider_outbounds
        .iter()
        .filter_map(|ob| ob["tag"].as_str().map(|tag| (tag, ob)))
        .collect();
    // Many groups can hold the same servers: each is read and placed once, under its first owner.
    let mut owned_options: BTreeMap<&str, Vec<LogicalOwner>> = BTreeMap::new();
    let mut options: Vec<&str> = Vec::new();
    // What is wrong with a group is told after what is wrong with the servers of the groups before it.
    let mut refused = None;
    'groups: for (imported_idx, group) in reachable_auto_groups.iter().enumerate() {
        if group.options.len() > MAX_MANIFEST_MEMBERS_PER_GROUP {
            refused = Some(CompileError::PolicyLimitExceeded {
                dimension: "groups.members",
                actual: group.options.len(),
                allowed: MAX_MANIFEST_MEMBERS_PER_GROUP,
            });
            break;
        }
        for (opt_idx, opt_tag) in group.options.iter().enumerate() {
            if !provider_by_tag.contains_key(opt_tag.as_str()) {
                refused = Some(CompileError::InvalidOutbound);
                break 'groups;
            }
            let owners = owned_options.entry(opt_tag).or_default();
            if owners.is_empty() {
                options.push(opt_tag);
            }
            owners.push(LogicalOwner::ProviderPolicyGroupMember {
                group_slot: base_group_slot + imported_idx as u32,
                member_slot: opt_idx as u32,
                provider_group_name: group.name.clone(),
            });
        }
    }
    let mut members: Vec<Value> = Vec::with_capacity(options.len());
    for opt_tag in &options {
        let mut member = provider_by_tag[opt_tag].clone();
        member
            .as_object_mut()
            .ok_or(CompileError::InvalidOutbound)?
            .remove("tag");
        members.push(member);
    }
    let eps = profile_endpoints(&json!({
        "outbounds": &members,
        "dns": {"hosts": finalized_tunnel_hosts},
    }))?;
    if let Some(refused) = refused {
        return Err(refused);
    }
    let dns_index = DnsHostViewIndex::new(finalized_tunnel_hosts);
    let mut member_requests: Vec<PlacementRequest> = Vec::with_capacity(options.len());
    for (index, (opt_tag, member)) in options.iter().zip(&members).enumerate() {
        let effective = EffectiveOutboundConfig::new(
            member.clone(),
            effective_preferred_ip,
            dns_index.view_for(&eps, index),
            BTreeMap::new(),
        )
        .map_err(|_| CompileError::InvalidOutbound)?;
        member_requests.push(PlacementRequest::new(
            OwnershipDomain::ProviderPolicyGroup,
            effective,
            owned_options[opt_tag][0].clone(),
            placed_endpoints_for_outbound(&eps, index, None),
        ));
    }

    let assigned_tags = registry
        .reconcile_retained_step(&member_requests, retained, restart_reasons)
        .map_err(map_reg_err)?;

    let mut materialized_tags: BTreeSet<String> = policy_outbounds
        .iter()
        .filter_map(|ob| ob["tag"].as_str().map(str::to_owned))
        .collect();
    let mut placed: BTreeMap<&str, (String, bool)> = BTreeMap::new();
    for ((opt_tag, mut member), tag) in options.into_iter().zip(members).zip(assigned_tags) {
        for owner in owned_options.remove(opt_tag).into_iter().flatten().skip(1) {
            registry.attach_owner(&tag, owner);
        }
        let is_http = member["protocol"] == "http";
        if materialized_tags.insert(tag.clone()) {
            member["tag"] = json!(tag);
            policy_outbounds.push(member);
        }
        placed.insert(opt_tag, (tag, is_http));
    }

    let exact_block_selector = format!("{EXACT_SELECTOR_PREFIX}{policy_block_tag}");
    let mut new_balancers: Vec<Value> = Vec::with_capacity(reachable_auto_groups.len());
    let mut group_info_by_name: BTreeMap<String, (u32, String, bool)> = BTreeMap::new();
    let mut http_balancers: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (imported_idx, group) in reachable_auto_groups.iter().enumerate() {
        let group_slot = base_group_slot + imported_idx as u32;
        let balancer_tag = registry
            .allocate_provider_policy_balancer_tag(imported_idx as u32)
            .map_err(map_reg_err)?;
        new_balancers.push(json!({
            "tag": balancer_tag,
            "selector": [exact_block_selector],
        }));

        let mut seen_in_group: BTreeSet<String> = BTreeSet::new();
        let mut members_manifest: Vec<PolicyMemberManifest> = Vec::new();
        let mut http_member_tags: Vec<String> = Vec::new();
        let mut all_http = true;
        for (tag, is_http) in group.options.iter().map(|option| &placed[option.as_str()]) {
            if !seen_in_group.insert(tag.clone()) {
                continue;
            }
            let member_slot = members_manifest.len() as u32;
            members_manifest.push(PolicyMemberManifest {
                slot: member_slot,
                tag: tag.clone(),
                prepared: true,
            });
            draft.owners.push(PolicyOwnerManifest {
                tag: tag.clone(),
                group: group_slot,
                member: member_slot,
            });
            if *is_http {
                http_member_tags.push(tag.clone());
            } else {
                all_http = false;
            }
        }
        if members_manifest.is_empty() {
            return Err(CompileError::InvalidOutbound);
        }
        if draft.owners.len() > MAX_MANIFEST_OWNERS {
            return Err(CompileError::InvalidPolicy("owners"));
        }
        let strategy = match group.kind {
            ImportedGroupType::Fallback => PolicyGroupStrategy::Fallback,
            ImportedGroupType::UrlTest => PolicyGroupStrategy::UrlTest,
            ImportedGroupType::Select => return Err(CompileError::InvalidOutbound),
        };
        *policy_reachable_groups += 1;
        *policy_max_members_per_group = (*policy_max_members_per_group).max(members_manifest.len());
        if !http_member_tags.is_empty() {
            http_balancers.insert(balancer_tag.clone(), http_member_tags);
        }
        group_info_by_name.insert(
            group.name.clone(),
            (group_slot, balancer_tag.clone(), all_http),
        );
        draft.groups.push(PolicyGroupManifest {
            slot: group_slot,
            balancer: balancer_tag,
            strategy,
            members: members_manifest,
            selected: None,
            interval_seconds: group.interval_seconds,
            tolerance_ms: group.tolerance_ms,
        });
    }

    if !new_balancers.is_empty() {
        let balancers = routing_object
            .entry("balancers")
            .or_insert_with(|| json!([]));
        if balancers.is_null() {
            *balancers = json!([]);
        }
        balancers
            .as_array_mut()
            .ok_or(CompileError::InvalidRoute)?
            .extend(new_balancers);
    }

    // Rewrite DNS pin/reentry sentinel balancer tags to the allocated provider policy balancers.
    for rule in rules.iter_mut() {
        if let Some(auto_name) = rule
            .get("balancerTag")
            .and_then(Value::as_str)
            .and_then(|tag| tag.strip_prefix(IMPORTED_AUTO_DNS_PREFIX))
            .map(str::to_owned)
            && let Some((_, balancer_tag, _)) = group_info_by_name.get(&auto_name)
        {
            rule["balancerTag"] = json!(balancer_tag);
        }
        if let Some(rt) = rule
            .get("ruleTag")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            rule_tags.insert(rt.to_owned());
        }
    }
    if let Some(DnsProxyTarget::Balancer { tag, .. }) = dns_proxy
        && let Some(auto_name) = tag
            .strip_prefix(IMPORTED_AUTO_DNS_PREFIX)
            .map(str::to_owned)
        && let Some((_, balancer_tag, _)) = group_info_by_name.get(&auto_name)
    {
        *tag = balancer_tag.clone();
    }

    let mut rule_counter = 0usize;
    let mut alloc_rule_tag = |group_slot: u32| -> String {
        loop {
            let candidate =
                format!("{POLICY_PROVIDER_GROUP_RULE_PREFIX}{group_slot}-{rule_counter}");
            rule_counter += 1;
            if rule_tags.insert(candidate.clone()) {
                return candidate;
            }
        }
    };

    let mut rule_tags_by_group_slot: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut rewritten_provider_rules = Vec::with_capacity(provider_rules.len());
    for mut rule in provider_rules {
        let target_auto = rule
            .get("outboundTag")
            .and_then(Value::as_str)
            .and_then(|tag| imported_plan.tag_to_auto_group.get(tag))
            .cloned();
        if let Some(auto_name) = target_auto
            && let Some((group_slot, balancer_tag, all_http)) = group_info_by_name.get(&auto_name)
        {
            let (covers_tcp, covers_udp) = rule_tcp_udp_coverage(&rule);
            if *all_http && covers_udp {
                if covers_tcp {
                    let mut udp_drop = rule.clone();
                    if let Some(obj) = udp_drop.as_object_mut() {
                        obj.remove("balancerTag");
                        obj.remove("ruleTag");
                        obj.insert("network".into(), json!("udp"));
                        obj.insert("outboundTag".into(), json!(policy_block_tag));
                    }
                    rewritten_provider_rules.push(udp_drop);
                    if let Some(obj) = rule.as_object_mut() {
                        obj.remove("outboundTag");
                        obj.insert("network".into(), json!("tcp"));
                        obj.insert("balancerTag".into(), json!(balancer_tag));
                        let rt = alloc_rule_tag(*group_slot);
                        obj.insert("ruleTag".into(), json!(rt));
                        rule_tags_by_group_slot
                            .entry(*group_slot)
                            .or_default()
                            .push(rt);
                    }
                    rewritten_provider_rules.push(rule);
                } else {
                    if let Some(obj) = rule.as_object_mut() {
                        obj.remove("balancerTag");
                        obj.remove("ruleTag");
                        obj.insert("outboundTag".into(), json!(policy_block_tag));
                    }
                    rewritten_provider_rules.push(rule);
                }
            } else {
                if let Some(obj) = rule.as_object_mut() {
                    obj.remove("outboundTag");
                    obj.insert("balancerTag".into(), json!(balancer_tag));
                    let rt = alloc_rule_tag(*group_slot);
                    obj.insert("ruleTag".into(), json!(rt));
                    rule_tags_by_group_slot
                        .entry(*group_slot)
                        .or_default()
                        .push(rt);
                }
                rewritten_provider_rules.push(rule);
            }
        } else {
            rewritten_provider_rules.push(rule);
        }
    }

    let fallback_rules = if let Some(auto_name) = first_tag
        .as_str()
        .and_then(|tag| imported_plan.tag_to_auto_group.get(tag))
        && let Some((group_slot, balancer_tag, all_http)) = group_info_by_name.get(auto_name)
    {
        let rt = alloc_rule_tag(*group_slot);
        rule_tags_by_group_slot
            .entry(*group_slot)
            .or_default()
            .push(rt.clone());
        if *all_http {
            vec![
                json!({
                    "type": "field",
                    "network": "udp",
                    "outboundTag": policy_block_tag,
                    "fallback": true,
                }),
                json!({
                    "type": "field",
                    "network": "tcp",
                    "balancerTag": balancer_tag,
                    "ruleTag": rt,
                    "fallback": true,
                }),
            ]
        } else {
            vec![json!({
                "type": "field",
                "network": "tcp,udp",
                "balancerTag": balancer_tag,
                "ruleTag": rt,
                "fallback": true,
            })]
        }
    } else {
        vec![fallback_rule(first_tag.clone())]
    };

    for (group_slot, tags) in rule_tags_by_group_slot {
        if tags.len() > MAX_MANIFEST_RULES || draft.rules.len() >= MAX_MANIFEST_RULES {
            return Err(CompileError::InvalidPolicy("rules"));
        }
        let rule_slot = draft.rules.len() as u32;
        draft.rules.push(PolicyRuleManifest {
            slot: rule_slot,
            tags,
            group: group_slot,
        });
    }

    // Silence unused warning while keeping signature explicit for future callers.
    let _ = routes_v2_present;

    Ok(CompiledImportedAutoGroups {
        provider_rules: rewritten_provider_rules,
        fallback_rules,
        http_balancers,
    })
}

// Clash select groups remain user choices. Resolve aliases against an immutable
// copy so choosing a nested group cannot overwrite another group's source.
// Behind the trusted F7 capability gate (`policy_group_import_version == 1`),
// return validated automatic (`fallback` / `url-test`) groups and leave their
// placeholder outbounds as fail-closed blackhole targets for managed policy compilation.
pub(crate) fn apply_group_selections(profile: &mut Value) -> Result<(), CompileError> {
    apply_group_selections_with_version(profile, POLICY_GROUP_IMPORT_DISABLED).map(|_| ())
}

pub(crate) fn apply_group_selections_with_version(
    profile: &mut Value,
    policy_group_import_version: u32,
) -> Result<ImportedGroupPlan, CompileError> {
    let groups = validate_elarni_groups(profile, policy_group_import_version)?;
    let removed = profile
        .as_object_mut()
        .ok_or(CompileError::InvalidOutbound)?
        .remove("elarniGroups");
    if removed.is_none() || groups.is_empty() {
        return Ok(ImportedGroupPlan::default());
    }
    let outbounds = profile["outbounds"]
        .as_array_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    let mut originals = BTreeMap::new();
    for outbound in outbounds.iter() {
        let tag = outbound["tag"]
            .as_str()
            .ok_or(CompileError::InvalidOutbound)?;
        if originals.insert(tag.to_owned(), outbound.clone()).is_some() {
            return Err(CompileError::InvalidOutbound);
        }
    }
    let mut choices = BTreeMap::new();
    let mut auto_groups = Vec::new();
    let mut auto_names = BTreeSet::new();
    for group in groups {
        match group.kind {
            ImportedGroupType::Select => {
                let selected = group.selected.ok_or(CompileError::InvalidOutbound)?;
                choices.insert(group.name, selected);
            }
            ImportedGroupType::Fallback | ImportedGroupType::UrlTest => {
                auto_names.insert(group.name.clone());
                auto_groups.push(group);
            }
        }
    }
    // A short group can stand for a long server.
    let mut lengths = BTreeMap::new();
    let mut copied_bytes = 0;
    let mut tag_to_auto_group = BTreeMap::new();
    for name in &auto_names {
        tag_to_auto_group.insert(name.clone(), name.clone());
    }
    for outbound in outbounds {
        let tag = outbound["tag"].as_str().unwrap().to_owned();
        if let Some(mut target) = choices.get(&tag) {
            while let Some(next) = choices.get(target) {
                target = next;
            }
            if auto_names.contains(target) {
                tag_to_auto_group.insert(tag.clone(), target.to_owned());
                *outbound = json!({"tag": tag, "protocol": "blackhole", "settings": {}});
            } else {
                let length = lengths.entry(target).or_insert_with(|| {
                    crate::policy_budget::serialized_json_len(&originals[target]).unwrap_or(0)
                        as usize
                });
                within(&mut copied_bytes, *length)?;
                *outbound = originals[target].clone();
                outbound["tag"] = json!(tag);
            }
        }
    }
    Ok(ImportedGroupPlan {
        auto_groups,
        tag_to_auto_group,
    })
}

/// Whether the servers that a profile's select groups stand for overfill a reply, counted before each
/// group gets its copy, and only what a compiled config keeps of them for sure.
pub(crate) fn copies_overfill_reply(profile: &Value) -> bool {
    let list = |key: &str| json_array(&profile[key]).iter().take(1024);
    let (mut lengths, mut choices) = (BTreeMap::new(), BTreeMap::new());
    for item in list("outbounds") {
        if item["protocol"].as_str().is_some_and(is_client_protocol) {
            let length = kept_len(&item["settings"]) + kept_len(&item["streamSettings"]);
            lengths.insert(item["tag"].as_str(), length);
        }
    }
    for group in list("elarniGroups") {
        choices.insert(group["name"].as_str(), group["selected"].as_str());
    }
    let copies = choices.values().filter_map(|choice| {
        // A circle has no end; it is refused later.
        let end = (0..choices.len()).try_fold(choice, |tag, _| choices.get(tag).ok_or(tag));
        lengths.get(end.err()?)
    });
    copies.sum::<usize>() > crate::ffi::MAX_RESPONSE_BYTES
}

/// The least that a reply holds for a part of a server: the config is a text in it, so each quote
/// takes two bytes.
fn kept_len(value: &Value) -> usize {
    // A compile may drop or replace these.
    let replaced = "fingerprint quicParams reverse serverName serverNames sockopt".split(' ');
    match value {
        Value::Object(fields) => (fields.iter())
            .filter(|(key, _)| !replaced.clone().any(|name| name == *key))
            .map(|(key, value)| key.len() + 5 + kept_len(value))
            .sum(),
        Value::Array(items) => items.len() + items.iter().map(kept_len).sum::<usize>(),
        Value::String(text) => text.len() + 4,
        _ => 1,
    }
}

/// Names in use, by what comes before the dashes at their end: for a number of dashes in use, one from
/// where on to look for a free one.
#[derive(Default)]
struct FreeNames(BTreeMap<String, BTreeMap<usize, usize>>);

impl FreeNames {
    /// The name, with as many dashes added as make it a free one; that is then in use.
    fn take(&mut self, name: &str) -> String {
        let stem = name.trim_end_matches('-');
        let used = self.0.entry(stem.to_owned()).or_default();
        let (mut dashes, mut passed) = (name.len() - stem.len(), Vec::new());
        while let Some(next) = used.get(&dashes) {
            passed.push(dashes);
            dashes = *next;
        }
        passed.push(dashes);
        used.extend(passed.into_iter().map(|number| (number, dashes + 1)));
        format!("{stem}{}", "-".repeat(dashes))
    }
}

/// What each kind of short entry may expand to in a compiled profile. It only keeps the memory
/// bounded, far past what a reply holds, as not all that is compiled goes into one.
pub(crate) const MAX_EXPANDED_BYTES: usize = 64 * 1024 * 1024;

/// Adds `more` to the `bytes` a short profile expands to and refuses it past [`MAX_EXPANDED_BYTES`].
fn within(bytes: &mut usize, more: usize) -> Result<(), CompileError> {
    *bytes = bytes.saturating_add(more);
    if *bytes > MAX_EXPANDED_BYTES {
        return Err(CompileError::PolicyBudgetExceeded {
            dimension: crate::policy_budget::BudgetDimension::FfiResponseBytes,
            actual: Some(*bytes as u64),
            allowed: MAX_EXPANDED_BYTES as u64,
        });
    }
    Ok(())
}

pub(crate) fn selector_matches(tag: &str, selector: &str) -> bool {
    selector
        .strip_prefix("elarni-exact:")
        .map_or_else(|| tag.starts_with(selector), |exact| tag == exact)
}

/// The tags [selectors] pick ([selector_matches]); [from] gives the tags from one on, in order.
/// Each different selector looks its tags up by range, so a long provider list costs no more than
/// its own length and the tags' instead of one comparison per selector and tag.
pub(crate) fn selected_tags<'t, 's, Tags: Iterator<Item = &'t str>>(
    from: impl Fn((Bound<&'s str>, Bound<&'s str>)) -> Tags,
    selectors: impl IntoIterator<Item = &'s str>,
) -> BTreeSet<&'t str> {
    let selectors: BTreeSet<&str> = selectors.into_iter().collect();
    let mut picked = BTreeSet::new();
    for selector in selectors {
        let first = selector.strip_prefix("elarni-exact:").unwrap_or(selector);
        picked.extend(
            from((Bound::Included(first), Bound::Unbounded))
                .take_while(|tag| selector_matches(tag, selector)),
        );
    }
    picked
}

fn rename_owned_refs(value: &mut Value, prefix: &str) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if matches!(key.as_str(), "tag" | "outboundTag" | "dialerProxy")
                    && let Some(tag) = child.as_str().and_then(|tag| tag.strip_prefix("elarni-"))
                {
                    *child = json!(format!("{prefix}{tag}"));
                } else {
                    rename_owned_refs(child, prefix);
                }
            }
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| rename_owned_refs(value, prefix)),
        _ => {}
    }
}

// Xray 26.10.29 removed outbound proxySettings for sockopt.dialerProxy, which dials the same
// chain. A plain (not transport-layer) proxy never carried a WireGuard bind socket, so it goes.
pub(crate) fn migrate_removed_keys(config: &mut Value) -> Result<(), CompileError> {
    let outbounds = config.get_mut("outbounds").and_then(Value::as_array_mut);
    for object in outbounds
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
    {
        if object.get("protocol").and_then(Value::as_str) == Some("hysteria") {
            migrate_udp_hop(object);
        }
        let Some(proxy) = object.remove("proxySettings") else {
            continue;
        };
        let Some(tag) = nonempty_tag(proxy.get("tag")) else {
            continue;
        };
        if matches!(
            object.get("protocol").and_then(Value::as_str),
            Some("wireguard" | "amneziawg")
        ) && proxy["transportLayer"] != true
        {
            continue;
        }
        let mut socket = object
            .entry("streamSettings")
            .or_insert(Value::Null)
            .take()
            .as_object()
            .cloned()
            .unwrap_or_default();
        let mut sockopt = socket
            .remove("sockopt")
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        if nonempty_tag(sockopt.get("dialerProxy")).is_some() {
            return Err(CompileError::InvalidOutbound);
        }
        sockopt.insert("dialerProxy".into(), json!(tag));
        socket.insert("sockopt".into(), Value::Object(sockopt));
        object.insert("streamSettings".into(), Value::Object(socket));
    }
    Ok(())
}

// The same release dropped quicParams.udpHop without an error. Its udphop mask hops the same
// ports from a new local socket each time. It dials, and Xray applies masks last to first.
fn migrate_udp_hop(outbound: &mut serde_json::Map<String, Value>) {
    let Some(mask) = outbound
        .get_mut("streamSettings")
        .and_then(|stream| stream.get_mut("finalmask"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let Some(hop) = mask
        .get_mut("quicParams")
        .and_then(Value::as_object_mut)
        .and_then(|quic| quic.remove("udpHop"))
    else {
        return;
    };
    if mask["quicParams"]
        .as_object()
        .is_some_and(serde_json::Map::is_empty)
    {
        mask.remove("quicParams");
    }
    let ports = hop
        .get("ports")
        .filter(|ports| !ports.is_null() && *ports != "" && *ports != 0);
    let udp = mask.get("udp").and_then(Value::as_array);
    let has_hop = udp.into_iter().flatten().any(|item| {
        item["type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("udphop"))
    });
    let Some(ports) = ports.filter(|_| !has_hop && (udp.is_some() || mask.get("udp").is_none()))
    else {
        return;
    };
    let mut settings = serde_json::Map::new();
    settings.insert("mode".into(), json!("intervalLocal,intervalRemote"));
    if let Some(interval) = hop.get("interval").filter(|value| !value.is_null()) {
        settings.insert("interval".into(), interval.clone());
    }
    settings.insert("remotePorts".into(), ports.clone());
    let udp = mask.entry("udp").or_insert_with(|| json!([]));
    udp.as_array_mut()
        .unwrap()
        .push(json!({"type": "udphop", "settings": settings}));
}

pub(crate) fn provider_graph_has_client(
    provider_outbounds: &[Value],
    balancers: Option<&Vec<Value>>,
    provider_rules: &[Value],
) -> bool {
    let by_tag: BTreeMap<&str, &Value> = provider_outbounds
        .iter()
        .filter_map(|ob| ob["tag"].as_str().map(|tag| (tag, ob)))
        .collect();
    let balancers_by_tag: BTreeMap<&str, &Value> = balancers
        .into_iter()
        .flatten()
        .filter_map(|bal| bal["tag"].as_str().map(|tag| (tag, bal)))
        .collect();

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = Vec::new();
    if let Some(first_tag) = provider_outbounds.first().and_then(|ob| ob["tag"].as_str())
        && visited.insert(first_tag)
    {
        stack.push(first_tag);
    }
    let mut seen_balancers: BTreeSet<&str> = BTreeSet::new();
    for rule in provider_rules {
        if let Some(tag) = nonempty_tag(rule.get("outboundTag"))
            && visited.insert(tag)
        {
            stack.push(tag);
        }
        if let Some(bal_tag) = nonempty_tag(rule.get("balancerTag"))
            && seen_balancers.insert(bal_tag)
            && let Some(bal) = balancers_by_tag.get(bal_tag)
        {
            if let Some(fallback) = nonempty_tag(bal.get("fallbackTag"))
                && visited.insert(fallback)
            {
                stack.push(fallback);
            }
            if let Some(selectors) = bal.get("selector").and_then(Value::as_array) {
                let picked = selected_tags(
                    |from| by_tag.range::<str, _>(from).map(|(tag, _)| *tag),
                    selectors.iter().filter_map(Value::as_str),
                );
                stack.extend(picked.into_iter().filter(|tag| visited.insert(tag)));
            }
        }
    }

    while let Some(tag) = stack.pop() {
        let Some(ob) = by_tag.get(tag) else {
            continue;
        };
        if ob["protocol"].as_str().is_some_and(is_client_protocol) {
            return true;
        }
        for dep in outbound_dependencies(ob) {
            if visited.insert(dep) {
                stack.push(dep);
            }
        }
        if let Some(dep) = nonempty_tag(ob.pointer("/proxySettings/tag"))
            && visited.insert(dep)
        {
            stack.push(dep);
        }
    }
    false
}

fn validate_dependencies(outbounds: &[Value], tags: &BTreeSet<String>) -> Result<(), CompileError> {
    let mut edges = BTreeMap::new();
    for outbound in outbounds {
        let dependencies = outbound_dependencies(outbound);
        if dependencies.iter().any(|tag| !tags.contains(*tag)) {
            return Err(CompileError::InvalidOutbound);
        }
        edges.insert(outbound["tag"].as_str().unwrap(), dependencies);
    }
    fn visit<'a>(
        tag: &'a str,
        edges: &BTreeMap<&'a str, Vec<&'a str>>,
        active: &mut BTreeSet<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Result<(), CompileError> {
        if done.contains(tag) {
            return Ok(());
        }
        if !active.insert(tag) {
            return Err(CompileError::InvalidOutbound);
        }
        if let Some(next) = edges.get(tag) {
            for tag in next {
                visit(tag, edges, active, done)?;
            }
        }
        active.remove(tag);
        done.insert(tag);
        Ok(())
    }
    let mut done = BTreeSet::new();
    for origin in edges.keys() {
        visit(origin, &edges, &mut BTreeSet::new(), &mut done)?;
    }
    Ok(())
}

fn nonempty_tag(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|tag| !tag.is_empty())
}

pub(crate) fn outbound_dependency_paths(outbound: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    if nonempty_tag(outbound.pointer("/streamSettings/sockopt/dialerProxy")).is_some() {
        paths.push("/streamSettings/sockopt/dialerProxy".to_owned());
    }
    if nonempty_tag(outbound.pointer("/streamSettings/tlsSettings/echSockopt/dialerProxy"))
        .is_some()
    {
        paths.push("/streamSettings/tlsSettings/echSockopt/dialerProxy".to_owned());
    }
    if let Some((download, path)) =
        download_settings(&outbound["streamSettings"], "/streamSettings")
    {
        if outbound.pointer("/streamSettings/sockopt/penetrate") != Some(&Value::Bool(true))
            && nonempty_tag(download.pointer("/sockopt/dialerProxy")).is_some()
        {
            paths.push(format!("{path}/sockopt/dialerProxy"));
        }
        if nonempty_tag(download.pointer("/tlsSettings/echSockopt/dialerProxy")).is_some() {
            paths.push(format!("{path}/tlsSettings/echSockopt/dialerProxy"));
        }
    }
    paths
}

pub(crate) fn has_invalid_dialer_proxy(outbound: &Value) -> bool {
    let invalid =
        |value: Option<&Value>| value.is_some_and(|val| !val.is_null() && !val.is_string());
    if invalid(outbound.pointer("/streamSettings/sockopt/dialerProxy"))
        || invalid(outbound.pointer("/streamSettings/tlsSettings/echSockopt/dialerProxy"))
    {
        return true;
    }
    if let Some((download, _)) = download_settings(&outbound["streamSettings"], "/streamSettings")
        && (invalid(download.pointer("/sockopt/dialerProxy"))
            || invalid(download.pointer("/tlsSettings/echSockopt/dialerProxy")))
    {
        return true;
    }
    false
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PerAppTargetEligibilityRequest {
    pub(crate) servers: BTreeMap<String, Value>,
    pub(crate) rules: Vec<PerAppTargetRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PerAppTargetRule {
    pub(crate) id: String,
    pub(crate) server_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PerAppTargetEligibilityResponse {
    pub(crate) schema_version: u32,
    pub(crate) chained: Vec<String>,
    pub(crate) missing: Vec<String>,
    pub(crate) chained_servers: Vec<String>,
}

fn per_app_server_is_chained(server: &Value) -> bool {
    let Some(object) = server.as_object() else {
        return false;
    };
    let outbound = match object.get("outbounds") {
        Some(outbounds) => match outbounds.as_array().and_then(|items| items.first()) {
            Some(first) if first.is_object() => first,
            _ => return false,
        },
        None => server,
    };
    !has_invalid_dialer_proxy(outbound) && !outbound_dependency_paths(outbound).is_empty()
}

pub(crate) fn per_app_target_eligibility(
    request: &PerAppTargetEligibilityRequest,
) -> PerAppTargetEligibilityResponse {
    let mut chained_server_set = BTreeSet::new();
    for (server_id, server) in &request.servers {
        if per_app_server_is_chained(server) {
            chained_server_set.insert(server_id.as_str());
        }
    }
    let mut chained = Vec::new();
    let mut missing = Vec::new();
    for rule in &request.rules {
        if !request.servers.contains_key(&rule.server_id) {
            missing.push(rule.id.clone());
        } else if chained_server_set.contains(rule.server_id.as_str()) {
            chained.push(rule.id.clone());
        }
    }
    PerAppTargetEligibilityResponse {
        schema_version: 1,
        chained,
        missing,
        chained_servers: chained_server_set.into_iter().map(str::to_owned).collect(),
    }
}

pub(crate) fn outbound_dependencies(outbound: &Value) -> Vec<&str> {
    let mut result = Vec::new();
    if let Some(tag) = nonempty_tag(outbound.pointer("/streamSettings/sockopt/dialerProxy")) {
        result.push(tag);
    }
    if let Some(tag) =
        nonempty_tag(outbound.pointer("/streamSettings/tlsSettings/echSockopt/dialerProxy"))
    {
        result.push(tag);
    }
    if let Some((download, _)) = download_settings(&outbound["streamSettings"], "") {
        if outbound.pointer("/streamSettings/sockopt/penetrate") != Some(&Value::Bool(true))
            && let Some(tag) = nonempty_tag(download.pointer("/sockopt/dialerProxy"))
        {
            result.push(tag);
        }
        if let Some(tag) = nonempty_tag(download.pointer("/tlsSettings/echSockopt/dialerProxy")) {
            result.push(tag);
        }
    }
    result
}

/// Returns all outbound dependency edges, including any unmigrated `proxySettings.tag`
/// (honoring WireGuard's `transportLayer: true` requirement, matching `migrate_removed_keys`).
pub(crate) fn outbound_dependencies_all(outbound: &Value) -> Vec<&str> {
    let mut result = outbound_dependencies(outbound);
    if let Some(proxy) = outbound.get("proxySettings")
        && let Some(tag) = nonempty_tag(proxy.get("tag"))
    {
        let wg_plain = matches!(
            outbound.get("protocol").and_then(Value::as_str),
            Some("wireguard" | "amneziawg")
        ) && proxy.get("transportLayer") != Some(&Value::Bool(true));
        if !wg_plain && !result.contains(&tag) {
            result.push(tag);
        }
    }
    result
}

/// The domain strategy a chain of freedom outbounds from [tag] gives a server that has none: that
/// of the first link with one. None when no such chain starts there.
fn chained_strategy(tag: &str, freedoms: &BTreeMap<&str, &Value>) -> Option<String> {
    let (mut next, mut seen, mut strategy) = (Some(tag), BTreeSet::new(), None);
    while let Some(tag) = next.filter(|tag| seen.insert(tag.to_owned()))
        && let Some(helper) = freedoms.get(tag)
    {
        let own = endpoint_strategy(helper, helper.get("streamSettings")).unwrap_or("AsIs");
        strategy = Some(own.to_owned());
        next = nonempty_tag(helper.pointer("/streamSettings/sockopt/dialerProxy"))
            .filter(|_| own.eq_ignore_ascii_case("AsIs"));
    }
    strategy
}

fn is_physical_dependency(
    tag: Option<&str>,
    by_tag: &BTreeMap<&str, &Value>,
    visited: &mut BTreeSet<String>,
) -> bool {
    let Some(tag) = tag else {
        return true;
    };
    if !visited.insert(tag.to_owned()) {
        return false;
    }
    let Some(outbound) = by_tag.get(tag) else {
        return false;
    };
    outbound["protocol"] == "freedom"
        && outbound
            .pointer("/settings/redirect")
            .is_none_or(|redirect| {
                redirect.is_null()
                    || redirect == ""
                    || redirect
                        .as_str()
                        .is_some_and(|value| value.starts_with(':'))
            })
        && outbound_dependencies(outbound)
            .into_iter()
            .all(|tag| is_physical_dependency(Some(tag), by_tag, visited))
}

pub fn profile_endpoints(config: &Value) -> Result<Vec<ProfileEndpoint>, CompileError> {
    profile_endpoints_internal(config, false, &EndpointContext::default(), false)
        .map(|found| found.endpoints)
}

#[cfg(test)]
pub fn profile_endpoints_with_lanes(
    config: &Value,
) -> Result<(Vec<ProfileEndpoint>, Vec<String>), CompileError> {
    profile_endpoints_internal(config, true, &EndpointContext::default(), false)
        .map(|found| (found.endpoints, found.probe_lanes))
}

/// Enumerates profile endpoints and probe lanes enriched with authoritative ownership metadata
/// (outbound tag, owner kind, and policy group/member slots when `context.policy_manifest` is
/// present). Validates `context.policy_manifest` against `config` when provided.
pub fn profile_endpoints_with_context(
    config: &Value,
    context: &EndpointContext<'_>,
) -> Result<ProfileEndpoints, CompileError> {
    profile_endpoints_internal(config, true, context, true)
}

fn validate_context_manifest(
    config: &Value,
    manifest: &crate::policy_manifest::PolicyManifest,
    raw_config_bytes: Option<&[u8]>,
) -> Result<(), CompileError> {
    let owned_bytes;
    let bytes = match raw_config_bytes {
        Some(raw) => raw,
        None => {
            owned_bytes = serde_json::to_vec(config).map_err(|_| CompileError::InvalidOutbound)?;
            &owned_bytes
        }
    };
    manifest
        .validate_against_config(bytes)
        .map_err(|_| CompileError::InvalidPolicy("policyManifest"))
}

fn json_array(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn tagged_outbounds(outbounds: &[Value]) -> BTreeMap<&str, &Value> {
    outbounds
        .iter()
        .filter_map(|ob| nonempty_tag(ob.get("tag")).map(|t| (t, ob)))
        .collect()
}

fn find_balancer<'a>(config: &'a Value, tag: &str) -> Option<&'a Value> {
    json_array(&config["routing"]["balancers"])
        .iter()
        .find(|bal| bal["tag"].as_str() == Some(tag))
}

fn strip_elarni_namespace(tag: &str) -> Option<&str> {
    if let Some(rest) = tag.strip_prefix("elarni-") {
        return Some(rest);
    }
    if let Some((digits, rest)) = tag.strip_prefix("elarni").and_then(|s| s.split_once('-'))
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(rest);
    }
    let bytes = tag.as_bytes();
    (bytes.len() > 9 && bytes[0].is_ascii_alphanumeric() && tag[1..].starts_with("-elarni-"))
        .then(|| &tag[9..])
}

fn is_elarni_role_tag(tag: &str, role_segment: &str) -> bool {
    strip_elarni_namespace(tag)
        .and_then(|rest| rest.strip_prefix(role_segment))
        .is_some_and(|id| {
            let (head, tail) = id.split_once('-').map_or((id, None), |(h, t)| (h, Some(t)));
            !head.is_empty()
                && head.bytes().all(|b| b.is_ascii_hexdigit())
                && tail.is_none_or(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn is_elarni_helper_name(tag: &str) -> bool {
    let Some(rest) = strip_elarni_namespace(tag) else {
        return false;
    };
    matches!(
        rest,
        "direct"
            | "block"
            | "dns"
            | "dns-forward"
            | "proxy"
            | "dns-proxy"
            | "fragment"
            | "policy-block"
    ) || rest.starts_with("dns-bootstrap-")
        || rest.starts_with("fragment-")
        || rest.starts_with("apps-")
        || rest.starts_with("policy-block-")
        || rest.starts_with("private-dns-")
        || rest.starts_with(crate::outbound_registry::RULE_SET_HELPER_ROLE_SEGMENT)
        || rest.starts_with(crate::outbound_registry::POLICY_HELPER_ROLE_SEGMENT)
}

fn outbound_has_host_redirect(outbound: &Value) -> bool {
    outbound["protocol"] == "freedom"
        && outbound
            .pointer("/settings/redirect")
            .and_then(Value::as_str)
            .is_some_and(|r| !r.is_empty() && !r.starts_with(':'))
}

struct OutboundOwnershipMap {
    by_index: Vec<EndpointOwnerKind>,
    by_tag: BTreeMap<String, EndpointOwnerKind>,
    group_membership: BTreeMap<String, (Vec<u32>, Vec<PolicyGroupMemberRef>)>,
    managed_policy_balancers: BTreeSet<String>,
    provider_policy_group_members: BTreeMap<String, Vec<String>>,
    failover_balancer_tag: Option<String>,
    policy_block_tag: Option<String>,
    recovery_order: Vec<String>,
}

fn all_routing_sections(config: &Value) -> Vec<&Value> {
    let mut sections = vec![&config["routing"]];
    sections.extend(
        json_array(&config[crate::rule_sets::RULE_SETS_KEY]["sets"])
            .iter()
            .map(|set| &set["routing"]),
    );
    sections
}

impl OutboundOwnershipMap {
    fn from_config_with_reserve(
        config: &Value,
        policy_manifest: Option<&crate::policy_manifest::PolicyManifest>,
        failover: Option<&ProfileFailover>,
        reserve_failover: Option<(&str, &BTreeSet<String>)>,
    ) -> Self {
        let outbounds = json_array(&config["outbounds"]);
        let first_tag = outbounds.first().and_then(|ob| nonempty_tag(ob.get("tag")));
        let policy_block_tag = policy_manifest
            .map(|m| m.block_tag.clone())
            .or_else(|| crate::policy_manifest::policy_marker_block_tag(config).map(str::to_owned));
        let routing_sections = all_routing_sections(config);
        let has_marker = config
            .get(crate::policy_manifest::POLICY_MARKER_KEY)
            .is_some();
        // A provider may name its outbounds as the policy's are named; only a policy has such.
        let has_policy = policy_manifest.is_some() || has_marker;

        let mut managed_policy_balancers = BTreeSet::new();
        let mut provider_policy_group_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut group_sets: BTreeMap<String, (BTreeSet<u32>, BTreeSet<PolicyGroupMemberRef>)> =
            BTreeMap::new();
        let mut insert_member = |tag: &str, group: u32, member: u32| {
            let entry = group_sets.entry(tag.to_owned()).or_default();
            entry.0.insert(group);
            entry.1.insert(PolicyGroupMemberRef { group, member });
        };
        if let Some(manifest) = policy_manifest {
            for group in &manifest.groups {
                managed_policy_balancers.insert(group.balancer.clone());
                let is_provider_group = is_elarni_role_tag(
                    &group.balancer,
                    crate::outbound_registry::POLICY_PROVIDER_BALANCER_SEGMENT,
                );
                let mut member_tags = Vec::with_capacity(group.members.len());
                for member in &group.members {
                    insert_member(&member.tag, group.slot, member.slot);
                    if is_provider_group {
                        member_tags.push(member.tag.clone());
                    }
                }
                if is_provider_group {
                    provider_policy_group_members.insert(group.balancer.clone(), member_tags);
                }
            }
            for owner in &manifest.owners {
                insert_member(&owner.tag, owner.group, owner.member);
            }
        } else {
            let block_tags: BTreeSet<&str> = outbounds
                .iter()
                .filter(|ob| ob["protocol"] == "blackhole")
                .filter_map(|ob| ob["tag"].as_str())
                .collect();
            for section in &routing_sections {
                for bal in json_array(&section["balancers"]) {
                    let Some(tag) = nonempty_tag(bal.get("tag"))
                        .filter(|t| crate::policy_manifest::has_policy_prefix_fold(t))
                    else {
                        continue;
                    };
                    let managed = match &policy_block_tag {
                        Some(bt) => {
                            crate::policy_manifest::is_valid_managed_balancer_object(bal, bt)
                        }
                        None if has_marker => matches!(
                            json_array(&bal["selector"]),
                            [only] if only
                                .as_str()
                                .and_then(|s| s.strip_prefix(crate::policy_manifest::EXACT_SELECTOR_PREFIX))
                                .is_some_and(|bt| block_tags.contains(bt))
                        ),
                        None => false,
                    };
                    if managed {
                        managed_policy_balancers.insert(tag.to_owned());
                    }
                }
            }
        }

        let routing_balancers: BTreeSet<&str> = json_array(&config["routing"]["balancers"])
            .iter()
            .filter_map(|bal| nonempty_tag(bal.get("tag")))
            .collect();
        let valid_fb = |tag: &str| {
            !tag.is_empty()
                && !managed_policy_balancers.contains(tag)
                && routing_balancers.contains(tag)
        };
        let failover_balancer_tag = failover
            .map(|f| f.balancer.as_str())
            .or_else(|| reserve_failover.map(|(tag, _)| tag))
            .filter(|t| valid_fb(t))
            .or_else(|| {
                config[crate::rule_sets::RULE_SETS_KEY]["start"]["balancer"]
                    .as_str()
                    .filter(|t| valid_fb(t))
            })
            .or_else(|| {
                json_array(&config[crate::rule_sets::RULE_SETS_KEY]["sets"])
                    .iter()
                    .find_map(|set| {
                        let members: BTreeSet<&str> = json_array(&set["members"])
                            .iter()
                            .filter_map(Value::as_str)
                            .filter(|m| !m.is_empty())
                            .collect();
                        if members.is_empty() {
                            return None;
                        }
                        json_array(&set["routing"]["balancers"])
                            .iter()
                            .find_map(|bal| {
                                let tag = nonempty_tag(bal.get("tag")).filter(|t| valid_fb(t))?;
                                let matches_member = json_array(&bal["selector"])
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .any(|sel| members.iter().any(|m| selector_matches(m, sel)));
                                matches_member.then_some(tag)
                            })
                    })
            })
            .map(str::to_owned);

        let (mut per_app_rules, mut fixed_rules, mut group_rules) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for section in &routing_sections {
            for rule in json_array(&section["rules"]) {
                let (Some(rt), Some(ot)) = (
                    rule["ruleTag"].as_str(),
                    nonempty_tag(rule.get("outboundTag")),
                ) else {
                    continue;
                };
                if rt.starts_with("elarni-per-app-listed-") {
                    per_app_rules.insert(ot.to_owned());
                } else if rt.starts_with(crate::outbound_registry::POLICY_FIXED_RULE_PREFIX) {
                    fixed_rules.insert(ot.to_owned());
                } else if rt.starts_with(crate::outbound_registry::POLICY_GROUP_RULE_PREFIX)
                    || rt.starts_with(crate::outbound_registry::POLICY_PROVIDER_GROUP_RULE_PREFIX)
                {
                    group_rules.insert(ot.to_owned());
                }
            }
        }
        if !has_policy {
            fixed_rules.clear();
            group_rules.clear();
        }

        // Authoritative Recovery membership only: when `failover` is supplied, ONLY tags listed
        // in `failover.members` (excluding `outbounds[0]`) may be Recovery; otherwise derive
        // strictly from the actual Recovery balancer selector/fallback and `elarniRuleSets`.
        let mut recovery_tags = BTreeSet::new();
        let mut recovery_order = Vec::new();
        let mut add_recovery = |tag: &str| {
            if !tag.is_empty() && Some(tag) != first_tag && recovery_tags.insert(tag.to_owned()) {
                recovery_order.push(tag.to_owned());
            }
        };
        if let Some(failover) = failover {
            for member in &failover.members {
                add_recovery(&member.tag);
            }
        } else if let Some((_, members)) = reserve_failover {
            for outbound in outbounds {
                if let Some(tag) = nonempty_tag(outbound.get("tag"))
                    && members.contains(tag)
                {
                    add_recovery(tag);
                }
            }
            for tag in members {
                add_recovery(tag);
            }
        } else {
            if let Some(start) = config
                .pointer(&format!("/{}/start", crate::rule_sets::RULE_SETS_KEY))
                .and_then(Value::as_object)
                && failover_balancer_tag.as_deref() == start.get("balancer").and_then(Value::as_str)
                && let Some(member) = start.get("member").and_then(Value::as_str)
            {
                add_recovery(member);
            }
            for set in json_array(&config[crate::rule_sets::RULE_SETS_KEY]["sets"]) {
                for member in json_array(&set["members"]).iter().filter_map(Value::as_str) {
                    add_recovery(member);
                }
            }
            if let Some(bal) = failover_balancer_tag
                .as_deref()
                .and_then(|tag| find_balancer(config, tag))
            {
                if let Some(fallback) = bal["fallbackTag"].as_str() {
                    add_recovery(fallback);
                }
                for sel in json_array(&bal["selector"])
                    .iter()
                    .filter_map(Value::as_str)
                {
                    for tag in outbounds.iter().filter_map(|ob| ob["tag"].as_str()) {
                        if selector_matches(tag, sel) {
                            add_recovery(tag);
                        }
                    }
                }
            }
        }

        let is_policy_tag =
            |tag: &str, role_segment: &str| has_policy && is_elarni_role_tag(tag, role_segment);
        let mut by_index = Vec::with_capacity(outbounds.len());
        let mut by_tag = BTreeMap::new();
        for (index, outbound) in outbounds.iter().enumerate() {
            let tag = outbound["tag"].as_str().unwrap_or("");
            let proto = outbound["protocol"].as_str().unwrap_or("");
            let is_client = is_client_protocol(proto);
            let is_policy_block = !tag.is_empty() && policy_block_tag.as_deref() == Some(tag);
            let non_block = !tag.is_empty() && !is_policy_block;
            let kind = if index == 0 {
                EndpointOwnerKind::DefaultPrimary
            } else if !tag.is_empty()
                && (group_sets.contains_key(tag)
                    || (policy_manifest.is_none()
                        && non_block
                        && (is_policy_tag(
                            tag,
                            crate::outbound_registry::POLICY_GROUP_ROLE_SEGMENT,
                        ) || is_policy_tag(
                            tag,
                            crate::outbound_registry::POLICY_PROVIDER_GROUP_ROLE_SEGMENT,
                        ) || (group_rules.contains(tag) && is_client))))
            {
                EndpointOwnerKind::PolicyGroup
            } else if non_block
                && (is_policy_tag(tag, crate::outbound_registry::POLICY_FIXED_ROLE_SEGMENT)
                    || (fixed_rules.contains(tag) && (is_client || !is_elarni_helper_name(tag))))
            {
                EndpointOwnerKind::PolicyFixed
            } else if non_block
                && per_app_rules.contains(tag)
                && (is_elarni_role_tag(tag, crate::outbound_registry::PER_APP_ROLE_SEGMENT)
                    || (is_client && !is_elarni_helper_name(tag)))
            {
                EndpointOwnerKind::PerApp
            } else if non_block && recovery_tags.contains(tag) {
                EndpointOwnerKind::Recovery
            } else if is_policy_block
                || is_elarni_helper_name(tag)
                || matches!(proto, "dns" | "loopback" | "blackhole")
                || (proto == "freedom"
                    && !outbound_has_host_redirect(outbound)
                    && outbound_dependencies_all(outbound).is_empty())
            {
                EndpointOwnerKind::Helper
            } else {
                EndpointOwnerKind::Provider
            };
            by_index.push(kind);
            if !tag.is_empty() {
                by_tag.insert(tag.to_owned(), kind);
            }
        }

        let group_membership = group_sets
            .into_iter()
            .map(|(tag, (g, m))| (tag, (g.into_iter().collect(), m.into_iter().collect())))
            .collect();
        Self {
            by_index,
            by_tag,
            group_membership,
            managed_policy_balancers,
            provider_policy_group_members,
            failover_balancer_tag,
            policy_block_tag,
            recovery_order,
        }
    }

    fn kind_at(&self, index: usize) -> EndpointOwnerKind {
        self.by_index
            .get(index)
            .copied()
            .unwrap_or(EndpointOwnerKind::Provider)
    }

    fn kind_of(&self, tag: &str) -> Option<EndpointOwnerKind> {
        self.by_tag.get(tag).copied()
    }

    fn group_refs(&self, tag: &str) -> (Vec<u32>, Vec<PolicyGroupMemberRef>) {
        self.group_membership.get(tag).cloned().unwrap_or_default()
    }
}

/// The hosts each server of a compiled config is found by: those of its rule set's DNS for a server
/// that stands in under one, as its own tunnel would find it, and the tunnel's for the others. A
/// policy server's own answer (`POLICY_HOSTS_KEY`) stands alone before them, and a backup's own
/// (`FAILOVER_HOSTS_KEY`) counts where they have none but a wildcard's. Neither joins
/// `config["dns"]`, which apps ask.
struct EndpointHosts<'a> {
    config: &'a Value,
    sections: Vec<String>,
    /// By the place of the rule set; the tunnel's own under none.
    found: BTreeMap<Option<usize>, FoundHosts>,
    /// The own answers of a server, by their key in the config and its tag.
    own: BTreeMap<(&'static str, String), BTreeMap<String, &'a Value>>,
    /// What was found for a server's tag and host.
    known: BTreeMap<(String, String), (Vec<String>, Option<usize>)>,
}

/// Hosts by name, their names as the core reads them, and the place of their section.
type FoundHosts = (
    BTreeMap<String, HostAnswer>,
    Option<BTreeSet<DnsName>>,
    Option<usize>,
);

impl<'a> EndpointHosts<'a> {
    fn new(config: &'a Value) -> Self {
        Self {
            config,
            sections: Vec::new(),
            found: BTreeMap::new(),
            own: BTreeMap::new(),
            known: BTreeMap::new(),
        }
    }

    /// The addresses the hosts give the `host` of the server `tag`, and their place in `sections`.
    fn of(&mut self, tag: &str, host: &str) -> (Vec<String>, Option<usize>) {
        let asked = (tag.to_owned(), host.to_owned());
        if let Some(known) = self.known.get(&asked) {
            return known.clone();
        }
        let found = self.find(tag, host);
        self.known.insert(asked, found.clone());
        found
    }

    fn find(&mut self, tag: &str, host: &str) -> (Vec<String>, Option<usize>) {
        let config = self.config;
        let sets = json_array(&config[crate::rule_sets::RULE_SETS_KEY]["sets"]);
        let set = sets.iter().position(|set| {
            json_array(&set["members"])
                .iter()
                .any(|member| member == tag)
        });
        let name = host_key(host);
        let known = &mut self.own;
        let mut own = |key: &'static str| {
            let own = config[key]
                .get(tag)
                .filter(|_| set.is_none())?
                .as_object()?;
            let own = known
                .entry((key, tag.to_owned()))
                .or_insert_with(|| hosts_by_name(own));
            Some(BTreeMap::from([(name.clone(), *own.get(&name)?)]))
        };
        let addresses = |own: &BTreeMap<String, &Value>| {
            let own = own.iter().map(|(name, value)| (name, *value));
            bootstrap_addresses(&host_answers(own), host)
        };
        if let Some(own) = own(POLICY_HOSTS_KEY) {
            let section = place_section(&mut self.sections, json!({"dns": {"hosts": own}}));
            return (addresses(&own), Some(section));
        }
        let sections = &mut self.sections;
        let (hosts, names, section) = self.found.entry(set).or_insert_with(|| {
            let dns = set.map_or(&config["dns"], |set| &sets[set]["dns"]);
            // The core reads "hosts" in any case.
            let named: serde_json::Map<String, Value> = dns
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(key, hosts)| {
                    (key.eq_ignore_ascii_case("hosts") || !key.is_ascii()) && !hosts.is_null()
                })
                .map(|(key, hosts)| (key.clone(), hosts.clone()))
                .collect();
            let hosts = named.get("hosts").and_then(Value::as_object);
            let by_name = host_answers(hosts.into_iter().flatten());
            let empty = |hosts: &Value| hosts.as_object().is_some_and(|hosts| hosts.is_empty());
            let section = (!named.values().all(empty))
                .then(|| place_section(sections, json!({"dns": named})));
            (by_name, None, section)
        });
        match own(FAILOVER_HOSTS_KEY).filter(|_| !hosts.contains_key(&name)) {
            // The core lets an exact name answer before a wildcard, so this one stands alone.
            Some(own)
                if under_wildcard(
                    names.get_or_insert_with(|| {
                        hosts.keys().filter_map(|key| parse_dns_name(key)).collect()
                    }),
                    host,
                ) =>
            {
                let section = place_section(sections, json!({"dns": {"hosts": own}}));
                (addresses(&own), Some(section))
            }
            Some(own) => (addresses(&own), *section),
            None => (bootstrap_addresses(hosts, host), *section),
        }
    }
}

/// Whether a "*." name of `names` covers `host` and no exact one is it, as the core reads names.
fn under_wildcard(names: &BTreeSet<DnsName>, host: &str) -> bool {
    let Some(host) = canonical_query_name(host) else {
        return false;
    };
    let covers = |(dot, _): (usize, &str)| {
        dot > 0 && names.contains(&DnsName::Wildcard(host[dot + 1..].to_owned()))
    };
    !names.contains(&DnsName::Exact(host.clone())) && host.match_indices('.').any(covers)
}

fn place_section(sections: &mut Vec<String>, section: Value) -> usize {
    let section = section.to_string();
    let known = sections.iter().position(|known| *known == section);
    known.unwrap_or_else(|| {
        sections.push(section);
        sections.len() - 1
    })
}

fn profile_endpoints_internal(
    config: &Value,
    include_lanes: bool,
    context: &EndpointContext<'_>,
    validate_manifest: bool,
) -> Result<ProfileEndpoints, CompileError> {
    if validate_manifest && let Some(manifest) = context.policy_manifest {
        validate_context_manifest(config, manifest, context.raw_config_bytes)?;
    }
    let ownership = OutboundOwnershipMap::from_config_with_reserve(
        config,
        context.policy_manifest,
        context.failover,
        context.reserve_failover,
    );
    // The migration rewrites outbounds only, so the routing rules are not copied.
    let mut found_by = EndpointHosts::new(config);
    let policy_strategies = &config[POLICY_STRATEGIES_KEY];
    let mut migrated = json!({"outbounds": config["outbounds"]});
    migrate_removed_keys(&mut migrated)?;
    let config = &migrated;
    let mut endpoints = Vec::new();
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or(CompileError::InvalidOutbound)?;
    // The first outbound of a tag, and the first freedom of it.
    let (mut by_tag, mut freedoms) = (BTreeMap::new(), BTreeMap::new());
    for outbound in outbounds {
        if let Some(tag) = outbound["tag"].as_str() {
            by_tag.entry(tag).or_insert(outbound);
            if outbound["protocol"] == "freedom" {
                freedoms.entry(tag).or_insert(outbound);
            }
        }
    }
    for (index, outbound) in outbounds.iter().enumerate() {
        let redirect = outbound
            .pointer("/settings/redirect")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let freedom_redirect = outbound["protocol"] == "freedom" && redirect.is_some();
        if !outbound["protocol"]
            .as_str()
            .is_some_and(is_client_protocol)
            && !freedom_redirect
        {
            continue;
        }
        let dependency = nonempty_tag(outbound.pointer("/streamSettings/sockopt/dialerProxy"));
        let physical = is_physical_dependency(dependency, &by_tag, &mut BTreeSet::new());
        let base = format!("/outbounds/{index}");
        let stream_path = outbound
            .get("streamSettings")
            .filter(|value| value.is_object())
            .map(|_| format!("{base}/streamSettings"));
        let settings = &outbound["settings"];
        if crate::xdns_policy::carries(outbound) {
            // XDNS sends to its resolvers from sockets of its own, set up as the outbound's are.
            // The server's address is logical: nothing looks it up or dials it.
            let strategy = endpoint_strategy(outbound, outbound.get("streamSettings"));
            for (path, address) in crate::xdns_policy::resolvers(outbound)? {
                endpoints.push(ProfileEndpoint {
                    host: address.to_string(),
                    port: 53,
                    address_path: format!("{base}{path}"),
                    stream_path: None,
                    endpoint_string: true,
                    physical: true,
                    supports_tcp_probe: false,
                    addresses: vec![address.to_string()],
                    domain_strategy: strategy.unwrap_or("AsIs").to_owned(),
                    role: Some(XDNS_RESOLVER.to_owned()),
                    outbound_tag: String::new(),
                    owner_kind: EndpointOwnerKind::DefaultPrimary,
                    group_slots: Vec::new(),
                    member_slots: Vec::new(),
                    optional: false,
                    dns_section: None,
                });
            }
            continue;
        }
        if freedom_redirect {
            let redirect = redirect.unwrap();
            if redirect.starts_with(':') {
                continue;
            }
            let url = url::Url::parse(&format!("tcp://{redirect}"))
                .map_err(|_| CompileError::InvalidOutbound)?;
            if !url.username().is_empty()
                || url.password().is_some()
                || !url.path().is_empty()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(CompileError::InvalidOutbound);
            }
            let host = url
                .host_str()
                .ok_or(CompileError::InvalidOutbound)?
                .trim_matches(['[', ']'])
                .to_owned();
            let port = url.port().ok_or(CompileError::InvalidOutbound)?;
            endpoints.push(ProfileEndpoint {
                host,
                port,
                address_path: format!("{base}/settings/redirect"),
                stream_path: stream_path.clone(),
                endpoint_string: true,
                physical,
                supports_tcp_probe: false,
                addresses: Vec::new(),
                domain_strategy: String::new(),
                role: None,
                outbound_tag: String::new(),
                owner_kind: EndpointOwnerKind::DefaultPrimary,
                group_slots: Vec::new(),
                member_slots: Vec::new(),
                optional: false,
                dns_section: None,
            });
        } else if matches!(
            outbound["protocol"].as_str(),
            Some("wireguard" | "amneziawg")
        ) {
            for (peer_index, peer) in settings["peers"]
                .as_array()
                .ok_or(CompileError::InvalidOutbound)?
                .iter()
                .enumerate()
            {
                let endpoint = peer["endpoint"]
                    .as_str()
                    .ok_or(CompileError::InvalidOutbound)?;
                let url = url::Url::parse(&format!("udp://{endpoint}"))
                    .map_err(|_| CompileError::InvalidOutbound)?;
                if !url.username().is_empty()
                    || url.password().is_some()
                    || !url.path().is_empty()
                    || url.query().is_some()
                    || url.fragment().is_some()
                {
                    return Err(CompileError::InvalidOutbound);
                }
                let host = url
                    .host_str()
                    .ok_or(CompileError::InvalidOutbound)?
                    .trim_matches(['[', ']'])
                    .to_owned();
                let port = url
                    .port()
                    .filter(|port| *port != 0)
                    .ok_or(CompileError::InvalidOutbound)?;
                endpoints.push(ProfileEndpoint {
                    host,
                    port,
                    address_path: format!("{base}/settings/peers/{peer_index}/endpoint"),
                    stream_path: None,
                    endpoint_string: true,
                    physical,
                    supports_tcp_probe: false,
                    addresses: Vec::new(),
                    domain_strategy: String::new(),
                    role: None,
                    outbound_tag: String::new(),
                    owner_kind: EndpointOwnerKind::DefaultPrimary,
                    group_slots: Vec::new(),
                    member_slots: Vec::new(),
                    optional: false,
                    dns_section: None,
                });
            }
        } else {
            let server_path = if settings.get("address").is_some_and(Value::is_string) {
                format!("{base}/settings")
            } else {
                let field = if settings.get("vnext").is_some() {
                    "vnext"
                } else {
                    "servers"
                };
                if settings[field]
                    .as_array()
                    .is_none_or(|servers| servers.len() != 1)
                {
                    return Err(CompileError::InvalidOutbound);
                }
                format!("{base}/settings/{field}/0")
            };
            let server = config
                .pointer(&server_path)
                .ok_or(CompileError::InvalidOutbound)?;
            append_endpoint(
                &mut endpoints,
                server,
                server_path,
                stream_path.clone(),
                physical,
            )?;
        }
        if let Some(stream_path) = stream_path
            && let Some((download, path)) =
                download_settings(&outbound["streamSettings"], &stream_path)
        {
            if download_settings(download, "").is_some() {
                return Err(CompileError::InvalidOutbound);
            }
            let dependency = if outbound.pointer("/streamSettings/sockopt/penetrate")
                == Some(&Value::Bool(true))
            {
                dependency
            } else {
                nonempty_tag(download.pointer("/sockopt/dialerProxy"))
            };
            let physical = is_physical_dependency(dependency, &by_tag, &mut BTreeSet::new());
            append_endpoint(&mut endpoints, download, path.clone(), Some(path), physical)?;
        }
    }
    let mut chained = BTreeMap::new();
    for endpoint in &mut endpoints {
        let index = endpoint
            .address_path
            .split('/')
            .nth(2)
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or(CompileError::InvalidOutbound)?;
        let outbound = &outbounds[index];
        let outbound_tag = outbound["tag"].as_str().unwrap_or("");
        endpoint.outbound_tag = outbound_tag.to_owned();
        endpoint.owner_kind = ownership.kind_at(index);
        endpoint.optional = endpoint.owner_kind.is_optional();
        if !outbound_tag.is_empty() {
            let (group_slots, member_slots) = ownership.group_refs(outbound_tag);
            endpoint.group_slots = group_slots;
            endpoint.member_slots = member_slots;
        }
        // A resolver is complete as read: a literal address that no host entry or stream describes.
        if endpoint.role.is_some() {
            continue;
        }
        (endpoint.addresses, endpoint.dns_section) = found_by.of(outbound_tag, &endpoint.host);
        let stream = endpoint
            .stream_path
            .as_ref()
            .and_then(|path| config.pointer(path));
        let network = stream
            .and_then(|value| {
                value
                    .get("method")
                    .filter(|method| !method.is_null())
                    .or_else(|| value.get("network"))
            })
            .and_then(Value::as_str)
            .unwrap_or("raw")
            .to_ascii_lowercase();
        endpoint.supports_tcp_probe = !matches!(
            outbound["protocol"].as_str(),
            Some("hysteria" | "tuic" | "shadowquic" | "wireguard" | "amneziawg")
        ) && matches!(
            network.as_str(),
            "raw" | "tcp" | "ws" | "websocket" | "httpupgrade" | "grpc" | "xhttp" | "splithttp"
        ) && !(matches!(network.as_str(), "xhttp" | "splithttp")
            && stream.is_some_and(|value| {
                value["security"] == "tls" && value["tlsSettings"]["alpn"] == json!(["h3"])
            }));
        // Penetrate makes an XHTTP download dial like the main stream; WireGuard peers dial none.
        let stream = if endpoint.stream_path.is_some()
            && outbound.pointer("/streamSettings/sockopt/penetrate") == Some(&Value::Bool(true))
        {
            outbound.get("streamSettings")
        } else {
            stream
        };
        endpoint.domain_strategy = endpoint_strategy(outbound, stream)
            .or_else(|| {
                outbound["tag"]
                    .as_str()
                    .and_then(|tag| policy_strategies.get(tag))
                    .and_then(Value::as_str)
                    .filter(|strategy| !strategy.is_empty())
            })
            .unwrap_or("AsIs")
            .to_owned();
        // A WireGuard peer has no stream path; its bind socket dials with the outbound's sockopt.
        let dependency = stream
            .or_else(|| outbound.get("streamSettings"))
            .and_then(|value| nonempty_tag(value.pointer("/sockopt/dialerProxy")));
        if endpoint.domain_strategy.eq_ignore_ascii_case("AsIs")
            && let Some(tag) = dependency
            && let Some(strategy) = chained
                .entry(tag)
                .or_insert_with(|| chained_strategy(tag, &freedoms))
        {
            endpoint.domain_strategy.clone_from(strategy);
        }
    }
    let lanes = if include_lanes {
        compute_probe_lanes(config, &endpoints)
    } else {
        Vec::new()
    };
    Ok(ProfileEndpoints {
        endpoints,
        probe_lanes: lanes,
        dns_sections: found_by.sections,
    })
}

fn normalize_probe_lane(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_lowercase())
}

/// Selects the SNI lane using `extract`: either raw `!is_empty()` lowercased (matching pre-change
/// Swift/Dart/Kotlin `probeName` verbatim so fresh Apple fingerprints always overlap persisted
/// digests) or trimmed non-blank lowercased (the normalized lane).
fn select_probe_name(
    outbound: Option<&Value>,
    stream: Option<&serde_json::Map<String, Value>>,
    host: &str,
    extract: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let stream_name = |key: &str| {
        stream
            .and_then(|s| s.get(key))
            .and_then(|settings| settings.get("serverName"))
            .and_then(Value::as_str)
            .and_then(&extract)
    };
    let shadowquic_name = || {
        (outbound
            .and_then(|o| o.get("protocol"))
            .and_then(Value::as_str)
            == Some("shadowquic"))
        .then(|| {
            outbound
                .and_then(|o| o.get("settings"))
                .and_then(|s| s.get("serverName"))
                .and_then(Value::as_str)
                .and_then(&extract)
        })
        .flatten()
    };
    let security_host = || {
        stream
            .and_then(|s| s.get("security"))
            .and_then(Value::as_str)
            .is_some_and(|security| {
                security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("reality")
            })
            .then(|| extract(host))
            .flatten()
    };
    stream_name("realitySettings")
        .or_else(|| stream_name("tlsSettings"))
        .or_else(shadowquic_name)
        .or_else(security_host)
}

/// Adds the SNI lane(s) a handshake on `stream` to `host` sends: both the legacy untrimmed
/// lowercase lane (`!is_empty()`, matching pre-change clients so persisted Apple fingerprints
/// always overlap) and the trimmed normalized lane (deduplicated when equal).
fn push_probe_name(
    outbound: Option<&Value>,
    stream: Option<&serde_json::Map<String, Value>>,
    host: &str,
    lanes: &mut BTreeSet<String>,
) {
    if let Some(legacy) = select_probe_name(outbound, stream, host, |s| {
        (!s.is_empty()).then(|| s.to_lowercase())
    }) {
        lanes.insert(legacy);
    }
    if let Some(normalized) = select_probe_name(outbound, stream, host, normalize_probe_lane) {
        lanes.insert(normalized);
    }
}

/// The deduplicated, lowercased lanes a probe of `config` dials: every physical endpoint's host,
/// static bootstrap addresses, and handshake SNI, sorted deterministically.
fn compute_probe_lanes(config: &Value, endpoints: &[ProfileEndpoint]) -> Vec<String> {
    let outbounds = config["outbounds"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut lanes = BTreeSet::new();
    for endpoint in endpoints {
        // A probe dials a server; an XDNS resolver is none.
        if !endpoint.physical || endpoint.role.is_some() {
            continue;
        }
        let Some(host) = normalize_probe_lane(&endpoint.host) else {
            continue;
        };
        lanes.insert(host);
        for address in &endpoint.addresses {
            if let Some(lane) = normalize_probe_lane(address) {
                lanes.insert(lane);
            }
        }
        let stream = endpoint
            .stream_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .and_then(|path| config.pointer(path))
            .and_then(Value::as_object);
        let outbound = endpoint
            .address_path
            .split('/')
            .nth(2)
            .and_then(|value| value.parse::<usize>().ok())
            .and_then(|index| outbounds.get(index));
        push_probe_name(outbound, stream, &endpoint.host, &mut lanes);
    }
    lanes.into_iter().collect()
}

fn endpoint_strategy<'a>(outbound: &'a Value, stream: Option<&'a Value>) -> Option<&'a str> {
    let socket_strategy =
        stream.and_then(|value| nonempty_tag(value.pointer("/sockopt/domainStrategy")));
    if matches!(
        outbound["protocol"].as_str(),
        Some("wireguard" | "amneziawg" | "freedom")
    ) {
        // Xray's freedom reads targetStrategy first; WireGuard has only domainStrategy.
        nonempty_tag(outbound.pointer("/settings/targetStrategy"))
            .filter(|_| outbound["protocol"] == "freedom")
            .or_else(|| nonempty_tag(outbound.pointer("/settings/domainStrategy")))
            .or(socket_strategy)
    } else {
        socket_strategy
    }
}

/// Resolves static bootstrap IP addresses for `host` using `dns_hosts` with the exact same
/// first-matching-key and alias-chain semantics as [`profile_endpoints`].
pub(crate) fn bootstrap_addresses(hosts: &BTreeMap<String, HostAnswer>, host: &str) -> Vec<String> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return vec![address.to_string()];
    }
    let host = host.to_ascii_lowercase();
    let found = follow_host(hosts, &host, &mut BTreeSet::new());
    found.into_iter().map(str::to_owned).collect()
}

fn follow_host<'a>(
    hosts: &'a BTreeMap<String, HostAnswer>,
    host: &'a str,
    seen: &mut BTreeSet<&'a str>,
) -> Vec<&'a str> {
    if seen.len() >= MAX_LED_NAMES || !seen.insert(host) {
        return Vec::new();
    }
    let mut addresses = BTreeSet::new();
    for led in hosts.get(host).into_iter().flat_map(|led| &led.values) {
        match led {
            Ok(address) => addresses.extend([address.as_str()]),
            Err(name) => addresses.extend(follow_host(hosts, name, seen)),
        }
        if addresses.len() >= MAX_BOOTSTRAP_ADDRESSES {
            break;
        }
    }
    addresses
        .into_iter()
        .take(MAX_BOOTSTRAP_ADDRESSES)
        .collect()
}

#[cfg(test)]
pub fn pin_config(
    config: Value,
    resolved: &BTreeMap<String, String>,
) -> Result<Value, CompileError> {
    pin_selected_config(config, resolved, None)
}

#[cfg(test)]
fn pin_selected_config(
    config: Value,
    resolved: &BTreeMap<String, String>,
    only: Option<&BTreeSet<String>>,
) -> Result<Value, CompileError> {
    pin_selected_config_tracking(config, resolved, only, false).map(|(config, _)| config)
}

fn pin_selected_config_tracking(
    mut config: Value,
    resolved: &BTreeMap<String, String>,
    only: Option<&BTreeSet<String>>,
    best_effort: bool,
) -> Result<(Value, BTreeMap<String, String>), CompileError> {
    migrate_removed_keys(&mut config)?;
    // An XDNS resolver stays as the provider wrote it: an address already, with no TLS name.
    let mut pinned = BTreeMap::new();
    for endpoint in profile_endpoints(&config)?
        .into_iter()
        .filter(|endpoint| endpoint.physical && endpoint.role.is_none())
    {
        let protocol = endpoint
            .address_path
            .split('/')
            .nth(2)
            .and_then(|index| config.pointer(&format!("/outbounds/{index}/protocol")))
            .and_then(Value::as_str);
        // WG resolves its outer peer during device startup, and a dial strategy
        // resolves through Xray's DNS, which the tunnel may route through this
        // same server. Reuse the physical lookup so neither becomes a bootstrap
        // dependency. Check `address_path` before falling back to `host`.
        if only.is_some_and(|hosts| {
            !hosts.contains(&endpoint.address_path) && !hosts.contains(&endpoint.host)
        }) && !matches!(protocol, Some("wireguard" | "amneziawg"))
            && endpoint.domain_strategy.eq_ignore_ascii_case("AsIs")
        {
            continue;
        }
        let parsed = resolved
            .get(&endpoint.address_path)
            .or_else(|| resolved.get(&endpoint.host))
            .map(String::as_str)
            .unwrap_or(&endpoint.host)
            .parse::<std::net::IpAddr>();
        let address = match parsed {
            Ok(address) => address,
            Err(_) if best_effort => continue,
            Err(_) => return Err(CompileError::InvalidOutbound),
        };
        if let Some(path) = &endpoint.stream_path {
            let stream = config
                .pointer_mut(path)
                .and_then(Value::as_object_mut)
                .ok_or(CompileError::InvalidOutbound)?;
            let security = stream
                .get("security")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let peer_key = match security.as_str() {
                "tls" => Some("tlsSettings"),
                "reality" => Some("realitySettings"),
                _ => None,
            };
            let mut http_host = endpoint.host.clone();
            if let Some(peer_key) = peer_key {
                let peer = stream
                    .entry(peer_key)
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(CompileError::InvalidOutbound)?;
                if peer
                    .get("serverName")
                    .is_none_or(|value| value.is_null() || value == "")
                {
                    peer.insert("serverName".into(), json!(endpoint.host));
                }
                http_host = peer["serverName"]
                    .as_str()
                    .ok_or(CompileError::InvalidOutbound)?
                    .to_owned();
            }
            let network = stream
                .get("method")
                .filter(|value| !value.is_null())
                .or_else(|| stream.get("network"))
                .and_then(Value::as_str)
                .unwrap_or("raw")
                .to_ascii_lowercase();
            let transport = match network.as_str() {
                "ws" | "websocket" => Some(("wsSettings", "host")),
                "httpupgrade" => Some(("httpupgradeSettings", "host")),
                "xhttp" | "splithttp" => Some((
                    if stream.contains_key("xhttpSettings") {
                        "xhttpSettings"
                    } else {
                        "splithttpSettings"
                    },
                    "host",
                )),
                "grpc" | "gun" => Some(("grpcSettings", "authority")),
                _ => None,
            };
            if let Some((transport, field)) = transport {
                let settings = stream
                    .entry(transport)
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or(CompileError::InvalidOutbound)?;
                // Xray drops a legacy WebSocket headers.Host once host is set.
                let legacy_host = transport == "wsSettings"
                    && settings
                        .get("headers")
                        .and_then(Value::as_object)
                        .is_some_and(|headers| {
                            headers.iter().any(|(key, value)| {
                                key.eq_ignore_ascii_case("host")
                                    && value.as_str().is_some_and(|host| !host.is_empty())
                            })
                        });
                // Xray folds key case, so a provider's Host or Authority counts as set.
                if !legacy_host
                    && settings
                        .iter()
                        .filter(|(key, _)| key.eq_ignore_ascii_case(field))
                        .all(|(_, value)| value.is_null() || value == "")
                {
                    settings.insert(field.into(), json!(http_host));
                }
            }
        }
        let value = config
            .pointer_mut(&endpoint.address_path)
            .ok_or(CompileError::InvalidOutbound)?;
        let address_string = address.to_string();
        *value = if endpoint.endpoint_string {
            json!(std::net::SocketAddr::new(address, endpoint.port).to_string())
        } else {
            json!(address_string)
        };
        pinned.insert(endpoint.address_path, address_string);
    }
    Ok((config, pinned))
}

fn outbound_index_from_path(address_path: &str) -> Result<usize, CompileError> {
    address_path
        .split('/')
        .nth(2)
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or(CompileError::InvalidOutbound)
}

fn resolve_endpoint_ip(
    endpoint: &ProfileEndpoint,
    resolved: &BTreeMap<String, String>,
) -> Option<String> {
    resolved
        .get(&endpoint.address_path)
        .and_then(|raw| raw.parse::<IpAddr>().ok())
        .or_else(|| {
            resolved
                .get(&endpoint.host)
                .and_then(|raw| raw.parse::<IpAddr>().ok())
        })
        .or_else(|| endpoint.host.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
}

enum EffectiveDefaultTarget<'a> {
    Outbound(&'a str),
    Balancer(&'a str),
    FirstOutbound,
}

fn is_internal_inbound_tag(tag: &str) -> bool {
    tag == "elarni-dns-client"
        || tag == "api"
        || strip_elarni_namespace(tag)
            .is_some_and(|rest| rest == "dns-client" || rest == "dns-reentry")
}

fn rule_covers_tcp_and_udp(rule: &Value) -> bool {
    matches!(rule_tcp_udp_coverage(rule), (true, true))
}

fn value_is_empty_condition(v: &Value) -> bool {
    v.is_null()
        || v.as_array().is_some_and(Vec::is_empty)
        || v.as_object().is_some_and(serde_json::Map::is_empty)
}

fn rule_has_only_catchall_keys(obj: &serde_json::Map<String, Value>) -> bool {
    obj.iter().all(|(k, v)| match k.as_str() {
        "type" | "network" | "inboundTag" | "outboundTag" | "balancerTag" | "ruleTag"
        | "fallback" | "domainMatcher" => true,
        "port" => port_value_covers_all_ports(v, false),
        "sourcePort" | "localPort" | "vlessRoute" => port_value_covers_all_ports(v, true),
        _ => value_is_empty_condition(v),
    })
}

fn rule_is_unconditional_catchall(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    (nonempty_tag(obj.get("outboundTag")).is_some()
        || nonempty_tag(obj.get("balancerTag")).is_some())
        && rule_covers_tcp_and_udp(rule)
        && rule_has_only_catchall_keys(obj)
}

/// The inbounds a rule names; None for a rule of every inbound.
fn rule_inbounds(rule: &Value) -> Option<Vec<&str>> {
    match rule.get("inboundTag") {
        None | Some(Value::Null) => None,
        Some(Value::Array(tags)) if tags.is_empty() => None,
        // A list with anything but names matches nothing.
        Some(Value::Array(tags)) => Some(
            tags.iter()
                .map(Value::as_str)
                .collect::<Option<_>>()
                .unwrap_or_default(),
        ),
        Some(Value::String(tags)) => Some(tags.split(',').collect()),
        Some(_) => Some(Vec::new()),
    }
}

fn rule_matches_inbound(rule: &Value, inbound: Option<&str>) -> bool {
    rule_inbounds(rule).is_none_or(|tags| inbound.is_some_and(|inbound| tags.contains(&inbound)))
}

/// The first effective catch-all of each inbound, in Xray's rule order.
struct CatchAlls<'a> {
    by_inbound: BTreeMap<&'a str, &'a Value>,
    /// The one that takes every inbound without an earlier one.
    others: Option<&'a Value>,
}

impl<'a> CatchAlls<'a> {
    fn of(config: &'a Value) -> Self {
        let mut by_inbound = BTreeMap::new();
        let mut others = None;
        for rule in json_array(&config["routing"]["rules"])
            .iter()
            .filter(|rule| {
                rule_is_unconditional_catchall(rule)
                    || rule_is_unconditional_tcp_provider_policy_catchall(rule)
            })
        {
            let Some(tags) = rule_inbounds(rule) else {
                others = Some(rule);
                break;
            };
            for tag in tags {
                by_inbound.entry(tag).or_insert(rule);
            }
        }
        Self { by_inbound, others }
    }

    fn first_for(&self, inbound: Option<&str>) -> Option<&'a Value> {
        inbound
            .and_then(|tag| self.by_inbound.get(tag).copied())
            .or(self.others)
    }
}

fn collect_app_inbounds<'a>(config: &'a Value) -> Vec<Option<&'a str>> {
    let mut has_untagged = false;
    let mut app_inbounds: BTreeSet<&'a str> = BTreeSet::new();
    for ib in json_array(&config["inbounds"]) {
        if ib["protocol"].as_str() == Some("api") {
            continue;
        }
        match nonempty_tag(ib.get("tag")) {
            Some(tag) if !is_internal_inbound_tag(tag) => {
                app_inbounds.insert(tag);
            }
            Some(_) => {}
            None => {
                has_untagged = true;
            }
        }
    }
    let mut result: Vec<Option<&'a str>> = app_inbounds.into_iter().map(Some).collect();
    if has_untagged || result.is_empty() {
        result.push(None);
    }
    result
}

fn rule_is_unconditional_tcp_provider_policy_catchall(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    nonempty_tag(obj.get("outboundTag")).is_none()
        && nonempty_tag(obj.get("balancerTag")).is_some_and(|bal_tag| {
            is_elarni_role_tag(
                bal_tag,
                crate::outbound_registry::POLICY_PROVIDER_BALANCER_SEGMENT,
            )
        })
        && rule_tcp_udp_coverage(rule).0
        && rule_has_only_catchall_keys(obj)
}

/// Resolves the **first** effective catch-all target in Xray rule precedence order for a single
/// inbound hop, following live `loopback` re-entries while ignoring scoped rules.
fn resolve_effective_default_target_for_inbound<'a>(
    catch_alls: &CatchAlls<'a>,
    by_tag: &BTreeMap<&'a str, &'a Value>,
    failed: &BTreeSet<String>,
    initial_inbound: Option<&'a str>,
) -> (EffectiveDefaultTarget<'a>, Option<&'a str>) {
    let mut current_inbound = initial_inbound;
    let mut seen_hops: BTreeSet<&'a str> = BTreeSet::new();
    if let Some(ib) = current_inbound {
        seen_hops.insert(ib);
    }
    loop {
        let Some(rule) = catch_alls.first_for(current_inbound) else {
            return (EffectiveDefaultTarget::FirstOutbound, current_inbound);
        };
        // Match Xray `parseFieldRule` precedence: non-empty `outboundTag` wins over `balancerTag`.
        if let Some(out_tag) = nonempty_tag(rule.get("outboundTag")) {
            if !failed.contains(out_tag)
                && let Some(ob) = by_tag.get(out_tag)
                && ob["protocol"] == "loopback"
                && let Some(reentry) = ob
                    .pointer("/settings/inboundTag")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                && seen_hops.insert(reentry)
            {
                current_inbound = Some(reentry);
                continue;
            }
            return (EffectiveDefaultTarget::Outbound(out_tag), current_inbound);
        }
        if let Some(bal_tag) = nonempty_tag(rule.get("balancerTag")) {
            return (EffectiveDefaultTarget::Balancer(bal_tag), current_inbound);
        }
        return (EffectiveDefaultTarget::FirstOutbound, current_inbound);
    }
}

fn is_live_unchained_direct(outbound: &Value, failed: &BTreeSet<String>) -> bool {
    outbound["protocol"] == "freedom"
        && !outbound_has_host_redirect(outbound)
        && outbound_dependencies_all(outbound).is_empty()
        && outbound["tag"]
            .as_str()
            .is_none_or(|tag| tag.is_empty() || !failed.contains(tag))
}

/// Returns `true` only for a genuine compiler-emitted `PerAppMode::ProxyOnly` TUN gate
/// (`elarni-apps-<N>` loopback + `elarni-per-app-dns` + `elarni-per-app-listed-*` process gate +
/// `elarni-per-app-other` as the first unconditional catch-all on `tun` routing to live unchained
/// Direct). A standalone TUN-only Direct rule merely tagged `elarni-per-app-other` does NOT match.
fn has_compiled_per_app_proxy_only_direct_gate(
    config: &Value,
    by_tag: &BTreeMap<&str, &Value>,
    failed: &BTreeSet<String>,
) -> bool {
    let Some(tun_tag) = json_array(&config["inbounds"])
        .iter()
        .find(|ib| ib["protocol"].as_str() == Some("tun"))
        .and_then(|ib| nonempty_tag(ib.get("tag")))
    else {
        return false;
    };
    let rules = json_array(&config["routing"]["rules"]);
    let first_tun_catchall = rules.iter().find(|rule| {
        rule_is_unconditional_catchall(rule) && rule_matches_inbound(rule, Some(tun_tag))
    });
    let Some(other_rule) = first_tun_catchall else {
        return false;
    };
    if other_rule["ruleTag"].as_str() != Some("elarni-per-app-other") {
        return false;
    }
    let Some(direct_tag) = nonempty_tag(other_rule.get("outboundTag")) else {
        return false;
    };
    if !by_tag
        .get(direct_tag)
        .is_some_and(|ob| is_live_unchained_direct(ob, failed))
    {
        return false;
    }
    // Verify the compiled Per-App gate structure on `tun_tag`: an `elarni-apps-*` loopback
    // outbound paired with `elarni-per-app-dns` and at least one `elarni-per-app-listed-*`
    // process-scoped rule on `tun_tag`.
    let dns_reentry = rules.iter().find_map(|rule| {
        if rule["ruleTag"].as_str() != Some("elarni-per-app-dns")
            || !rule_matches_inbound(rule, Some(tun_tag))
        {
            return None;
        }
        let tag = nonempty_tag(rule.get("outboundTag"))?;
        let ob = by_tag.get(tag)?;
        (tag.starts_with("elarni-apps-")
            && !failed.contains(tag)
            && ob["protocol"] == "loopback"
            && ob.pointer("/settings/inboundTag").and_then(Value::as_str) == Some(tag))
        .then_some(tag)
    });
    let Some(_) = dns_reentry else {
        return false;
    };
    rules.iter().any(|rule| {
        rule["ruleTag"]
            .as_str()
            .is_some_and(|rt| rt.starts_with("elarni-per-app-listed-"))
            && rule_matches_inbound(rule, Some(tun_tag))
            && rule
                .get("process")
                .is_some_and(|p| !value_is_empty_condition(p))
    })
}

fn has_explicit_direct_catchall(config: &Value, failed: &BTreeSet<String>) -> bool {
    let outbounds = json_array(&config["outbounds"]);
    let by_tag = tagged_outbounds(outbounds);
    let catch_alls = CatchAlls::of(config);
    let all_inbounds_direct = collect_app_inbounds(config).into_iter().all(|ib| {
        match resolve_effective_default_target_for_inbound(&catch_alls, &by_tag, failed, ib).0 {
            EffectiveDefaultTarget::Outbound(tag) => by_tag
                .get(tag)
                .is_some_and(|ob| is_live_unchained_direct(ob, failed)),
            EffectiveDefaultTarget::FirstOutbound => outbounds
                .first()
                .is_some_and(|ob| is_live_unchained_direct(ob, failed)),
            EffectiveDefaultTarget::Balancer(_) => false,
        }
    });
    all_inbounds_direct || has_compiled_per_app_proxy_only_direct_gate(config, &by_tag, failed)
}

fn is_default_responsibility_owner(kind: EndpointOwnerKind) -> bool {
    matches!(
        kind,
        EndpointOwnerKind::DefaultPrimary | EndpointOwnerKind::Provider
    )
}

fn is_live_non_client_helper(
    target: &EffectiveDefaultTarget<'_>,
    ownership: &OutboundOwnershipMap,
    by_tag: &BTreeMap<&str, &Value>,
    first: Option<&Value>,
    failed: &BTreeSet<String>,
) -> bool {
    let is_non_client_ob = |ob: &Value| {
        matches!(
            ob["protocol"].as_str(),
            Some("blackhole" | "dns" | "loopback")
        ) || is_live_unchained_direct(ob, failed)
    };
    match target {
        EffectiveDefaultTarget::Outbound(tag) => {
            !failed.contains(*tag)
                && (ownership.kind_of(tag) == Some(EndpointOwnerKind::Helper)
                    || by_tag.get(tag).is_some_and(|ob| is_non_client_ob(ob)))
        }
        EffectiveDefaultTarget::FirstOutbound => first.is_some_and(|ob| {
            ob["tag"]
                .as_str()
                .is_none_or(|tag| tag.is_empty() || !failed.contains(tag))
                && is_non_client_ob(ob)
        }),
        EffectiveDefaultTarget::Balancer(_) => false,
    }
}

/// Resolves the effective targets responsible for serving Default Proxy traffic.
/// Normally evaluates each app inbound's effective catch-all. When a compiled policy sets
/// `requires_default_proxy` via scoped `Proxy` rules while using a `Direct` or `Block` fallback
/// (all ingress catch-alls land on live non-client helpers), resolves the effective target of
/// those scoped `Proxy` rules instead so healthy scoped-proxy profiles succeed and dead ones fail.
fn resolve_effective_proxy_service_targets<'a>(
    config: &'a Value,
    ownership: &OutboundOwnershipMap,
    by_tag: &BTreeMap<&'a str, &'a Value>,
    failed: &BTreeSet<String>,
    requires_default_proxy: bool,
) -> Vec<EffectiveDefaultTarget<'a>> {
    let first = json_array(&config["outbounds"]).first();
    let catch_alls = CatchAlls::of(config);
    let ingress_inbounds = collect_app_inbounds(config);
    let mut resolved_hops = Vec::with_capacity(ingress_inbounds.len());
    let mut non_helper_targets = Vec::new();
    for ib in &ingress_inbounds {
        let (target, final_hop) =
            resolve_effective_default_target_for_inbound(&catch_alls, by_tag, failed, *ib);
        resolved_hops.push(final_hop);
        if !is_live_non_client_helper(&target, ownership, by_tag, first, failed) {
            non_helper_targets.push(target);
        }
    }
    if !non_helper_targets.is_empty() || !requires_default_proxy {
        return non_helper_targets;
    }

    // All ingress catch-alls landed on live helpers (for example Direct/Block fallback or
    // ProxyOnly per-app default bypass), yet `PolicyManifest.requires_default_proxy` is true.
    // Locate the Default Proxy service reached by scoped `Proxy` rules.
    let first_tag = json_array(&config["outbounds"])
        .first()
        .and_then(|ob| nonempty_tag(ob.get("tag")));
    let mut candidate_inbounds: BTreeSet<Option<&'a str>> =
        ingress_inbounds.into_iter().chain(resolved_hops).collect();
    let rules = json_array(&config["routing"]["rules"]);
    for rule in rules {
        if rule["ruleTag"]
            .as_str()
            .is_some_and(|rt| rt.starts_with(crate::compiler::PER_APP_RULE_PREFIX))
            && let Some(out_tag) = nonempty_tag(rule.get("outboundTag"))
            && !failed.contains(out_tag)
            && let Some(ob) = by_tag.get(out_tag)
            && ob["protocol"] == "loopback"
            && let Some(reentry) = ob
                .pointer("/settings/inboundTag")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            candidate_inbounds.insert(Some(reentry));
        }
    }

    let mut proxy_targets = Vec::new();
    for rule in rules {
        if rule["ruleTag"].as_str().is_some_and(|rt| {
            rt.starts_with(crate::compiler::PER_APP_RULE_PREFIX)
                || rt.starts_with(crate::outbound_registry::POLICY_RULE_PREFIX)
        }) {
            continue;
        }
        if rule_inbounds(rule).is_some_and(|tags| {
            !tags
                .into_iter()
                .any(|tag| candidate_inbounds.contains(&Some(tag)))
        }) {
            continue;
        }
        if let Some(out_tag) = nonempty_tag(rule.get("outboundTag")) {
            if !failed.contains(out_tag)
                && strip_elarni_namespace(out_tag) == Some("proxy")
                && let Some(ob) = by_tag.get(out_tag)
                && ob["protocol"] == "loopback"
                && let Some(reentry) = ob
                    .pointer("/settings/inboundTag")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                let (target, _) = resolve_effective_default_target_for_inbound(
                    &catch_alls,
                    by_tag,
                    failed,
                    Some(reentry),
                );
                proxy_targets.push(target);
                break;
            }
            if first_tag == Some(out_tag) {
                proxy_targets.push(EffectiveDefaultTarget::Outbound(out_tag));
                break;
            }
        } else if let Some(bal_tag) = nonempty_tag(rule.get("balancerTag"))
            && ownership.failover_balancer_tag.as_deref() == Some(bal_tag)
        {
            proxy_targets.push(EffectiveDefaultTarget::Balancer(bal_tag));
            break;
        }
    }
    proxy_targets
}

fn target_reaches_live_default_client<'a>(
    config: &'a Value,
    ownership: &OutboundOwnershipMap,
    by_tag: &BTreeMap<&'a str, &'a Value>,
    first: &'a Value,
    failed: &BTreeSet<String>,
    target: &EffectiveDefaultTarget<'a>,
) -> bool {
    let (mut visited, mut stack): (BTreeSet<&'a str>, Vec<&'a str>) = (BTreeSet::new(), Vec::new());
    let mut enqueue_default = |tag: &str| {
        if !failed.contains(tag)
            && ownership
                .kind_of(tag)
                .is_some_and(is_default_responsibility_owner)
            && let Some((&canonical, _)) = by_tag.get_key_value(tag)
            && visited.insert(canonical)
        {
            stack.push(canonical);
        }
    };
    match target {
        EffectiveDefaultTarget::FirstOutbound => {
            if let Some(first_tag) = nonempty_tag(first.get("tag")) {
                enqueue_default(first_tag);
            } else {
                return first["protocol"].as_str().is_some_and(is_client_protocol);
            }
        }
        EffectiveDefaultTarget::Outbound(tag) => {
            enqueue_default(tag);
        }
        EffectiveDefaultTarget::Balancer(bal_tag) => {
            if ownership.managed_policy_balancers.contains(*bal_tag) {
                return ownership
                    .provider_policy_group_members
                    .get(*bal_tag)
                    .is_some_and(|members| {
                        members.iter().any(|member_tag| {
                            outbound_reaches_live_client(member_tag, by_tag, failed)
                        })
                    });
            }
            if let Some(bal) = find_balancer(config, bal_tag) {
                if let Some(fallback) = nonempty_tag(bal.get("fallbackTag")) {
                    enqueue_default(fallback);
                }
                for sel in json_array(&bal["selector"])
                    .iter()
                    .filter_map(Value::as_str)
                {
                    if let Some(exact) =
                        sel.strip_prefix(crate::policy_manifest::EXACT_SELECTOR_PREFIX)
                    {
                        enqueue_default(exact);
                    } else {
                        for &tag in by_tag.range(sel..).map(|(k, _)| k) {
                            if !tag.starts_with(sel) {
                                break;
                            }
                            enqueue_default(tag);
                        }
                    }
                }
            }
        }
    }

    while let Some(tag) = stack.pop() {
        let Some(ob) = by_tag.get(tag) else {
            continue;
        };
        if ob["protocol"].as_str().is_some_and(is_client_protocol) {
            return true;
        }
        for dep in outbound_dependencies_all(ob) {
            if failed.contains(dep)
                || ownership.kind_of(dep).is_some_and(|k| {
                    matches!(
                        k,
                        EndpointOwnerKind::Recovery
                            | EndpointOwnerKind::PerApp
                            | EndpointOwnerKind::PolicyFixed
                            | EndpointOwnerKind::PolicyGroup
                    )
                })
            {
                continue;
            }
            if let Some((&canonical, _)) = by_tag.get_key_value(dep)
                && visited.insert(canonical)
            {
                stack.push(canonical);
            }
        }
    }
    false
}

fn default_graph_has_any_live_client(
    config: &Value,
    ownership: &OutboundOwnershipMap,
    failed: &BTreeSet<String>,
) -> bool {
    let outbounds = json_array(&config["outbounds"]);
    let Some(first) = outbounds.first() else {
        return false;
    };
    let by_tag = tagged_outbounds(outbounds);
    let targets =
        resolve_effective_proxy_service_targets(config, ownership, &by_tag, failed, false);
    targets.iter().any(|target| {
        target_reaches_live_default_client(config, ownership, &by_tag, first, failed, target)
    })
}

fn default_graph_has_live_client(
    config: &Value,
    ownership: &OutboundOwnershipMap,
    failed: &BTreeSet<String>,
    requires_default_proxy: bool,
) -> bool {
    let outbounds = json_array(&config["outbounds"]);
    let Some(first) = outbounds.first() else {
        return false;
    };
    let by_tag = tagged_outbounds(outbounds);
    let targets = resolve_effective_proxy_service_targets(
        config,
        ownership,
        &by_tag,
        failed,
        requires_default_proxy,
    );
    !targets.is_empty()
        && targets.iter().all(|target| {
            target_reaches_live_default_client(config, ownership, &by_tag, first, failed, target)
        })
}

fn outbound_reaches_live_client(
    root: &str,
    by_tag: &BTreeMap<&str, &Value>,
    failed: &BTreeSet<String>,
) -> bool {
    let (mut visited, mut stack, mut saw_client) = (BTreeSet::new(), vec![root], false);
    while let Some(tag) = stack.pop() {
        if failed.contains(tag) {
            return false;
        }
        if !visited.insert(tag) {
            continue;
        }
        let Some(ob) = by_tag.get(tag) else {
            return false;
        };
        saw_client |= ob["protocol"].as_str().is_some_and(is_client_protocol);
        for dep in outbound_dependencies_all(ob) {
            if failed.contains(dep) {
                return false;
            }
            stack.push(dep);
        }
    }
    saw_client
}

fn rule_set_member_map(config: &Value) -> BTreeMap<String, String> {
    json_array(&config[crate::rule_sets::RULE_SETS_KEY]["sets"])
        .iter()
        .filter_map(|set| {
            let name = nonempty_tag(set.get("name"))?;
            Some(
                json_array(&set["members"])
                    .iter()
                    .filter_map(|m| nonempty_tag(Some(m)).map(|t| (t.to_owned(), name.to_owned()))),
            )
        })
        .flatten()
        .collect()
}

fn collect_usable_recovery_tags(
    config: &Value,
    ownership: &OutboundOwnershipMap,
    original_rule_sets: &BTreeMap<String, String>,
    surviving_rule_sets: &BTreeMap<String, String>,
    failed: &BTreeSet<String>,
    requires_default_proxy: bool,
) -> Vec<String> {
    let Some(fb_tag) = ownership.failover_balancer_tag.as_deref() else {
        return Vec::new();
    };
    let by_tag = tagged_outbounds(json_array(&config["outbounds"]));
    let targets = resolve_effective_proxy_service_targets(
        config,
        ownership,
        &by_tag,
        failed,
        requires_default_proxy,
    );
    if targets.is_empty()
        || !targets
            .iter()
            .all(|t| matches!(t, EffectiveDefaultTarget::Balancer(tag) if *tag == fb_tag))
    {
        return Vec::new();
    }
    ownership
        .recovery_order
        .iter()
        .filter(|tag| {
            !failed.contains(*tag)
                && ownership.kind_of(tag) == Some(EndpointOwnerKind::Recovery)
                && ownership.policy_block_tag.as_deref() != Some(tag.as_str())
                && original_rule_sets
                    .get(*tag)
                    .is_none_or(|orig| surviving_rule_sets.get(*tag) == Some(orig))
                && outbound_reaches_live_client(tag, &by_tag, failed)
        })
        .cloned()
        .collect()
}

fn select_recovery_replacement(
    config: &Value,
    ownership: &OutboundOwnershipMap,
    usable_recovery_tags: &[String],
    surviving_rule_sets: &BTreeMap<String, String>,
    allow_recovery_fallback: bool,
) -> Option<String> {
    let fb_tag = ownership
        .failover_balancer_tag
        .as_deref()
        .filter(|_| !usable_recovery_tags.is_empty())?;
    let usable_set: BTreeSet<&str> = usable_recovery_tags.iter().map(String::as_str).collect();

    // 1. Respect an already-selected surviving `elarniRuleSets.start` replacement.
    if let Some(start) = config
        .pointer(&format!("/{}/start", crate::rule_sets::RULE_SETS_KEY))
        .and_then(Value::as_object)
        && start.get("balancer").and_then(Value::as_str) == Some(fb_tag)
        && let Some(member) = start
            .get("member")
            .and_then(Value::as_str)
            .filter(|m| usable_set.contains(m))
        && start.get("set").and_then(Value::as_str).unwrap_or("")
            == surviving_rule_sets
                .get(member)
                .map(String::as_str)
                .unwrap_or("")
    {
        return Some(member.to_owned());
    }

    // 2. Respect a surviving Recovery member already selected in the failover balancer itself.
    if let Some(bal) = find_balancer(config, fb_tag) {
        if let Some(found) = json_array(&bal["selector"])
            .iter()
            .filter_map(Value::as_str)
            .find_map(|sel| {
                usable_recovery_tags
                    .iter()
                    .find(|t| selector_matches(t, sel))
            })
        {
            return Some(found.clone());
        }
        if let Some(fallback) = bal["fallbackTag"]
            .as_str()
            .filter(|tag| usable_set.contains(tag))
        {
            return Some(fallback.to_owned());
        }
    }

    // 3. Otherwise promote the first compatible prepared Recovery backup when allowed.
    allow_recovery_fallback
        .then(|| usable_recovery_tags.first().cloned())
        .flatten()
}

fn compute_preparation_digest(
    path_outcomes: &[EndpointPreparationOutcome],
    readiness: &PreparationReadiness,
    closed_outbounds: &[String],
    closed_groups: &[u32],
    group_statuses: &[PolicyGroupPreparationStatus],
    manifest: Option<&crate::policy_manifest::PolicyManifest>,
) -> String {
    let prepared_groups: Option<Vec<Value>> = manifest.map(|m| {
        m.groups
            .iter()
            .map(|g| {
                json!({
                    "slot": g.slot,
                    "balancer": g.balancer,
                    "selected": g.selected,
                    "members": g.members.iter().map(|mem| json!({
                        "slot": mem.slot,
                        "tag": mem.tag,
                        "prepared": mem.prepared,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect()
    });
    let canonical = json!({
        "v": 1,
        "pathOutcomes": path_outcomes,
        "readiness": readiness,
        "closedOutbounds": closed_outbounds,
        "closedGroups": closed_groups,
        "groupStatuses": group_statuses,
        "preparedGroups": prepared_groups,
        "requiredRuleSets": manifest.map(|m| &m.required_rule_sets),
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    crate::catalog::sha256_hex(&bytes)
}

// Unresolvable physical hops cannot safely be left to resolve after the tunnel
// captures DNS. Keep their tags as closed routes and remove them from pools.
#[cfg(test)]
pub fn prepare_config(
    config: Value,
    resolved: &BTreeMap<String, String>,
    unavailable: &BTreeSet<String>,
    pin: bool,
    pin_hosts: &BTreeSet<String>,
) -> Result<Value, CompileError> {
    prepare_config_with_failover(config, resolved, unavailable, pin, pin_hosts, None)
}

/// `prepare_config` for a tunnel whose core runs a selector on `failover`'s balancer among its
/// members (libXray's failover.go): that balancer stays with its closed selector when its pool
/// empties, as when a provider's reserve group starts while its first server's name has no
/// address, and its members that have an address count as reached.
#[cfg(test)]
pub fn prepare_config_with_failover(
    config: Value,
    resolved: &BTreeMap<String, String>,
    unavailable: &BTreeSet<String>,
    pin: bool,
    pin_hosts: &BTreeSet<String>,
    failover: Option<(&str, &BTreeSet<String>)>,
) -> Result<Value, CompileError> {
    let report = evaluate_prepare_config_with_reserve(
        config,
        resolved,
        unavailable,
        pin,
        pin_hosts,
        &PrepareOptions::default(),
        failover,
    )?;
    if !report.readiness.default_ready {
        return Err(CompileError::InvalidOutbound);
    }
    Ok(report.config)
}

pub(crate) fn evaluate_prepare_config_with_reserve(
    mut config: Value,
    resolved: &BTreeMap<String, String>,
    unavailable: &BTreeSet<String>,
    pin: bool,
    pin_hosts: &BTreeSet<String>,
    options: &PrepareOptions<'_>,
    preserve_failover_members: Option<(&str, &BTreeSet<String>)>,
) -> Result<PreparedConfigReport, CompileError> {
    if let Some(manifest) = options.policy_manifest {
        validate_context_manifest(&config, manifest, options.raw_config_bytes)?;
    }
    migrate_removed_keys(&mut config)?;
    let ProfileEndpoints { endpoints, .. } = profile_endpoints_internal(
        &config,
        false,
        &EndpointContext {
            policy_manifest: options.policy_manifest,
            failover: options.failover,
            reserve_failover: preserve_failover_members,
            raw_config_bytes: None,
        },
        false,
    )?;
    let ownership = OutboundOwnershipMap::from_config_with_reserve(
        &config,
        options.policy_manifest,
        options.failover,
        preserve_failover_members,
    );
    let original_rule_sets = rule_set_member_map(&config);
    let pre_has_default_client =
        default_graph_has_any_live_client(&config, &ownership, &BTreeSet::new());

    // Per-path precedence: explicit path unavailability > explicit path resolution >
    // host-level unavailability, so two outbounds sharing a hostname resolve/fail independently.
    let endpoint_down = |endpoint: &ProfileEndpoint| {
        let path_unavailable = unavailable.contains(&endpoint.address_path);
        let path_resolved = resolved
            .get(&endpoint.address_path)
            .is_some_and(|raw| raw.parse::<IpAddr>().is_ok());
        let host_unavailable = unavailable.contains(&endpoint.host);
        path_unavailable || (!path_resolved && host_unavailable)
    };
    let mut directly_failed_paths = BTreeSet::new();
    let mut directly_failed_outbounds = BTreeSet::new();
    let mut left_out = Vec::new();
    for endpoint in endpoints.iter().filter(|endpoint| endpoint.physical) {
        if endpoint_down(endpoint) {
            directly_failed_paths.insert(endpoint.address_path.clone());
            let index = outbound_index_from_path(&endpoint.address_path)?;
            // The resolvers of an XDNS outbound are alternatives: it fails when none is left.
            let base = format!("/outbounds/{index}/");
            if endpoint.role.is_some()
                && endpoints.iter().any(|other| {
                    other.role.is_some()
                        && other.address_path.starts_with(&base)
                        && !endpoint_down(other)
                })
            {
                left_out.push(endpoint.address_path.as_str());
                continue;
            }
            let tag = config["outbounds"][index]["tag"]
                .as_str()
                .ok_or(CompileError::InvalidOutbound)?
                .to_owned();
            directly_failed_outbounds.insert(tag);
        }
    }
    // The last first, so that the paths of the ones before it stay good. A resolver object left
    // with no address goes with its last one.
    for path in left_out.into_iter().rev() {
        let mut take = |path: &str| {
            let (list, at) = path.rsplit_once('/')?;
            let list = config.pointer_mut(list)?.as_array_mut()?;
            let at = at.parse::<usize>().ok().filter(|at| *at < list.len())?;
            list.remove(at);
            Some(list.is_empty())
        };
        if take(path).ok_or(CompileError::InvalidOutbound)? {
            let resolver = path.rsplit_once("/addrs/").map(|(resolver, _)| resolver);
            resolver
                .and_then(&mut take)
                .ok_or(CompileError::InvalidOutbound)?;
        }
    }

    let mut failed = directly_failed_outbounds;
    let mut dependency_failed = BTreeSet::new();
    let outbounds = config["outbounds"]
        .as_array_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    loop {
        let old_count = failed.len();
        for outbound in outbounds.iter() {
            if outbound_dependencies_all(outbound)
                .iter()
                .any(|tag| failed.contains(*tag))
            {
                let tag = outbound["tag"]
                    .as_str()
                    .ok_or(CompileError::InvalidOutbound)?
                    .to_owned();
                if failed.insert(tag.clone()) {
                    dependency_failed.insert(tag);
                }
            }
        }
        if failed.len() == old_count {
            break;
        }
    }
    for outbound in outbounds.iter_mut() {
        if outbound["tag"]
            .as_str()
            .is_some_and(|tag| failed.contains(tag))
        {
            *outbound = json!({"tag": outbound["tag"], "protocol": "blackhole", "settings": {}});
        }
    }

    if !failed.is_empty() {
        if let Some((_, members)) = preserve_failover_members {
            // The core restores a missing group member in place. Its routing and DNS
            // must already be installed when its outbound comes back.
            let rule_set_failed: BTreeSet<String> = failed
                .iter()
                .filter(|tag| !members.contains(*tag))
                .cloned()
                .collect();
            if !rule_set_failed.is_empty() {
                cleanup_failed_rule_sets(
                    &mut config,
                    &rule_set_failed,
                    &ownership.managed_policy_balancers,
                );
            }
        } else {
            cleanup_failed_rule_sets(&mut config, &failed, &ownership.managed_policy_balancers);
        }
    }

    let surviving_rule_sets = rule_set_member_map(&config);
    let explicit_direct_fallback = has_explicit_direct_catchall(&config, &failed);
    let requires_default_proxy = options
        .policy_manifest
        .map(|manifest| manifest.requires_default_proxy)
        .unwrap_or(pre_has_default_client && !explicit_direct_fallback);
    let primary_usable =
        default_graph_has_live_client(&config, &ownership, &failed, requires_default_proxy);
    let usable_recovery_tags = collect_usable_recovery_tags(
        &config,
        &ownership,
        &original_rule_sets,
        &surviving_rule_sets,
        &failed,
        requires_default_proxy,
    );
    let recovery_required = requires_default_proxy && !primary_usable;
    let reserve_balancer_matches = preserve_failover_members
        .is_some_and(|(tag, _)| ownership.failover_balancer_tag.as_deref() == Some(tag));
    let reserve_balancer_ready =
        reserve_balancer_matches && recovery_required && !usable_recovery_tags.is_empty();
    let selected_recovery_tag = if recovery_required && !reserve_balancer_matches {
        select_recovery_replacement(
            &config,
            &ownership,
            &usable_recovery_tags,
            &surviving_rule_sets,
            options.allow_recovery_fallback,
        )
    } else {
        None
    };
    if let (Some(chosen), Some(fb_tag)) = (
        selected_recovery_tag.as_ref(),
        ownership.failover_balancer_tag.as_ref(),
    ) && let Some(set_name) = surviving_rule_sets.get(chosen)
        && let Some(section) = config
            .get_mut(crate::rule_sets::RULE_SETS_KEY)
            .and_then(Value::as_object_mut)
    {
        section.insert(
            "start".to_owned(),
            json!({"balancer": fb_tag, "member": chosen, "set": set_name}),
        );
    }
    let default_ready = !requires_default_proxy
        || primary_usable
        || selected_recovery_tag.is_some()
        || reserve_balancer_ready;

    if !failed.is_empty() {
        let mut empty_pools = BTreeMap::new();
        if let Some(balancers) = config["routing"]
            .get_mut("balancers")
            .and_then(Value::as_array_mut)
        {
            for balancer in balancers.iter_mut() {
                let balancer_tag = balancer["tag"].as_str().unwrap_or("").to_owned();
                // Managed policy balancers keep their exact fail-closed blackhole selector
                // `["elarni-exact:<blockTag>"]` and are never pruned or rewritten here.
                if ownership.managed_policy_balancers.contains(&balancer_tag) {
                    continue;
                }
                // The selector picks the failover balancer's server itself.
                let reserve_selected =
                    preserve_failover_members.is_some_and(|(tag, _)| balancer_tag == tag);
                let selectors = balancer
                    .get_mut("selector")
                    .and_then(Value::as_array_mut)
                    .ok_or(CompileError::InvalidRoute)?;
                let closed = selectors.clone();
                let removed = selectors
                    .iter()
                    .filter_map(Value::as_str)
                    .find_map(|selector| failed.iter().find(|tag| selector_matches(tag, selector)))
                    .cloned();
                selectors.retain(|selector| {
                    !selector.as_str().is_some_and(|selector| {
                        failed.iter().any(|tag| selector_matches(tag, selector))
                    })
                });
                if selectors.is_empty() && reserve_selected {
                    // Xray refuses a balancer without a selector: it keeps the closed one, and
                    // the selector moves to a member that has an address.
                    *selectors = closed;
                } else if selectors.is_empty() {
                    if ownership.failover_balancer_tag.as_deref() == Some(balancer_tag.as_str())
                        && let Some(ref chosen) = selected_recovery_tag
                    {
                        selectors.push(json!(format!(
                            "{}{chosen}",
                            crate::policy_manifest::EXACT_SELECTOR_PREFIX
                        )));
                        continue;
                    }
                    // A surviving explicit fallback still serves an empty pool.
                    let fallback = balancer["fallbackTag"]
                        .as_str()
                        .filter(|tag| !tag.is_empty() && !failed.contains(*tag))
                        .map(str::to_owned);
                    let target = fallback.or(removed).ok_or(CompileError::InvalidRoute)?;
                    empty_pools.insert(
                        balancer["tag"]
                            .as_str()
                            .ok_or(CompileError::InvalidRoute)?
                            .to_owned(),
                        target,
                    );
                }
            }
            balancers.retain(|balancer| {
                !balancer["tag"]
                    .as_str()
                    .is_some_and(|tag| empty_pools.contains_key(tag))
            });
        }
        if let Some(rules) = config["routing"]
            .get_mut("rules")
            .and_then(Value::as_array_mut)
        {
            for rule in rules {
                if let Some(target) = rule["balancerTag"]
                    .as_str()
                    .and_then(|tag| empty_pools.get(tag))
                    .cloned()
                {
                    let obj = rule.as_object_mut().ok_or(CompileError::InvalidRoute)?;
                    obj.remove("balancerTag");
                    // Preserve an already-effective non-empty `outboundTag` (Xray prioritizes
                    // `outboundTag` over `balancerTag` in `parseFieldRule`).
                    if nonempty_tag(obj.get("outboundTag")).is_none() {
                        obj.insert("outboundTag".into(), json!(target));
                    }
                }
            }
        }
        for section in ["observatory", "burstObservatory"] {
            // `config[section]` would add an absent section as null.
            if let Some(selectors) = config
                .get_mut(section)
                .and_then(|section| section.get_mut("subjectSelector"))
                .and_then(Value::as_array_mut)
            {
                selectors.retain(|selector| {
                    !selector.as_str().is_some_and(|selector| {
                        failed.iter().any(|tag| selector_matches(tag, selector))
                    })
                });
            }
        }
    }

    let best_effort_pin = !default_ready;
    let (mut config, pinned_map) = if pin {
        pin_selected_config_tracking(config, resolved, None, best_effort_pin)?
    } else {
        let static_hosts: BTreeSet<String> = endpoints
            .iter()
            .filter(|endpoint| !endpoint.addresses.is_empty())
            .map(|endpoint| endpoint.address_path.clone())
            .chain(pin_hosts.iter().cloned())
            .collect();
        pin_selected_config_tracking(config, resolved, Some(&static_hosts), best_effort_pin)?
    };
    // Internal per-outbound host and strategy maps were read with the endpoints; the core never sees them.
    if let Some(root) = config.as_object_mut() {
        root.remove(FAILOVER_HOSTS_KEY);
        root.remove(POLICY_HOSTS_KEY);
        root.remove(POLICY_STRATEGIES_KEY);
    }

    let path_outcomes: Vec<EndpointPreparationOutcome> = endpoints
        .iter()
        .map(|ep| {
            let (status, reason, resolved_address, pinned) =
                if directly_failed_paths.contains(&ep.address_path) {
                    (
                        EndpointPreparationStatus::Failed,
                        Some("unavailable".to_owned()),
                        None,
                        false,
                    )
                } else if !ep.outbound_tag.is_empty() && failed.contains(&ep.outbound_tag) {
                    let why = if dependency_failed.contains(&ep.outbound_tag) {
                        "dependencyUnavailable"
                    } else {
                        "siblingEndpointUnavailable"
                    };
                    (
                        EndpointPreparationStatus::ClosedByDependency,
                        Some(why.to_owned()),
                        None,
                        false,
                    )
                } else if !ep.physical {
                    (
                        EndpointPreparationStatus::Skipped,
                        Some("nonPhysical".to_owned()),
                        None,
                        false,
                    )
                } else {
                    let pinned_ip = pinned_map.get(&ep.address_path).cloned();
                    let is_pinned = pinned_ip.is_some();
                    let resolved_ip = pinned_ip.or_else(|| resolve_endpoint_ip(ep, resolved));
                    (
                        EndpointPreparationStatus::Prepared,
                        None,
                        resolved_ip,
                        is_pinned,
                    )
                };
            EndpointPreparationOutcome {
                address_path: ep.address_path.clone(),
                outbound_tag: ep.outbound_tag.clone(),
                host: ep.host.clone(),
                port: ep.port,
                physical: ep.physical,
                owner_kind: ep.owner_kind,
                group_slots: ep.group_slots.clone(),
                member_slots: ep.member_slots.clone(),
                status,
                reason,
                resolved_address,
                pinned,
                domain_strategy: ep.domain_strategy.clone(),
                static_addresses: ep.addresses.clone(),
            }
        })
        .collect();

    let config_bytes = serde_json::to_vec(&config).map_err(|_| CompileError::InvalidOutbound)?;
    let (policy_manifest, group_statuses, closed_groups) = match options.policy_manifest {
        Some(manifest) => {
            let (reprepared, statuses, closed) = manifest
                .reprepare_against_config(&config, &config_bytes, &failed)
                .map_err(|_| CompileError::InvalidPolicy("policyManifest"))?;
            (Some(reprepared), statuses, closed)
        }
        None => (None, Vec::new(), Vec::new()),
    };
    let total_policy_groups = group_statuses.len();
    let prepared_policy_groups = group_statuses.iter().filter(|g| !g.closed).count();
    let readiness = PreparationReadiness {
        requires_default_proxy,
        default_ready,
        primary_usable,
        recovery_required,
        usable_recovery_tags,
        selected_recovery_tag,
        explicit_direct_fallback,
        prepared_policy_groups,
        total_policy_groups,
    };
    let closed_outbounds: Vec<String> = failed.into_iter().collect();
    let preparation_digest = compute_preparation_digest(
        &path_outcomes,
        &readiness,
        &closed_outbounds,
        &closed_groups,
        &group_statuses,
        policy_manifest.as_ref(),
    );

    Ok(PreparedConfigReport {
        config,
        config_bytes,
        policy_manifest,
        path_outcomes,
        readiness,
        closed_outbounds,
        closed_groups,
        group_statuses,
        preparation_digest,
    })
}

fn append_endpoint(
    result: &mut Vec<ProfileEndpoint>,
    server: &Value,
    path: String,
    stream_path: Option<String>,
    physical: bool,
) -> Result<(), CompileError> {
    let host = server["address"]
        .as_str()
        .filter(|host| {
            !host.is_empty() && host.len() <= 253 && !host.chars().any(char::is_whitespace)
        })
        .map(crate::compiler::server_host)
        .ok_or(CompileError::InvalidOutbound)?
        .to_owned();
    let port = server["port"]
        .as_u64()
        .filter(|port| (1..=65535).contains(port))
        .ok_or(CompileError::InvalidOutbound)? as u16;
    result.push(ProfileEndpoint {
        host,
        port,
        address_path: format!("{path}/address"),
        stream_path,
        endpoint_string: false,
        physical,
        supports_tcp_probe: false,
        addresses: Vec::new(),
        domain_strategy: String::new(),
        role: None,
        outbound_tag: String::new(),
        owner_kind: EndpointOwnerKind::DefaultPrimary,
        group_slots: Vec::new(),
        member_slots: Vec::new(),
        optional: false,
        dns_section: None,
    });
    Ok(())
}

pub(crate) fn download_settings<'a>(stream: &'a Value, path: &str) -> Option<(&'a Value, String)> {
    let network = stream
        .get("method")
        .filter(|value| !value.is_null())
        .or_else(|| stream.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("raw");
    if !matches!(network.to_ascii_lowercase().as_str(), "xhttp" | "splithttp") {
        return None;
    }
    let key = if stream.get("xhttpSettings").is_some_and(Value::is_object) {
        "xhttpSettings"
    } else {
        "splithttpSettings"
    };
    let (settings, suffix) =
        if let Some(extra) = stream[key].get("extra").filter(|value| !value.is_null()) {
            (extra, "/extra")
        } else {
            (&stream[key], "")
        };
    settings
        .get("downloadSettings")
        .filter(|value| !value.is_null())
        .map(|value| (value, format!("{path}/{key}{suffix}/downloadSettings")))
}

fn fold_key(key: &str) -> String {
    crate::policy_manifest::fold_key(key)
}

fn external_geodata(text: &str) -> bool {
    let text = text.trim_start_matches('!');
    if let Some(rest) = text.strip_prefix("ext:") {
        return !rest.starts_with("geosite.dat:") && !rest.starts_with("geoip.dat:");
    }
    for (prefix, bundled) in [
        ("ext-site:", "geosite.dat:"),
        ("ext-domain:", "geosite.dat:"),
        ("ext-ip:", "geoip.dat:"),
    ] {
        if let Some(rest) = text.strip_prefix(prefix)
            && !rest.starts_with(bundled)
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ProviderPolicyLists {
    pub(crate) safe_tcp_final_masks: BTreeSet<String>,
    pub(crate) safe_udp_final_masks: BTreeSet<String>,
    pub(crate) allowed_client_transports: BTreeSet<String>,
    pub(crate) client_proxy_protocols: BTreeSet<String>,
    pub(crate) env_fields: BTreeSet<String>,
}

pub(crate) fn provider_policy_lists() -> &'static ProviderPolicyLists {
    static LISTS: OnceLock<ProviderPolicyLists> = OnceLock::new();
    LISTS.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../Vendor/libXray/share/provider_policy_lists.json"
        ))
        .expect("embedded provider_policy_lists.json must be valid")
    })
}

pub(crate) fn is_env_field(folded: &str) -> bool {
    provider_policy_lists().env_fields.contains(folded)
}

pub(crate) fn is_allowed_client_transport(network: &str) -> bool {
    provider_policy_lists()
        .allowed_client_transports
        .contains(&network.to_ascii_lowercase())
}

pub(crate) fn validate_static_ech_config_list(text: &str) -> Result<(), CompileError> {
    if text.is_empty() {
        return Ok(());
    }
    if text.len() > 88 * 1024
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(CompileError::InvalidOutbound);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| CompileError::InvalidOutbound)?;
    if decoded.len() < 6 || decoded.len() > 65_537 {
        return Err(CompileError::InvalidOutbound);
    }
    let list_len = usize::from(u16::from_be_bytes([decoded[0], decoded[1]]));
    if list_len < 4 || list_len != decoded.len() - 2 {
        return Err(CompileError::InvalidOutbound);
    }
    let mut offset = 2;
    let mut entries = 0usize;
    while offset < decoded.len() {
        if offset + 4 > decoded.len() {
            return Err(CompileError::InvalidOutbound);
        }
        let version = u16::from_be_bytes([decoded[offset], decoded[offset + 1]]);
        let entry_len = usize::from(u16::from_be_bytes([
            decoded[offset + 2],
            decoded[offset + 3],
        ]));
        offset += 4;
        if version == 0 || entry_len == 0 || offset + entry_len > decoded.len() {
            return Err(CompileError::InvalidOutbound);
        }
        if version == 0xfe0d {
            validate_ech_config_contents_v13(&decoded[offset..offset + entry_len])?;
        }
        offset += entry_len;
        entries += 1;
    }
    if entries == 0 {
        return Err(CompileError::InvalidOutbound);
    }
    Ok(())
}

fn validate_ech_config_contents_v13(contents: &[u8]) -> Result<(), CompileError> {
    // config_id(1) + kem_id(2) + pk_len(2)
    if contents.len() < 5 {
        return Err(CompileError::InvalidOutbound);
    }
    let mut off = 3;
    let pk_len = usize::from(u16::from_be_bytes([contents[off], contents[off + 1]]));
    off += 2;
    if pk_len == 0 || off + pk_len + 2 > contents.len() {
        return Err(CompileError::InvalidOutbound);
    }
    off += pk_len;
    let cs_len = usize::from(u16::from_be_bytes([contents[off], contents[off + 1]]));
    off += 2;
    if cs_len < 4 || !cs_len.is_multiple_of(4) || off + cs_len + 2 > contents.len() {
        return Err(CompileError::InvalidOutbound);
    }
    off += cs_len;
    // maximum_name_length(1) + public_name_len(1)
    off += 1;
    let name_len = usize::from(contents[off]);
    off += 1;
    if name_len == 0 || off + name_len + 2 > contents.len() {
        return Err(CompileError::InvalidOutbound);
    }
    off += name_len;
    let ext_len = usize::from(u16::from_be_bytes([contents[off], contents[off + 1]]));
    off += 2;
    if off + ext_len != contents.len() {
        return Err(CompileError::InvalidOutbound);
    }
    Ok(())
}

fn validate_finalmask(mask: &serde_json::Map<String, Value>) -> Result<(), CompileError> {
    for (key, value) in mask {
        match fold_key(key).as_str() {
            "tcp" => {
                if value.is_null() {
                    continue;
                }
                let items = value.as_array().ok_or(CompileError::InvalidOutbound)?;
                for item in items {
                    let obj = item.as_object().ok_or(CompileError::InvalidOutbound)?;
                    let kind = obj
                        .iter()
                        .find(|(k, _)| fold_key(k) == "type")
                        .and_then(|(_, v)| v.as_str())
                        .ok_or(CompileError::InvalidOutbound)?;
                    if !provider_policy_lists()
                        .safe_tcp_final_masks
                        .contains(&kind.to_ascii_lowercase())
                    {
                        return Err(CompileError::InvalidOutbound);
                    }
                }
            }
            "udp" => {
                if value.is_null() {
                    continue;
                }
                let items = value.as_array().ok_or(CompileError::InvalidOutbound)?;
                for item in items {
                    let obj = item.as_object().ok_or(CompileError::InvalidOutbound)?;
                    let kind = obj
                        .iter()
                        .find(|(k, _)| fold_key(k) == "type")
                        .and_then(|(_, v)| v.as_str())
                        .ok_or(CompileError::InvalidOutbound)?;
                    let lower = kind.to_ascii_lowercase();
                    if !provider_policy_lists()
                        .safe_udp_final_masks
                        .contains(&lower)
                    {
                        return Err(CompileError::InvalidOutbound);
                    }
                    if lower == "noise"
                        && let Some(settings) = obj
                            .iter()
                            .find(|(k, _)| fold_key(k) == "settings")
                            .and_then(|(_, v)| v.as_object())
                        && settings.iter().any(|(k, v)| {
                            fold_key(k) == "script"
                                && !v.is_null()
                                && *v != Value::String(String::new())
                        })
                    {
                        return Err(CompileError::InvalidOutbound);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn validate_provider_policy(value: &Value) -> Result<(), CompileError> {
    validate_provider_policy_in(value, "", false)
}

pub(crate) fn validate_provider_policy_profile(profile: &Value) -> Result<(), CompileError> {
    let Some(root) = profile.as_object() else {
        return Err(CompileError::InvalidOutbound);
    };
    for (key, value) in root {
        // Provider inbounds are discarded and replaced with Elarni's own listeners.
        if key == "inbounds" || key == "remarks" || key == "name" {
            continue;
        }
        if external_geodata(key) {
            return Err(CompileError::InvalidOutbound);
        }
        let folded = fold_key(key);
        if is_forged_capability_key(&folded) {
            return Err(CompileError::InvalidOutbound);
        }
        if folded == "elarnigroups" && key != "elarniGroups" {
            return Err(CompileError::InvalidOutbound);
        }
        validate_provider_policy_in(value, &folded, false)?;
    }
    Ok(())
}

/// The provider policy as Go's `validateClientPolicy` holds the rest of a closed XDNS candidate
/// (`xdns_policy.rs`): the top-level keys get the same checks as nested ones, with only provider
/// inbounds and remarks skipped, and a Lua script, a routing webhook and an observatory section
/// below the top level are refused where Go refuses them. Import and compile keep
/// `validate_provider_policy_profile`, which this checks no less than.
pub(crate) fn validate_closed_provider_profile(profile: &Value) -> Result<(), CompileError> {
    let mut root = profile
        .as_object()
        .ok_or(CompileError::InvalidOutbound)?
        .clone();
    root.remove("inbounds");
    root.remove("remarks");
    validate_provider_policy_in(&Value::Object(root), "", true)
}

/// `closed` adds Go's rules for a closed XDNS candidate (`validate_closed_provider_profile`).
fn validate_provider_policy_in(
    value: &Value,
    field: &str,
    closed: bool,
) -> Result<(), CompileError> {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if external_geodata(key) {
                    return Err(CompileError::InvalidOutbound);
                }
                let folded = fold_key(key);
                if field == "headers" {
                    // HTTP headers are arbitrary key-value pairs (e.g. "Interface", "Address").
                    continue;
                }
                if is_forged_capability_key(&folded) || folded == "elarnigroups" {
                    return Err(CompileError::InvalidOutbound);
                }
                let text = child.as_str().unwrap_or("");
                match folded.as_str() {
                    "masterkeylog" | "certificatefile" | "keyfile" => {
                        if !child.is_null() && child.as_str() != Some("") {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "customsockopt" => {
                        if field == "sockopt"
                            && !child.is_null()
                            && !child.as_array().is_some_and(Vec::is_empty)
                        {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "usesystemhosts" => {
                        if !child.is_null() && *child != Value::Bool(false) {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "interface" => {
                        if field == "sockopt" && !child.is_null() && child.as_str() != Some("") {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "tproxy" => {
                        if field == "sockopt"
                            && !child.is_null()
                            && !matches!(child.as_str(), Some("" | "off"))
                        {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "nokerneltun" => {
                        if !child.is_null() && *child != Value::Bool(true) {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "xdrivesettings" => {
                        if !child.is_null() {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "echconfiglist" => {
                        if !child.is_null() {
                            let s = child.as_str().ok_or(CompileError::InvalidOutbound)?;
                            validate_static_ech_config_list(s)?;
                        }
                    }
                    "network" | "method" => {
                        if text.eq_ignore_ascii_case("unix") || text.eq_ignore_ascii_case("xdrive")
                        {
                            return Err(CompileError::InvalidOutbound);
                        }
                        if matches!(field, "streamsettings" | "downloadsettings")
                            && !child.is_null()
                        {
                            let s = child.as_str().ok_or(CompileError::InvalidOutbound)?;
                            if !is_allowed_client_transport(s) {
                                return Err(CompileError::InvalidOutbound);
                            }
                        }
                    }
                    "address" | "endpoint" => {
                        if text.starts_with('/')
                            || text.starts_with('\\')
                            || text.starts_with('@')
                            || text.to_ascii_lowercase().starts_with("unix:")
                        {
                            return Err(CompileError::InvalidOutbound);
                        }
                    }
                    "finalmask" if !child.is_null() => {
                        let mask = child.as_object().ok_or(CompileError::InvalidOutbound)?;
                        validate_finalmask(mask)?;
                    }
                    "script" if closed && !child.is_null() && child.as_str() != Some("") => {
                        return Err(CompileError::InvalidOutbound);
                    }
                    "webhook" if closed && !child.is_null() => {
                        return Err(CompileError::InvalidOutbound);
                    }
                    // Go checks a section in each object its policy reads with no field.
                    "observatory" | "burstobservatory"
                        if closed && field.is_empty() && !child.is_null() =>
                    {
                        let outbounds = object
                            .iter()
                            .find(|(key, _)| fold_key(key) == "outbounds")
                            .and_then(|(_, value)| value.as_array());
                        validate_observatory_as_go(child, folded == "burstobservatory", outbounds)?;
                    }
                    _ => {}
                }
                let next_field = match folded.as_str() {
                    "streamsettings" | "downloadsettings" | "headers" => folded.as_str(),
                    "sockopt" | "echsockopt" => "sockopt",
                    _ if field == "hosts" => "hosts",
                    _ if is_env_field(&folded) => folded.as_str(),
                    _ => "",
                };
                // Go's policy skips exact `remarks` and folded `inbounds` in any object it reads
                // with no field; the closed checks skip them too, the generic ones still apply.
                let closed =
                    closed && !(field.is_empty() && (key == "remarks" || folded == "inbounds"));
                validate_provider_policy_in(child, next_field, closed)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                validate_provider_policy_in(item, field, closed)?;
            }
        }
        Value::String(text) => {
            if external_geodata(text) {
                return Err(CompileError::InvalidOutbound);
            }
            if is_env_field(field) && text.split(',').any(|part| part.trim().starts_with("env:")) {
                return Err(CompileError::InvalidOutbound);
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_this_network = a == 0; // 0.0.0.0/8 (RFC 1122)
            let is_cgnat = a == 100 && (64..=127).contains(&b); // 100.64.0.0/10 (RFC 6598)
            let is_reserved_or_multicast = a >= 224;
            is_this_network
                || is_cgnat
                || is_reserved_or_multicast
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            let segments = v6.segments();
            let is_ula = (segments[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

pub(crate) fn validate_public_observatory_url(raw: &str) -> Result<(), CompileError> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CompileError::InvalidRoute);
    }
    let parsed = url::Url::parse(raw).map_err(|_| CompileError::InvalidRoute)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(CompileError::InvalidRoute);
    }
    let host = parsed
        .host_str()
        .map(|h| {
            h.trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|h| !h.is_empty())
        .ok_or(CompileError::InvalidRoute)?;
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(CompileError::InvalidRoute);
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_non_public_ip(ip)
    {
        return Err(CompileError::InvalidRoute);
    }
    Ok(())
}

fn parse_go_duration_ns(input: &str) -> Option<i64> {
    let mut rest = input.strip_prefix('+').unwrap_or(input);
    if rest.is_empty() || rest.starts_with('-') {
        return None;
    }
    if rest == "0" {
        return Some(0);
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let mut int_part: i128 = 0;
        let mut has_int = false;
        while let Some(b) = rest.as_bytes().first().filter(|b| b.is_ascii_digit()) {
            has_int = true;
            int_part = int_part
                .checked_mul(10)?
                .checked_add(i128::from(b - b'0'))?;
            rest = &rest[1..];
        }
        let mut frac_part: i128 = 0;
        let mut frac_scale: i128 = 1;
        let mut has_frac = false;
        if let Some(after_dot) = rest.strip_prefix('.') {
            rest = after_dot;
            while let Some(b) = rest.as_bytes().first().filter(|b| b.is_ascii_digit()) {
                has_frac = true;
                if frac_scale < 1_000_000_000_000_000_000 {
                    frac_part = frac_part * 10 + i128::from(b - b'0');
                    frac_scale *= 10;
                }
                rest = &rest[1..];
            }
        }
        if !has_int && !has_frac {
            return None;
        }
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let mult: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return None,
        };
        let whole_ns = int_part.checked_mul(mult)?;
        let frac_ns = frac_part.checked_mul(mult)? / frac_scale;
        total = total.checked_add(whole_ns)?.checked_add(frac_ns)?;
        if total > i128::from(i64::MAX) {
            return None;
        }
    }
    i64::try_from(total).ok()
}

/// The client outbounds an observatory's [selectors] pick from [outbounds] (a tag, and whether it
/// is a client's), or none when a selector other than the empty one picks something else.
fn observed_clients<'t>(
    selectors: &[&str],
    outbounds: impl Iterator<Item = (&'t str, bool)>,
) -> Option<BTreeSet<&'t str>> {
    let (mut clients, mut others) = (BTreeSet::new(), BTreeSet::new());
    for (tag, client) in outbounds {
        if client { &mut clients } else { &mut others }.insert(tag);
    }
    let named = selectors.iter().copied().filter(|s| !s.is_empty());
    selected_tags(|from| others.range::<str, _>(from).copied(), named)
        .is_empty()
        .then(|| {
            selected_tags(
                |from| clients.range::<str, _>(from).copied(),
                selectors.iter().copied(),
            )
        })
}

pub(crate) fn validate_and_rewrite_observatory(
    owned: &mut Value,
    tags: &BTreeSet<String>,
) -> Result<(), CompileError> {
    const MIN_INTERVAL_NS: i64 = 10 * 1_000_000_000;
    const MAX_INTERVAL_NS: i64 = 24 * 3600 * 1_000_000_000;
    const MIN_TIMEOUT_NS: i64 = 1_000_000;
    const MAX_TIMEOUT_NS: i64 = 60 * 1_000_000_000;

    let mut protocol_by_tag: BTreeMap<String, String> = BTreeMap::new();
    for outbound in owned["outbounds"].as_array().into_iter().flatten() {
        if let (Some(tag), Some(protocol)) =
            (outbound["tag"].as_str(), outbound["protocol"].as_str())
            && tags.contains(tag)
        {
            protocol_by_tag.insert(tag.to_owned(), protocol.to_owned());
        }
    }

    for section in ["observatory", "burstObservatory"] {
        if owned.get(section).is_none_or(Value::is_null) {
            continue;
        }
        let obj = owned[section]
            .as_object_mut()
            .ok_or(CompileError::InvalidRoute)?;
        if section == "observatory" {
            if let Some(url) = obj.get("probeURL").filter(|v| !v.is_null()) {
                let text = url.as_str().ok_or(CompileError::InvalidRoute)?;
                validate_public_observatory_url(text)?;
            }
            if let Some(interval) = obj.get("probeInterval").filter(|v| !v.is_null()) {
                let text = interval.as_str().ok_or(CompileError::InvalidRoute)?;
                if !text.is_empty() {
                    let ns = parse_go_duration_ns(text).ok_or(CompileError::InvalidRoute)?;
                    if ns != 0 && !(MIN_INTERVAL_NS..=MAX_INTERVAL_NS).contains(&ns) {
                        return Err(CompileError::InvalidRoute);
                    }
                }
            }
        } else if let Some(ping) = obj.get("pingConfig").filter(|v| !v.is_null()) {
            let ping = ping.as_object().ok_or(CompileError::InvalidRoute)?;
            if ping
                .get("connectivity")
                .is_some_and(|v| !v.is_null() && *v != Value::String(String::new()))
            {
                return Err(CompileError::InvalidRoute);
            }
            if let Some(method) = ping.get("httpMethod").filter(|v| !v.is_null()) {
                let text = method.as_str().ok_or(CompileError::InvalidRoute)?.trim();
                if !matches!(text, "" | "HEAD" | "GET") {
                    return Err(CompileError::InvalidRoute);
                }
            }
            if let Some(dest) = ping.get("destination").filter(|v| !v.is_null()) {
                let text = dest.as_str().ok_or(CompileError::InvalidRoute)?.trim();
                validate_public_observatory_url(text)?;
            }
            let interval_ns = match ping.get("interval").filter(|v| !v.is_null()) {
                None => 60 * 1_000_000_000_i64,
                Some(val) => {
                    let text = val.as_str().ok_or(CompileError::InvalidRoute)?;
                    if text.is_empty() {
                        60 * 1_000_000_000_i64
                    } else {
                        let ns = parse_go_duration_ns(text).ok_or(CompileError::InvalidRoute)?;
                        if ns == 0 {
                            60 * 1_000_000_000_i64
                        } else if !(MIN_INTERVAL_NS..=MAX_INTERVAL_NS).contains(&ns) {
                            return Err(CompileError::InvalidRoute);
                        } else {
                            ns
                        }
                    }
                }
            };
            if let Some(timeout) = ping.get("timeout").filter(|v| !v.is_null()) {
                let text = timeout.as_str().ok_or(CompileError::InvalidRoute)?;
                if !text.is_empty() {
                    let ns = parse_go_duration_ns(text).ok_or(CompileError::InvalidRoute)?;
                    if ns != 0 && !(MIN_TIMEOUT_NS..=MAX_TIMEOUT_NS).contains(&ns) {
                        return Err(CompileError::InvalidRoute);
                    }
                }
            }
            let sampling = match ping.get("sampling").filter(|v| !v.is_null()) {
                None => 10_i64,
                Some(val) => {
                    let n = val.as_i64().ok_or(CompileError::InvalidRoute)?;
                    if !(0..=256).contains(&n) {
                        return Err(CompileError::InvalidRoute);
                    }
                    if n == 0 { 10 } else { n }
                }
            };
            if interval_ns > i64::MAX / 2 / sampling {
                return Err(CompileError::InvalidRoute);
            }
        }
        if let Some(selectors) = obj.get("subjectSelector").filter(|v| !v.is_null()) {
            let selectors = selectors
                .as_array()
                .ok_or(CompileError::InvalidRoute)?
                .iter()
                .map(|selector| selector.as_str().ok_or(CompileError::InvalidRoute))
                .collect::<Result<Vec<_>, _>>()?;
            let matched = observed_clients(
                &selectors,
                protocol_by_tag
                    .iter()
                    .map(|(tag, protocol)| (tag.as_str(), is_client_protocol(protocol))),
            )
            .ok_or(CompileError::InvalidRoute)?;
            if !selectors.is_empty() && matched.is_empty() {
                return Err(CompileError::InvalidRoute);
            }
            obj.insert(
                "subjectSelector".into(),
                json!(
                    matched
                        .into_iter()
                        .map(|tag| format!("elarni-exact:{tag}"))
                        .collect::<Vec<_>>()
                ),
            );
        }
    }
    Ok(())
}

/// Go's `validateObservatorySection` without the strict wildcard, for a section below the top
/// level of a closed XDNS candidate: keys in any case, a null as absent, and `outbounds` those of
/// the object holding the section. With the interval at most 24 h and at most 256 samples, Go's
/// overflow check cannot fail.
fn validate_observatory_as_go(
    section: &Value,
    burst: bool,
    outbounds: Option<&Vec<Value>>,
) -> Result<(), CompileError> {
    const SECOND: i64 = 1_000_000_000;
    const INVALID: CompileError = CompileError::InvalidOutbound;
    fn get<'a>(object: &'a serde_json::Map<String, Value>, want: &str) -> Option<&'a Value> {
        let found = object.iter().find(|(key, _)| fold_key(key) == want);
        found
            .map(|(_, value)| value)
            .filter(|value| !value.is_null())
    }
    fn text<'a>(object: &'a serde_json::Map<String, Value>, want: &str) -> &'a str {
        get(object, want).and_then(Value::as_str).unwrap_or("")
    }
    // Go's parseObservatoryDuration: absent, empty and zero are allowed.
    fn duration(value: Option<&Value>, low: i64, high: i64) -> Result<(), CompileError> {
        let text = value.map_or(Some(""), Value::as_str).ok_or(INVALID)?;
        match text {
            "" => Ok(()),
            text => match parse_go_duration_ns(text).ok_or(INVALID)? {
                0 => Ok(()),
                ns if (low..=high).contains(&ns) => Ok(()),
                _ => Err(INVALID),
            },
        }
    }
    fn probe_url(raw: &str) -> Result<(), CompileError> {
        if raw.is_empty() {
            return Ok(());
        }
        if !crate::client_input::has_http_host_without_user(raw) {
            return Err(INVALID);
        }
        validate_public_observatory_url(raw)?;
        // Go strips every trailing dot before it reads a numeric host; url::Url drops only one,
        // so `127.1..` stays a name there. Read the stripped name as Go's parseWHATWGIPv4Host.
        let parsed = url::Url::parse(raw).map_err(|_| INVALID)?;
        let Some(url::Host::Domain(name)) = parsed.host() else {
            return Ok(());
        };
        match url::Host::parse(name.trim_end_matches('.')) {
            Ok(url::Host::Ipv4(ip)) if is_non_public_ip(IpAddr::V4(ip)) => Err(INVALID),
            Err(url::ParseError::InvalidIpv4Address) => Err(INVALID),
            _ => Ok(()),
        }
    }
    let section = section.as_object().ok_or(INVALID)?;
    if !burst {
        if let Some(url) = get(section, "probeurl") {
            probe_url(url.as_str().ok_or(INVALID)?)?;
        }
        duration(
            get(section, "probeinterval"),
            10 * SECOND,
            24 * 3600 * SECOND,
        )?;
    } else if let Some(ping) = get(section, "pingconfig") {
        let ping = ping.as_object().ok_or(INVALID)?;
        if get(ping, "connectivity").is_some_and(|value| value.as_str() != Some("")) {
            return Err(INVALID);
        }
        if let Some(method) = get(ping, "httpmethod")
            && !matches!(method.as_str().ok_or(INVALID)?.trim(), "" | "HEAD" | "GET")
        {
            return Err(INVALID);
        }
        if let Some(destination) = get(ping, "destination") {
            probe_url(destination.as_str().ok_or(INVALID)?.trim())?;
        }
        duration(get(ping, "interval"), 10 * SECOND, 24 * 3600 * SECOND)?;
        duration(get(ping, "timeout"), SECOND / 1000, 60 * SECOND)?;
        // Go reads the number as a float64.
        if let Some(sampling) = get(ping, "sampling") {
            let samples = sampling.as_f64().ok_or(INVALID)?;
            if samples.fract() != 0.0 || !(0.0..=256.0).contains(&samples) {
                return Err(INVALID);
            }
        }
    }
    let Some(selectors) = get(section, "subjectselector") else {
        return Ok(());
    };
    let selectors = selectors
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .map(|selector| selector.as_str().ok_or(INVALID))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<(&str, String)> = (outbounds.into_iter().flatten())
        .filter_map(Value::as_object)
        .map(|outbound| {
            (
                text(outbound, "tag"),
                text(outbound, "protocol").to_lowercase(),
            )
        })
        .collect();
    let clients = refs
        .iter()
        .map(|(tag, protocol)| (*tag, is_client_protocol(protocol)));
    let matched = observed_clients(&selectors, clients).ok_or(INVALID)?;
    if !selectors.is_empty() && !refs.is_empty() && matched.is_empty() {
        return Err(INVALID);
    }
    Ok(())
}

enum DnsProxyTarget {
    Outbound { tag: String, protocol: String },
    Balancer { tag: String, supports_udp: bool },
}

impl DnsProxyTarget {
    fn protocol_hint(&self) -> &str {
        match self {
            Self::Outbound { protocol, .. } => protocol.as_str(),
            Self::Balancer { supports_udp, .. } => {
                if *supports_udp {
                    "vless"
                } else {
                    "http"
                }
            }
        }
    }

    fn apply_to_rule(&self, rule: &mut Value) {
        if let Some(obj) = rule.as_object_mut() {
            match self {
                Self::Outbound { tag, .. } => {
                    obj.remove("balancerTag");
                    obj.insert("outboundTag".into(), json!(tag));
                }
                Self::Balancer { tag, .. } => {
                    obj.remove("outboundTag");
                    obj.insert("balancerTag".into(), json!(tag));
                }
            }
        }
    }
}

/// Determines the effective client proxy outbound or balancer to bind owned remote DNS
/// and DoH bootstrap queries to, preserving Xray first-match order and bypassing provider
/// `DIRECT` / `MATCH,DIRECT` rules.
fn effective_dns_proxy_with_imported(
    profile: &Value,
    outbounds: &[Value],
    led: bool,
    imported: &ImportedGroupPlan,
) -> Option<DnsProxyTarget> {
    let client_of = |outbound: &Value| -> Option<DnsProxyTarget> {
        let tag = outbound["tag"].as_str()?;
        let protocol = outbound["protocol"].as_str()?;
        is_client_protocol(protocol).then(|| DnsProxyTarget::Outbound {
            tag: tag.to_owned(),
            protocol: protocol.to_owned(),
        })
    };
    if led {
        return outbounds.first().and_then(client_of);
    }
    let imported_auto_target = |tag: &str| -> Option<DnsProxyTarget> {
        let auto_name = imported.tag_to_auto_group.get(tag)?;
        let group = imported.auto_groups.iter().find(|g| g.name == *auto_name)?;
        let has_non_http = group.options.iter().any(|opt| {
            outbounds
                .iter()
                .find(|ob| ob["tag"].as_str() == Some(opt.as_str()))
                .and_then(|ob| ob["protocol"].as_str())
                .is_some_and(|proto| is_client_protocol(proto) && proto != "http")
        });
        Some(DnsProxyTarget::Balancer {
            tag: format!("{IMPORTED_AUTO_DNS_PREFIX}{auto_name}"),
            supports_udp: has_non_http,
        })
    };
    let balancers = profile
        .pointer("/routing/balancers")
        .and_then(Value::as_array);
    let balancer_client_target = |balancer_tag: &str| -> Option<DnsProxyTarget> {
        let balancer = balancers?
            .iter()
            .find(|b| b["tag"].as_str() == Some(balancer_tag))?;
        let selectors = balancer["selector"].as_array()?;
        let fallback = balancer["fallbackTag"]
            .as_str()
            .filter(|tag| !tag.is_empty());
        let tags: BTreeSet<&str> = (outbounds.iter())
            .filter_map(|outbound| outbound["tag"].as_str())
            .collect();
        let picked = selected_tags(
            |from| tags.range::<str, _>(from).copied(),
            selectors.iter().filter_map(Value::as_str),
        );
        let mut has_client = false;
        let mut has_non_http = false;
        for outbound in outbounds {
            let Some(tag) = outbound["tag"].as_str() else {
                continue;
            };
            let Some(protocol) = outbound["protocol"].as_str() else {
                continue;
            };
            if !is_client_protocol(protocol) {
                continue;
            }
            if fallback == Some(tag) || picked.contains(tag) {
                has_client = true;
                if protocol != "http" {
                    has_non_http = true;
                }
            }
        }
        has_client.then(|| DnsProxyTarget::Balancer {
            tag: balancer_tag.to_owned(),
            supports_udp: has_non_http,
        })
    };
    // Scan provider rules in Xray's first-match order. Stop at the first unconditional
    // catch-all rule because later catch-alls are unreachable at runtime.
    if let Some(rules) = profile.pointer("/routing/rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(obj) = rule.as_object() else {
                continue;
            };
            let is_match_all = rule_is_unconditional_catchall(rule)
                && obj.get("inboundTag").is_none_or(value_is_empty_condition);
            if !is_match_all {
                continue;
            }
            if let Some(tag) = obj
                .get("outboundTag")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                if let Some(found) = imported_auto_target(tag).or_else(|| {
                    outbounds
                        .iter()
                        .find(|ob| ob["tag"] == tag)
                        .and_then(client_of)
                }) {
                    return Some(found);
                }
                break;
            }
            if let Some(tag) = obj
                .get("balancerTag")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                if let Some(found) = balancer_client_target(tag) {
                    return Some(found);
                }
                break;
            }
        }
    }
    outbounds
        .first()
        .and_then(|ob| ob["tag"].as_str())
        .and_then(imported_auto_target)
        .or_else(|| outbounds.first().and_then(client_of))
        .or_else(|| outbounds.iter().find_map(client_of))
}

fn cleanup_failed_rule_sets(
    config: &mut Value,
    failed: &BTreeSet<String>,
    managed_policy_balancers: &BTreeSet<String>,
) {
    let Some(section) = config
        .get_mut(crate::rule_sets::RULE_SETS_KEY)
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let mut dropped_sets = BTreeSet::new();
    let mut surviving_sets = BTreeSet::new();
    if let Some(sets) = section.get_mut("sets").and_then(Value::as_array_mut) {
        sets.retain_mut(|set| {
            let name = set["name"].as_str().map(str::to_owned);
            let Some(members) = set.get_mut("members").and_then(Value::as_array_mut) else {
                return true;
            };
            members.retain(|member| !member.as_str().is_some_and(|tag| failed.contains(tag)));
            if members.is_empty() {
                if let Some(name) = name {
                    dropped_sets.insert(name);
                }
                return false;
            }
            let first_surviving = members.first().and_then(Value::as_str).map(str::to_owned);
            if let Some(balancers) = set["routing"]
                .get_mut("balancers")
                .and_then(Value::as_array_mut)
            {
                for balancer in balancers {
                    if balancer["tag"]
                        .as_str()
                        .is_some_and(|tag| managed_policy_balancers.contains(tag))
                    {
                        continue;
                    }
                    if let Some(selectors) =
                        balancer.get_mut("selector").and_then(Value::as_array_mut)
                    {
                        selectors.retain(|selector| {
                            !selector.as_str().is_some_and(|selector| {
                                failed.iter().any(|tag| selector_matches(tag, selector))
                            })
                        });
                        if selectors.is_empty()
                            && let Some(ref replacement) = first_surviving
                        {
                            selectors.push(json!(format!("elarni-exact:{replacement}")));
                        }
                    }
                }
            }
            if let Some(name) = name {
                surviving_sets.insert(name);
            }
            true
        });
    }
    let remove_start = section.get("start").is_some_and(|start| {
        let member_failed = start["member"]
            .as_str()
            .is_some_and(|member| failed.contains(member));
        let set_dropped = start["set"].as_str().is_some_and(|name| {
            !name.is_empty() && (dropped_sets.contains(name) || !surviving_sets.contains(name))
        });
        member_failed || set_dropped
    });
    if remove_start {
        section.remove("start");
    }
    let no_sets = section
        .get("sets")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    let no_start = section.get("start").is_none_or(Value::is_null);
    if no_sets
        && no_start
        && let Some(root) = config.as_object_mut()
    {
        root.remove(crate::rule_sets::RULE_SETS_KEY);
    }
}
