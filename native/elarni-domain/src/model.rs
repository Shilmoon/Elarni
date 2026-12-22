use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::policy::{
    MAX_POLICY_RULES, PolicyError, PolicyGroupStrategy, UnavailableReason, UniqueJsonValue,
    deserialize_object, deserialize_string_enum, deserialize_unique_map, ensure_limit,
    non_null_json_object, some_non_null, some_non_null_json_object, some_string_enum,
    validate_effective_rule_id, validate_managed_source_id, validate_rule_matchers,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretRef {
    pub id: String,
}

impl SecretRef {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.id.is_empty() || self.id.len() > 128 {
            return Err("secret reference length must be 1..=128");
        }
        if !self
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err("secret reference contains unsupported characters");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalHy2Endpoint {
    pub schema_version: u32,
    pub host: String,
    pub port: u16,
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub obfuscation: Option<Hy2Obfuscation>,
    pub bandwidth: Hy2Bandwidth,
    pub port_hop: Option<Hy2PortHop>,
    pub secret_ref: SecretRef,
    pub display_name: Option<String>,
    pub unknown_parameters: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hy2Bandwidth {
    pub upload: Option<String>,
    pub download: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hy2PortHop {
    pub ports: String,
    pub interval_seconds: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hy2Obfuscation {
    pub kind: String,
    pub password_ref: SecretRef,
}

pub struct ParsedHy2 {
    pub endpoint: CanonicalHy2Endpoint,
    pub authentication: String,
    pub obfuscation_password: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretMaterial {
    pub secret_ref: SecretRef,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteAction {
    Proxy,
    Direct,
    Block,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum RouteDomainStrategy {
    AsIs,
    #[serde(rename = "IPIfNonMatch")]
    IpIfNonMatch,
    #[serde(rename = "IPOnDemand")]
    IpOnDemand,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PacketBackend {
    #[default]
    NativeTun2Proxy,
    XrayTun,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PreferredIp {
    Ipv4,
    Ipv6,
    Automatic,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ProfileDnsMode {
    #[default]
    Inherit,
    Routing,
    Default,
    /// Settings > DNS's own resolvers ([RuntimeOptions::custom_dns]), app-wide while chosen.
    Custom,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum PerAppMode {
    #[default]
    Off,
    Bypass,
    ProxyOnly,
}

/// The TLS hello of server connections: the one each server's link names, or one for all.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum TlsFingerprint {
    #[default]
    Server,
    Chrome,
    Firefox,
    Safari,
    Random,
    Randomized,
}

impl TlsFingerprint {
    /// Xray's name for the hello; none keeps the server's own.
    pub(crate) fn xray_name(self) -> Option<&'static str> {
        match self {
            Self::Server => None,
            Self::Chrome => Some("chrome"),
            Self::Firefox => Some("firefox"),
            Self::Safari => Some("safari"),
            Self::Random => Some("random"),
            Self::Randomized => Some("randomized"),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeOptions {
    #[serde(default)]
    pub per_app_mode: PerAppMode,
    #[serde(default)]
    pub per_app_processes: Vec<String>,
    /// Listed apps with their own target; the others take the mode's.
    #[serde(default)]
    pub per_app_targets: Vec<PerAppTarget>,
    #[serde(default)]
    pub fragmentation_enabled: bool,
    #[serde(default = "default_fragment_packets")]
    pub fragment_packets: String,
    #[serde(default = "default_fragment_length")]
    pub fragment_length: String,
    #[serde(default = "default_fragment_interval")]
    pub fragment_interval: String,
    #[serde(default)]
    pub mux_enabled: bool,
    #[serde(default)]
    pub tls_fingerprint: TlsFingerprint,
    #[serde(default = "default_preferred_ip")]
    pub preferred_ip: PreferredIp,
    #[serde(default = "default_connection_idle")]
    pub connection_idle_seconds: u32,
    #[serde(default = "default_true")]
    pub sniffing_enabled: bool,
    #[serde(default)]
    pub http_inbound_enabled: bool,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub inbound_auth: Option<InboundAuth>,
    #[serde(default = "default_true")]
    pub use_dns_from_json: bool,
    #[serde(default)]
    pub profile_dns_mode: ProfileDnsMode,
    /// Custom DNS: a routing profile's DNS fields (RemoteDNSType, RemoteDNSIP, DomesticDNSType,
    /// DomesticDNSIP, DomesticDNSDomains, DnsHosts, FakeDNS...), read as a routing profile reads
    /// them. In force only while `profile_dns_mode` is `custom`; kept as a draft otherwise.
    #[serde(default)]
    pub custom_dns: Option<serde_json::Value>,
    /// The SOCKS inbound's UDP client is the Apple packet bridge, which opens one association per app
    /// socket: the core serves each association as one socket with one public port for all its
    /// destinations. Other SOCKS clients (proxy-only mode) keep the stock UDP handling.
    #[serde(default)]
    pub udp_socket_flows: bool,
    /// The servers that stand in for a profile's first outbound when it fails, in the order they
    /// are tried (profile.rs compiles them; libXray's failover.go moves the traffic).
    #[serde(default)]
    pub failover_servers: Vec<FailoverServer>,
    /// The servers that stand in for it though their own tunnels run under other rules, in the
    /// order they are tried, after `failover_servers` (rule_sets.rs compiles them; the core
    /// changes the rules with the server, libXray's rule_sets.go).
    #[serde(default)]
    pub failover_candidates: Vec<FailoverCandidate>,
    /// How large the tunnel may grow by `failover_candidates`; none for the limits of the
    /// boundary every platform hands a config over (8 MiB, 1024 outbounds).
    #[serde(default)]
    pub failover_budget: Option<FailoverBudget>,
    /// The network's own resolver cannot be asked from here (the Apple kill switch's Strict level,
    /// Include all networks): a profile's System DNS names go to its resolvers like any other.
    #[serde(default)]
    pub system_dns_unavailable: bool,
    /// Versioned per-rule policy routing runtime closure (Plan §3.2). Absent for all v1 compiles.
    #[serde(default, deserialize_with = "some_non_null")]
    pub policy_routing: Option<PolicyRoutingRuntime>,
    /// Trusted F7 capability version for imported automatic Clash/Mihomo `elarniGroups`
    /// (`0` = select-only default; `1` = compile admitted `fallback`/`url-test` groups into
    /// isolated policy slots). Never deserialized from untrusted v1 payloads.
    #[serde(default, skip_deserializing)]
    pub policy_group_import_version: u32,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            per_app_mode: PerAppMode::Off,
            per_app_processes: Vec::new(),
            per_app_targets: Vec::new(),
            fragmentation_enabled: false,
            fragment_packets: default_fragment_packets(),
            fragment_length: default_fragment_length(),
            fragment_interval: default_fragment_interval(),
            mux_enabled: false,
            tls_fingerprint: TlsFingerprint::Server,
            preferred_ip: PreferredIp::Ipv4,
            connection_idle_seconds: default_connection_idle(),
            sniffing_enabled: true,
            http_inbound_enabled: false,
            http_port: None,
            allow_lan: false,
            inbound_auth: None,
            use_dns_from_json: true,
            profile_dns_mode: ProfileDnsMode::Inherit,
            custom_dns: None,
            udp_socket_flows: false,
            failover_servers: Vec::new(),
            failover_candidates: Vec::new(),
            failover_budget: None,
            system_dns_unavailable: false,
            policy_routing: None,
            policy_group_import_version: crate::profile::POLICY_GROUP_IMPORT_DISABLED,
        }
    }
}

/// One validated standalone policy server target supplied in [`PolicyRoutingRuntime::servers`]
/// (Plan §3.2). Carries credentials and private host mappings; `Debug` is redacted.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyServerTarget {
    pub slot: u32,
    pub server: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_ip: Option<PreferredIp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dns_hosts: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyServerTarget {
    slot: u32,
    server: UniqueJsonValue,
    #[serde(default, deserialize_with = "some_string_enum")]
    preferred_ip: Option<PreferredIp>,
    #[serde(default, deserialize_with = "deserialize_unique_map")]
    dns_hosts: BTreeMap<String, Vec<String>>,
}

impl<'de> Deserialize<'de> for PolicyServerTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyServerTarget = deserialize_object(deserializer)?;
        if !raw.server.0.is_object() {
            return Err(de::Error::custom(
                "policy target server must be a JSON object",
            ));
        }
        Ok(Self {
            slot: raw.slot,
            server: raw.server.0,
            preferred_ip: raw.preferred_ip,
            dns_hosts: raw.dns_hosts,
        })
    }
}

impl fmt::Debug for PolicyServerTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyServerTarget(slot={}, preferred_ip={:?}, dns_hosts={}, server=[REDACTED])",
            self.slot,
            self.preferred_ip,
            self.dns_hosts.len()
        )
    }
}

/// Reachable policy server-group runtime entry in [`PolicyRoutingRuntime::groups`] (Plan §3.2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroupRuntime {
    pub slot: u32,
    pub strategy: PolicyGroupStrategy,
    pub members: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyGroupRuntime {
    slot: u32,
    strategy: PolicyGroupStrategy,
    members: Vec<u32>,
    #[serde(default, deserialize_with = "some_non_null")]
    selected: Option<u32>,
}

impl<'de> Deserialize<'de> for PolicyGroupRuntime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyGroupRuntime = deserialize_object(deserializer)?;
        Ok(Self {
            slot: raw.slot,
            strategy: raw.strategy,
            members: raw.members,
            selected: raw.selected,
        })
    }
}

/// Versioned policy routing runtime closure passed via `RuntimeOptions::policy_routing` (Plan §3.2).
/// Closed JSON object rejecting unknown fields, duplicate keys, positional arrays, and explicit
/// `null`s; `Debug` is redacted.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRoutingRuntime {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub budget_class: DeviceClass,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<PolicyServerTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<PolicyGroupRuntime>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyRoutingRuntime {
    version: u32,
    #[serde(default, deserialize_with = "some_non_null")]
    revision: Option<u64>,
    budget_class: DeviceClass,
    #[serde(default)]
    servers: Vec<PolicyServerTarget>,
    #[serde(default)]
    groups: Vec<PolicyGroupRuntime>,
}

impl<'de> Deserialize<'de> for PolicyRoutingRuntime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyRoutingRuntime = deserialize_object(deserializer)?;
        Ok(Self {
            version: raw.version,
            revision: raw.revision,
            budget_class: raw.budget_class,
            servers: raw.servers,
            groups: raw.groups,
        })
    }
}

impl fmt::Debug for PolicyRoutingRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyRoutingRuntime(version={}, revision={:?}, budget_class={:?}, servers={}, groups={})",
            self.version,
            self.revision,
            self.budget_class,
            self.servers.len(),
            self.groups.len()
        )
    }
}

/// A server that stands in for a profile's first outbound: a node's outbound, or a profile whose
/// first outbound carries it.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct FailoverServer(pub serde_json::Value);

// It carries its credentials.
impl std::fmt::Debug for FailoverServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FailoverServer([REDACTED])")
    }
}

/// A server that could stand in for the selected one, as the request its own tunnel would be
/// compiled from: the server (a node's outbound, or a profile whose first outbound carries it),
/// the routing profile it runs under and its IP preference. The rest of the request is the
/// tunnel's.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FailoverCandidate {
    pub server: serde_json::Value,
    #[serde(default)]
    pub routes: Option<RouteModel>,
    /// Optional v2 effective route model for a distinct backup profile (`sameRoutes: false`).
    #[serde(default)]
    pub routes_v2: Option<RouteModelV2>,
    /// When true, the candidate compiles with the tunnel's own `routes`, without duplicating a
    /// large route model in the request payload.
    #[serde(default)]
    pub same_routes: bool,
    /// The candidate's own preference, automatic if unset: the tunnel's is not taken for it.
    #[serde(default)]
    pub preferred_ip: Option<PreferredIp>,
    /// Whether the geodata files its rules read are the files the tunnel runs with. A rule
    /// names a file's entry, not its content: without this its rules do not join the tunnel.
    #[serde(default)]
    pub same_geofiles: bool,
}

// It carries its credentials, and its routing profile the names the user routes.
impl std::fmt::Debug for FailoverCandidate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FailoverCandidate([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FailoverBudget {
    /// The compiled config's size in bytes.
    pub config_bytes: usize,
    pub outbounds: usize,
    /// Optional cap on total serialized bytes of newly materialized rule sets (leaves backups
    /// that share the tunnel's own rules or an existing rule set uncharged).
    #[serde(default)]
    pub rule_set_bytes: Option<usize>,
}

impl FailoverBudget {
    /// Common absolute ceiling enforced across all platforms (8 MiB config, 1,024 outbounds).
    pub const fn common_ceiling() -> Self {
        Self {
            config_bytes: crate::policy_budget::COMMON_MAX_CONFIG_BYTES,
            outbounds: crate::policy_budget::COMMON_MAX_OUTBOUNDS,
            rule_set_bytes: None,
        }
    }

    /// Clamps this budget to the common absolute ceiling (never raising limits above 8 MiB / 1,024).
    pub const fn clamped_to_common_ceiling(self) -> Self {
        let config_bytes = if self.config_bytes < crate::policy_budget::COMMON_MAX_CONFIG_BYTES {
            self.config_bytes
        } else {
            crate::policy_budget::COMMON_MAX_CONFIG_BYTES
        };
        let outbounds = if self.outbounds < crate::policy_budget::COMMON_MAX_OUTBOUNDS {
            self.outbounds
        } else {
            crate::policy_budget::COMMON_MAX_OUTBOUNDS
        };
        let rule_set_bytes = match self.rule_set_bytes {
            Some(limit) if limit < crate::policy_budget::COMMON_MAX_CONFIG_BYTES => Some(limit),
            Some(_) => Some(crate::policy_budget::COMMON_MAX_CONFIG_BYTES),
            None => None,
        };
        Self {
            config_bytes,
            outbounds,
            rule_set_bytes,
        }
    }

    /// Default config/outbound budget for a trusted [`DeviceClass`] and policy activation mode.
    pub const fn for_device_class(device_class: DeviceClass, policy_active: bool) -> Self {
        let limits =
            crate::policy_budget::PolicyBudgetLimits::for_device_class(device_class, policy_active);
        Self {
            config_bytes: limits.final_config_bytes as usize,
            outbounds: limits.final_outbounds as usize,
            rule_set_bytes: None,
        }
    }

    /// Enforces the lower of `self` and `other` on every dimension, clamped to the common ceiling.
    pub const fn intersect(self, other: Self) -> Self {
        let a = self.clamped_to_common_ceiling();
        let b = other.clamped_to_common_ceiling();
        let config_bytes = if a.config_bytes < b.config_bytes {
            a.config_bytes
        } else {
            b.config_bytes
        };
        let outbounds = if a.outbounds < b.outbounds {
            a.outbounds
        } else {
            b.outbounds
        };
        let rule_set_bytes = match (a.rule_set_bytes, b.rule_set_bytes) {
            (Some(x), Some(y)) => Some(if x < y { x } else { y }),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            config_bytes,
            outbounds,
            rule_set_bytes,
        }
    }
}

/// Trusted platform device class controlling hard policy admission limits (Plan §2.2).
/// Desktop and CLI share the Desktop/CLI limits; iOS enforces narrower extension budgets.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceClass {
    Ios,
    Android,
    Desktop,
    Cli,
}

impl<'de> Deserialize<'de> for DeviceClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "ios" => Ok(Self::Ios),
            "android" => Ok(Self::Android),
            "desktop" => Ok(Self::Desktop),
            "cli" => Ok(Self::Cli),
            other => Err(de::Error::unknown_variant(
                other,
                &["ios", "android", "desktop", "cli"],
            )),
        }
    }
}

impl DeviceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Desktop => "desktop",
            Self::Cli => "cli",
        }
    }

    pub const fn is_ios(self) -> bool {
        matches!(self, Self::Ios)
    }

    pub const fn policy_limits(self) -> crate::policy_budget::PolicyBudgetLimits {
        crate::policy_budget::PolicyBudgetLimits::for_device_class(self, true)
    }

    pub const fn budget_limits(
        self,
        policy_active: bool,
    ) -> crate::policy_budget::PolicyBudgetLimits {
        crate::policy_budget::PolicyBudgetLimits::for_device_class(self, policy_active)
    }
}

impl fmt::Display for DeviceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `target` is direct, routing, block, server (with `server`: a node's outbound, or a
/// profile whose first outbound carries it) or proxy (with `proxy`: a socks:// or
/// http:// URL on this device).
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerAppTarget {
    pub process: String,
    pub target: String,
    #[serde(default)]
    pub server: Option<serde_json::Value>,
    #[serde(default)]
    pub proxy: Option<String>,
}

// A server target carries its credentials.
impl std::fmt::Debug for PerAppTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "PerAppTarget({}, {})", self.process, self.target)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboundAuth {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for InboundAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InboundAuth([REDACTED])")
    }
}

fn default_preferred_ip() -> PreferredIp {
    PreferredIp::Ipv4
}

fn default_fragment_packets() -> String {
    "tlshello".into()
}
fn default_fragment_length() -> String {
    "100-200".into()
}
fn default_fragment_interval() -> String {
    "0-1".into()
}

/// Long enough for a quiet SSH session or push connection: the TUN sees an app close its
/// connection, so the timer only has to end the rare one whose app or server vanished.
fn default_connection_idle() -> u32 {
    1_800
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteRule {
    pub action: RouteAction,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteModel {
    pub rules: Vec<RouteRule>,
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub static_hosts: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub fallback_action: Option<RouteAction>,
    #[serde(default)]
    pub domain_strategy: Option<RouteDomainStrategy>,
    #[serde(default)]
    pub fake_dns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_policy: Option<DnsPolicy>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsResolver {
    pub address: String,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsPolicy {
    pub remote: DnsResolver,
    pub domestic: DnsResolver,
    // None preserves legacy ordered fallback; Some selects domestic only for
    // these explicit domains, with remote as the default for everything else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domestic_domains: Option<Vec<String>>,
    /// The resolvers in the order they are asked, of a profile that lists them (`DnsLookups`);
    /// they replace remote, domestic and domestic_domains, which then only hold the first two.
    /// Empty for a profile that names a remote and a domestic resolver.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lookups: Vec<DnsLookup>,
    /// The names (exact, or "*." and a suffix) the network's own resolver is asked for first,
    /// canonical (crate::dns_names). Empty when it is asked for none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_domains: Vec<String>,
}

/// A resolver of an ordered list: asked for every name in turn (`domains` None), or only for
/// its own sites (`domains` Some, also empty), which no later resolver is asked for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsLookup {
    pub address: String,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    /// The downloaded DNS lists (ManagedSources ids) whose sites it answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
}

impl DnsPolicy {
    /// The resolvers in the order they are asked, each with its sites: the listed ones, else
    /// remote (all names) and domestic (its sites, else all names after remote).
    pub fn ordered(&self) -> Vec<DnsLookup> {
        if !self.lookups.is_empty() {
            return self.lookups.clone();
        }
        vec![
            DnsLookup {
                address: self.remote.address.clone(),
                bootstrap_ips: self.remote.bootstrap_ips.clone(),
                domains: None,
                lists: Vec::new(),
            },
            DnsLookup {
                address: self.domestic.address.clone(),
                bootstrap_ips: self.domestic.bootstrap_ips.clone(),
                domains: self.domestic_domains.clone(),
                lists: Vec::new(),
            },
        ]
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompileRequest {
    pub endpoint: CanonicalHy2Endpoint,
    pub authentication: SecretMaterial,
    pub obfuscation_password: Option<SecretMaterial>,
    pub routes: RouteModel,
    pub socks_port: u16,
    #[serde(default)]
    pub packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
    #[serde(default)]
    pub runtime: RuntimeOptions,
}

fn default_tun_mtu() -> u16 {
    1500
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub(crate) const ROUTE_MODEL_V2_VERSION: u32 = 2;

/// Typed destination of an effective v2 routing rule (Plan §3.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum EffectiveTarget {
    Block,
    Direct,
    Proxy,
    Server { slot: u32 },
    Group { slot: u32 },
    Unavailable { reason: UnavailableReason },
}

impl From<RouteAction> for EffectiveTarget {
    fn from(action: RouteAction) -> Self {
        match action {
            RouteAction::Block => Self::Block,
            RouteAction::Direct => Self::Direct,
            RouteAction::Proxy => Self::Proxy,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEffectiveTarget {
    kind: String,
    #[serde(default, deserialize_with = "some_non_null")]
    slot: Option<u32>,
    #[serde(default, deserialize_with = "some_non_null")]
    reason: Option<UnavailableReason>,
}

impl<'de> Deserialize<'de> for EffectiveTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawEffectiveTarget = deserialize_object(deserializer)?;
        match raw.kind.as_str() {
            "block" if raw.slot.is_none() && raw.reason.is_none() => Ok(Self::Block),
            "direct" if raw.slot.is_none() && raw.reason.is_none() => Ok(Self::Direct),
            "proxy" if raw.slot.is_none() && raw.reason.is_none() => Ok(Self::Proxy),
            "server" if raw.reason.is_none() => Ok(Self::Server {
                slot: raw.slot.ok_or_else(|| de::Error::missing_field("slot"))?,
            }),
            "group" if raw.reason.is_none() => Ok(Self::Group {
                slot: raw.slot.ok_or_else(|| de::Error::missing_field("slot"))?,
            }),
            "unavailable" if raw.slot.is_none() => Ok(Self::Unavailable {
                reason: raw
                    .reason
                    .ok_or_else(|| de::Error::missing_field("reason"))?,
            }),
            "block" | "direct" | "proxy" | "server" | "group" | "unavailable" => Err(
                de::Error::custom("unexpected field for effective target kind"),
            ),
            other => Err(de::Error::unknown_variant(
                other,
                &["block", "direct", "proxy", "server", "group", "unavailable"],
            )),
        }
    }
}

/// Origin of an effective v2 rule in the logical policy or legacy profile sequence.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum EffectiveRouteOrigin {
    Builtin { action: RouteAction, index: u32 },
    Custom { index: u32 },
    Managed { source_id: String, index: u32 },
}

impl EffectiveRouteOrigin {
    pub const fn index(&self) -> u32 {
        match self {
            Self::Builtin { index, .. } | Self::Custom { index } | Self::Managed { index, .. } => {
                *index
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEffectiveRouteOrigin {
    kind: String,
    #[serde(default, deserialize_with = "some_string_enum")]
    action: Option<RouteAction>,
    #[serde(default, deserialize_with = "some_non_null")]
    source_id: Option<String>,
    index: u32,
}

impl<'de> Deserialize<'de> for EffectiveRouteOrigin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawEffectiveRouteOrigin = deserialize_object(deserializer)?;
        match raw.kind.as_str() {
            "builtin" if raw.source_id.is_none() => Ok(Self::Builtin {
                action: raw
                    .action
                    .ok_or_else(|| de::Error::missing_field("action"))?,
                index: raw.index,
            }),
            "custom" if raw.action.is_none() && raw.source_id.is_none() => {
                Ok(Self::Custom { index: raw.index })
            }
            "managed" if raw.action.is_none() => Ok(Self::Managed {
                source_id: raw
                    .source_id
                    .ok_or_else(|| de::Error::missing_field("sourceId"))?,
                index: raw.index,
            }),
            "builtin" | "custom" | "managed" => {
                Err(de::Error::custom("unexpected field for route origin kind"))
            }
            other => Err(de::Error::unknown_variant(
                other,
                &["builtin", "custom", "managed"],
            )),
        }
    }
}

// A managed source ID is local catalog metadata and stays redacted in debug logs.
impl fmt::Debug for EffectiveRouteOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Builtin { action, index } => write!(f, "Builtin({action:?}, index={index})"),
            Self::Custom { index } => write!(f, "Custom(index={index})"),
            Self::Managed { index, .. } => write!(f, "Managed([REDACTED], index={index})"),
        }
    }
}

/// One resolved v2 routing rule carrying its typed target, matchers, and logical origin.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveRuleV2 {
    pub id: String,
    pub target: EffectiveTarget,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub origin: EffectiveRouteOrigin,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEffectiveRuleV2 {
    id: String,
    target: EffectiveTarget,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    ips: Vec<String>,
    origin: EffectiveRouteOrigin,
}

impl<'de> Deserialize<'de> for EffectiveRuleV2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawEffectiveRuleV2 = deserialize_object(deserializer)?;
        Ok(Self {
            id: raw.id,
            target: raw.target,
            domains: raw.domains,
            ips: raw.ips,
            origin: raw.origin,
        })
    }
}

// Rules carry user domains, IPs and local rule IDs; redact them in debug formatting.
impl fmt::Debug for EffectiveRuleV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EffectiveRuleV2([REDACTED], target={:?}, domains={}, ips={}, origin={:?})",
            self.target,
            self.domains.len(),
            self.ips.len(),
            self.origin
        )
    }
}

/// Internal v2 effective route model (Plan §3.2); leaves v1 [`RouteModel`] untouched.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteModelV2 {
    pub version: u32,
    pub rules: Vec<EffectiveRuleV2>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub static_hosts: BTreeMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_action: Option<RouteAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_strategy: Option<RouteDomainStrategy>,
    #[serde(skip_serializing_if = "is_false")]
    pub fake_dns: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_policy: Option<DnsPolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRouteModelV2 {
    version: u32,
    rules: Vec<EffectiveRuleV2>,
    #[serde(default)]
    dns_servers: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_unique_map")]
    static_hosts: BTreeMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "some_string_enum")]
    fallback_action: Option<RouteAction>,
    #[serde(default, deserialize_with = "some_string_enum")]
    domain_strategy: Option<RouteDomainStrategy>,
    #[serde(default)]
    fake_dns: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    dns_policy: Option<StrictDnsPolicy>,
}

impl<'de> Deserialize<'de> for RouteModelV2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawRouteModelV2 = deserialize_object(deserializer)?;
        Ok(Self {
            version: raw.version,
            rules: raw.rules,
            dns_servers: raw.dns_servers,
            static_hosts: raw.static_hosts,
            fallback_action: raw.fallback_action,
            domain_strategy: raw.domain_strategy,
            fake_dns: raw.fake_dns,
            dns_policy: raw.dns_policy.map(StrictDnsPolicy::into_inner),
        })
    }
}

// Preserves DNS and route settings without exposing user domains, hosts or resolver URLs in logs.
impl fmt::Debug for RouteModelV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RouteModelV2(version={}, rules={}, dnsServers={}, staticHosts={}, fallback={:?}, strategy={:?}, fakeDns={}, dnsPolicy={})",
            self.version,
            self.rules.len(),
            self.dns_servers.len(),
            self.static_hosts.len(),
            self.fallback_action,
            self.domain_strategy,
            self.fake_dns,
            self.dns_policy.is_some()
        )
    }
}

impl RouteModelV2 {
    /// The routes of a server without a routing profile: a provider's own rules keep their strategy.
    pub(crate) fn proxy_only() -> Self {
        Self {
            version: ROUTE_MODEL_V2_VERSION,
            rules: Vec::new(),
            dns_servers: Vec::new(),
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: None,
            fake_dns: false,
            dns_policy: None,
        }
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != ROUTE_MODEL_V2_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                field: "routeModel.version",
                version: self.version,
            });
        }
        ensure_limit("rules", self.rules.len(), MAX_POLICY_RULES)?;
        let mut seen_ids = BTreeSet::new();
        let mut seen_builtins = [false; 3];
        let mut seen_managed = BTreeSet::new();
        let mut prev_index: Option<u32> = None;
        let mut total_matchers = 0usize;
        for rule in &self.rules {
            validate_effective_rule_id(&rule.id, "ruleId")?;
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(PolicyError::InvalidField("ruleId"));
            }
            let index = match &rule.origin {
                EffectiveRouteOrigin::Builtin { action, index } => {
                    let (expected_target, slot) = match action {
                        RouteAction::Block => (EffectiveTarget::Block, 0),
                        RouteAction::Direct => (EffectiveTarget::Direct, 1),
                        RouteAction::Proxy => (EffectiveTarget::Proxy, 2),
                    };
                    if rule.target != expected_target {
                        return Err(PolicyError::InvalidField("target"));
                    }
                    if std::mem::replace(&mut seen_builtins[slot], true) {
                        return Err(PolicyError::InvalidField("origin"));
                    }
                    *index
                }
                EffectiveRouteOrigin::Custom { index } => *index,
                EffectiveRouteOrigin::Managed { source_id, index } => {
                    validate_managed_source_id(source_id)?;
                    if !seen_managed.insert(source_id.as_str()) {
                        return Err(PolicyError::InvalidField("sourceId"));
                    }
                    *index
                }
            };
            if (index as usize) >= MAX_POLICY_RULES || prev_index.is_some_and(|prev| index <= prev)
            {
                return Err(PolicyError::InvalidField("origin"));
            }
            prev_index = Some(index);
            validate_rule_matchers(&rule.domains, &rule.ips, &mut total_matchers)?;
        }
        if let Some(dns_policy) = &self.dns_policy {
            let dns_targets = crate::routing::checked_dns_policy_target_count(dns_policy).ok_or(
                PolicyError::LimitExceeded {
                    field: "matchers",
                    actual: usize::MAX,
                    max: crate::routing::MAX_ROUTING_TARGETS,
                },
            )?;
            total_matchers =
                total_matchers
                    .checked_add(dns_targets)
                    .ok_or(PolicyError::LimitExceeded {
                        field: "matchers",
                        actual: usize::MAX,
                        max: crate::routing::MAX_ROUTING_TARGETS,
                    })?;
            ensure_limit(
                "matchers",
                total_matchers,
                crate::routing::MAX_ROUTING_TARGETS,
            )?;
        }
        let encoded_bytes = crate::routing::encoded_json_len(self)
            .map_err(|_| PolicyError::InvalidField("routeModel"))?;
        ensure_limit(
            "routeModelBytes",
            encoded_bytes,
            crate::routing::MAX_ROUTE_MODEL_BYTES,
        )?;
        Ok(())
    }

    /// Returns the exact compact UTF-8 serialized JSON byte length of this v2 route model.
    pub fn encoded_json_bytes(&self) -> Result<u64, PolicyError> {
        crate::policy_budget::serialized_json_len(self).map_err(|err| match err {
            crate::policy_budget::BudgetError::Policy(policy_err) => policy_err,
            crate::policy_budget::BudgetError::Overflow { .. } => PolicyError::LimitExceeded {
                field: "effectiveRouteModelBytes",
                actual: usize::MAX,
                max: crate::routing::MAX_ROUTE_MODEL_BYTES,
            },
            crate::policy_budget::BudgetError::Exceeded {
                actual, allowed, ..
            } => PolicyError::LimitExceeded {
                field: "effectiveRouteModelBytes",
                actual: usize::try_from(actual).unwrap_or(usize::MAX),
                max: usize::try_from(allowed).unwrap_or(usize::MAX),
            },
        })
    }

    /// Validates this v2 route model and enforces the trusted device class's effective route model
    /// serialized byte cap (2 MiB on iOS when policy routing is active; 8 MiB otherwise).
    pub fn validate_for_device_class(
        &self,
        device_class: DeviceClass,
        policy_active: bool,
    ) -> Result<(), PolicyError> {
        self.validate()?;
        let limits = device_class.budget_limits(policy_active);
        let max_bytes = usize::try_from(limits.effective_route_model_bytes).unwrap_or(usize::MAX);
        let encoded_bytes = self.encoded_json_bytes()?;
        let actual = usize::try_from(encoded_bytes).unwrap_or(usize::MAX);
        ensure_limit("effectiveRouteModelBytes", actual, max_bytes)
    }

    /// Projects DNS, static-host, fallback, and strategy settings into a rule-free v1 [`RouteModel`]
    /// scaffold for base DNS/inbound/helper compilation without altering v1 behavior.
    pub(crate) fn dns_scaffold(&self) -> RouteModel {
        let dns_servers = if self.dns_servers.is_empty() {
            vec!["1.1.1.1".to_owned()]
        } else {
            self.dns_servers.clone()
        };
        RouteModel {
            rules: Vec::new(),
            dns_servers,
            static_hosts: self.static_hosts.clone(),
            fallback_action: self.fallback_action,
            domain_strategy: self.domain_strategy,
            fake_dns: self.fake_dns,
            dns_policy: self.dns_policy.clone(),
        }
    }
}

// Strict closed-JSON deserializers used exclusively by the versioned policy compilation path
// (leaving v1 `Deserialize` impls untouched for 100% v1 backward compatibility).

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictSecretRef {
    id: String,
}

pub(crate) struct StrictSecretRef(pub(crate) SecretRef);

impl<'de> Deserialize<'de> for StrictSecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictSecretRef = deserialize_object(deserializer)?;
        Ok(Self(SecretRef { id: raw.id }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictInboundAuth {
    username: String,
    password: String,
}

pub(crate) struct StrictInboundAuth(InboundAuth);

impl<'de> Deserialize<'de> for StrictInboundAuth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictInboundAuth = deserialize_object(deserializer)?;
        Ok(Self(InboundAuth {
            username: raw.username,
            password: raw.password,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictFailoverBudget {
    config_bytes: usize,
    outbounds: usize,
    #[serde(default, deserialize_with = "some_non_null")]
    rule_set_bytes: Option<usize>,
}

pub(crate) struct StrictFailoverBudget(FailoverBudget);

impl<'de> Deserialize<'de> for StrictFailoverBudget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictFailoverBudget = deserialize_object(deserializer)?;
        Ok(Self(FailoverBudget {
            config_bytes: raw.config_bytes,
            outbounds: raw.outbounds,
            rule_set_bytes: raw.rule_set_bytes,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictPerAppTarget {
    process: String,
    target: String,
    #[serde(default, deserialize_with = "some_non_null_json_object")]
    server: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "some_non_null")]
    proxy: Option<String>,
}

pub(crate) struct StrictPerAppTarget(PerAppTarget);

impl<'de> Deserialize<'de> for StrictPerAppTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictPerAppTarget = deserialize_object(deserializer)?;
        Ok(Self(PerAppTarget {
            process: raw.process,
            target: raw.target,
            server: raw.server,
            proxy: raw.proxy,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictDnsResolver {
    address: String,
    #[serde(default)]
    bootstrap_ips: Vec<String>,
}

pub(crate) struct StrictDnsResolver(DnsResolver);

impl<'de> Deserialize<'de> for StrictDnsResolver {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictDnsResolver = deserialize_object(deserializer)?;
        Ok(Self(DnsResolver {
            address: raw.address,
            bootstrap_ips: raw.bootstrap_ips,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictDnsLookup {
    address: String,
    #[serde(default)]
    bootstrap_ips: Vec<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    domains: Option<Vec<String>>,
    #[serde(default)]
    lists: Vec<String>,
}

pub(crate) struct StrictDnsLookup(DnsLookup);

impl<'de> Deserialize<'de> for StrictDnsLookup {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictDnsLookup = deserialize_object(deserializer)?;
        Ok(Self(DnsLookup {
            address: raw.address,
            bootstrap_ips: raw.bootstrap_ips,
            domains: raw.domains,
            lists: raw.lists,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictDnsPolicy {
    remote: StrictDnsResolver,
    domestic: StrictDnsResolver,
    #[serde(default, deserialize_with = "some_non_null")]
    domestic_domains: Option<Vec<String>>,
    #[serde(default)]
    lookups: Vec<StrictDnsLookup>,
    #[serde(default)]
    system_domains: Vec<String>,
}

pub(crate) struct StrictDnsPolicy(DnsPolicy);

impl StrictDnsPolicy {
    pub(crate) fn into_inner(self) -> DnsPolicy {
        self.0
    }
}

impl<'de> Deserialize<'de> for StrictDnsPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictDnsPolicy = deserialize_object(deserializer)?;
        Ok(Self(DnsPolicy {
            remote: raw.remote.0,
            domestic: raw.domestic.0,
            domestic_domains: raw.domestic_domains,
            lookups: raw.lookups.into_iter().map(|l| l.0).collect(),
            system_domains: raw.system_domains,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictRouteRule {
    #[serde(deserialize_with = "deserialize_string_enum")]
    action: RouteAction,
    domains: Vec<String>,
    ips: Vec<String>,
}

pub(crate) struct StrictRouteRule(RouteRule);

impl<'de> Deserialize<'de> for StrictRouteRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictRouteRule = deserialize_object(deserializer)?;
        Ok(Self(RouteRule {
            action: raw.action,
            domains: raw.domains,
            ips: raw.ips,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictRouteModel {
    rules: Vec<StrictRouteRule>,
    dns_servers: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_unique_map")]
    static_hosts: BTreeMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "some_string_enum")]
    fallback_action: Option<RouteAction>,
    #[serde(default, deserialize_with = "some_string_enum")]
    domain_strategy: Option<RouteDomainStrategy>,
    #[serde(default)]
    fake_dns: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    dns_policy: Option<StrictDnsPolicy>,
}

pub(crate) struct StrictRouteModel(pub(crate) RouteModel);

impl<'de> Deserialize<'de> for StrictRouteModel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictRouteModel = deserialize_object(deserializer)?;
        Ok(Self(RouteModel {
            rules: raw.rules.into_iter().map(|r| r.0).collect(),
            dns_servers: raw.dns_servers,
            static_hosts: raw.static_hosts,
            fallback_action: raw.fallback_action,
            domain_strategy: raw.domain_strategy,
            fake_dns: raw.fake_dns,
            dns_policy: raw.dns_policy.map(StrictDnsPolicy::into_inner),
        }))
    }
}

pub(crate) struct StrictFailoverServer(FailoverServer);

impl<'de> Deserialize<'de> for StrictFailoverServer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(FailoverServer(non_null_json_object(deserializer)?)))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictFailoverCandidate {
    #[serde(deserialize_with = "non_null_json_object")]
    server: serde_json::Value,
    #[serde(default, deserialize_with = "some_non_null")]
    routes: Option<StrictRouteModel>,
    #[serde(default, deserialize_with = "some_non_null")]
    routes_v2: Option<RouteModelV2>,
    #[serde(default)]
    same_routes: bool,
    #[serde(default, deserialize_with = "some_string_enum")]
    preferred_ip: Option<PreferredIp>,
    #[serde(default)]
    same_geofiles: bool,
}

pub(crate) struct StrictFailoverCandidate(FailoverCandidate);

impl<'de> Deserialize<'de> for StrictFailoverCandidate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictFailoverCandidate = deserialize_object(deserializer)?;
        Ok(Self(FailoverCandidate {
            server: raw.server,
            routes: raw.routes.map(|r| r.0),
            routes_v2: raw.routes_v2,
            same_routes: raw.same_routes,
            preferred_ip: raw.preferred_ip,
            same_geofiles: raw.same_geofiles,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictRuntimeOptions {
    #[serde(default, deserialize_with = "deserialize_string_enum")]
    per_app_mode: PerAppMode,
    #[serde(default)]
    per_app_processes: Vec<String>,
    #[serde(default)]
    per_app_targets: Vec<StrictPerAppTarget>,
    #[serde(default)]
    fragmentation_enabled: bool,
    #[serde(default = "default_fragment_packets")]
    fragment_packets: String,
    #[serde(default = "default_fragment_length")]
    fragment_length: String,
    #[serde(default = "default_fragment_interval")]
    fragment_interval: String,
    #[serde(default)]
    mux_enabled: bool,
    #[serde(default, deserialize_with = "deserialize_string_enum")]
    tls_fingerprint: TlsFingerprint,
    #[serde(
        default = "default_preferred_ip",
        deserialize_with = "deserialize_string_enum"
    )]
    preferred_ip: PreferredIp,
    #[serde(default = "default_connection_idle")]
    connection_idle_seconds: u32,
    #[serde(default = "default_true")]
    sniffing_enabled: bool,
    #[serde(default)]
    http_inbound_enabled: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    http_port: Option<u16>,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    inbound_auth: Option<StrictInboundAuth>,
    #[serde(default = "default_true")]
    use_dns_from_json: bool,
    #[serde(default, deserialize_with = "deserialize_string_enum")]
    profile_dns_mode: ProfileDnsMode,
    #[serde(default, deserialize_with = "some_non_null_json_object")]
    custom_dns: Option<serde_json::Value>,
    #[serde(default)]
    udp_socket_flows: bool,
    #[serde(default)]
    failover_servers: Vec<StrictFailoverServer>,
    #[serde(default)]
    failover_candidates: Vec<StrictFailoverCandidate>,
    #[serde(default, deserialize_with = "some_non_null")]
    failover_budget: Option<StrictFailoverBudget>,
    #[serde(default)]
    system_dns_unavailable: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    policy_routing: Option<PolicyRoutingRuntime>,
}

#[derive(Default)]
pub(crate) struct StrictRuntimeOptions(pub(crate) RuntimeOptions);

impl<'de> Deserialize<'de> for StrictRuntimeOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictRuntimeOptions = deserialize_object(deserializer)?;
        Ok(Self(RuntimeOptions {
            per_app_mode: raw.per_app_mode,
            per_app_processes: raw.per_app_processes,
            per_app_targets: raw.per_app_targets.into_iter().map(|t| t.0).collect(),
            fragmentation_enabled: raw.fragmentation_enabled,
            fragment_packets: raw.fragment_packets,
            fragment_length: raw.fragment_length,
            fragment_interval: raw.fragment_interval,
            mux_enabled: raw.mux_enabled,
            tls_fingerprint: raw.tls_fingerprint,
            preferred_ip: raw.preferred_ip,
            connection_idle_seconds: raw.connection_idle_seconds,
            sniffing_enabled: raw.sniffing_enabled,
            http_inbound_enabled: raw.http_inbound_enabled,
            http_port: raw.http_port,
            allow_lan: raw.allow_lan,
            inbound_auth: raw.inbound_auth.map(|a| a.0),
            use_dns_from_json: raw.use_dns_from_json,
            profile_dns_mode: raw.profile_dns_mode,
            custom_dns: raw.custom_dns,
            udp_socket_flows: raw.udp_socket_flows,
            failover_servers: raw.failover_servers.into_iter().map(|s| s.0).collect(),
            failover_candidates: raw.failover_candidates.into_iter().map(|c| c.0).collect(),
            failover_budget: raw.failover_budget.map(|b| b.0),
            system_dns_unavailable: raw.system_dns_unavailable,
            policy_routing: raw.policy_routing,
            policy_group_import_version: crate::profile::POLICY_GROUP_IMPORT_DISABLED,
        }))
    }
}
