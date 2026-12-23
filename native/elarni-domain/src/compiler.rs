use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::{Value, json};
use thiserror::Error;

use crate::model::{
    CanonicalHy2Endpoint, CompileRequest, DeviceClass, EffectiveRuleV2, EffectiveTarget,
    PacketBackend, PolicyRoutingRuntime, PolicyServerTarget, PreferredIp, RouteAction,
    RouteDomainStrategy, RouteModel, RouteModelV2, RouteRule, RuntimeOptions, SecretMaterial,
};

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CompileError {
    #[error("schema version is unsupported")]
    SchemaVersion,
    #[error("secret reference mismatch")]
    SecretReference,
    #[error("secret is empty")]
    EmptySecret,
    #[error("SOCKS port must be non-zero")]
    InvalidSocksPort,
    #[error("listener ports or credentials are invalid; LAN access requires authentication")]
    InvalidInbound,
    #[error("TUN MTU is invalid")]
    InvalidTunMtu,
    #[error("route target is invalid")]
    InvalidRoute,
    #[error("DNS server is invalid")]
    InvalidDns,
    #[error("static host mapping is invalid")]
    InvalidStaticHost,
    #[error("obfuscation secret is missing or mismatched")]
    ObfuscationSecret,
    #[error("selected outbound is invalid")]
    InvalidOutbound,
    #[error("a per-app target server is chained through another server")]
    PerAppTargetChained,
    #[error("fragmentation is unsupported by the selected outbound")]
    UnsupportedFragmentation,
    #[error("fragmentation packet, length or interval bounds are invalid")]
    InvalidFragmentation,
    #[error("connection idle timeout is invalid")]
    InvalidConnectionIdle,
    #[error("policy server and group targets are not supported by this compiler path")]
    UnsupportedPolicyTarget,
    #[error("unsupported policy version: {0}")]
    UnsupportedPolicyVersion(u32),
    #[error("a policy target server is chained through another outbound")]
    PolicyTargetChained,
    #[error("a policy target server does not resolve to an unambiguous standalone client outbound")]
    PolicyTargetAmbiguous,
    #[error("a policy target profile has no client outbound")]
    PolicyTargetMissingClient,
    #[error("a policy target server uses an unsupported client protocol")]
    PolicyTargetUnsupportedProtocol,
    #[error("a policy target server configuration is malformed")]
    PolicyTargetMalformed,
    #[error("a policy rule references a missing server target")]
    PolicyReferenceMissing,
    #[error("policy server groups are not supported by fixed-target compilation")]
    PolicyGroupUnsupported,
    #[error("a policy target profile contains a group cycle")]
    PolicyGroupCycle,
    #[error("policy budget exceeded on {dimension}")]
    PolicyBudgetExceeded {
        dimension: crate::policy_budget::BudgetDimension,
        actual: Option<u64>,
        allowed: u64,
    },
    #[error("policy limit exceeded on {dimension}: {actual} > {allowed}")]
    PolicyLimitExceeded {
        dimension: &'static str,
        actual: usize,
        allowed: usize,
    },
    #[error("policy DNS transport or overlap conflict: {0}")]
    PolicyDnsConflict(&'static str),
    #[error("invalid policy field: {0}")]
    InvalidPolicy(&'static str),
}

impl CompileError {
    /// Stable Plan §3.8 machine-readable error code for policy-aware callers; none when the
    /// server or the settings are at fault, not the policy.
    pub const fn policy_error_code(&self) -> Option<crate::policy::PolicyErrorCode> {
        use crate::policy::PolicyErrorCode;
        Some(match self {
            Self::PolicyTargetChained | Self::PerAppTargetChained => {
                PolicyErrorCode::PolicyTargetChained
            }
            Self::PolicyTargetAmbiguous | Self::PolicyTargetMissingClient => {
                PolicyErrorCode::PolicyTargetAmbiguous
            }
            Self::PolicyReferenceMissing => PolicyErrorCode::PolicyReferenceMissing,
            Self::PolicyGroupUnsupported
            | Self::UnsupportedPolicyTarget
            | Self::PolicyTargetUnsupportedProtocol => PolicyErrorCode::PolicyRuntimeUnsupported,
            Self::PolicyGroupCycle => PolicyErrorCode::PolicyGroupCycle,
            Self::PolicyBudgetExceeded { .. } | Self::PolicyLimitExceeded { .. } => {
                PolicyErrorCode::PolicyBudgetExceeded
            }
            Self::PolicyDnsConflict(_) => PolicyErrorCode::PolicyDnsConflict,
            Self::UnsupportedPolicyVersion(_) => PolicyErrorCode::PolicyRuntimeUnsupported,
            Self::PolicyTargetMalformed | Self::InvalidPolicy(_) => PolicyErrorCode::PolicyInvalid,
            _ => return None,
        })
    }
}

pub(crate) fn policy_error_to_compile(err: crate::policy::PolicyError) -> CompileError {
    use crate::policy::{PolicyError, PolicyErrorCode};
    match err {
        PolicyError::UnsupportedVersion { version, .. } => {
            CompileError::UnsupportedPolicyVersion(version)
        }
        PolicyError::LimitExceeded { field, actual, max } => match field {
            "effectiveRouteModelBytes" | "routeModelBytes" => CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::EffectiveRouteModelBytes,
                actual: Some(actual as u64),
                allowed: max as u64,
            },
            "servers" => CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::AdditionalUniquePolicyServers,
                actual: Some(actual as u64),
                allowed: max as u64,
            },
            "reachablePolicyGroups" => CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::ReachablePolicyGroups,
                actual: Some(actual as u64),
                allowed: max as u64,
            },
            "membersPerReachableGroup" => CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::MembersPerReachableGroup,
                actual: Some(actual as u64),
                allowed: max as u64,
            },
            _ => CompileError::PolicyLimitExceeded {
                dimension: field,
                actual,
                allowed: max,
            },
        },
        PolicyError::ReferenceMissing(_) => CompileError::PolicyReferenceMissing,
        PolicyError::MemberUnavailable(_) => CompileError::PolicyTargetAmbiguous,
        PolicyError::InvalidField(field) => CompileError::InvalidPolicy(field),
        PolicyError::Code(PolicyErrorCode::PolicyTargetChained) => {
            CompileError::PolicyTargetChained
        }
        PolicyError::Code(PolicyErrorCode::PolicyTargetAmbiguous) => {
            CompileError::PolicyTargetAmbiguous
        }
        PolicyError::Code(PolicyErrorCode::PolicyGroupCycle) => CompileError::PolicyGroupCycle,
        PolicyError::Code(PolicyErrorCode::PolicyRuntimeUnsupported) => {
            CompileError::PolicyGroupUnsupported
        }
        PolicyError::Code(PolicyErrorCode::PolicyBudgetExceeded) => {
            CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::EffectiveRouteModelBytes,
                actual: None,
                allowed: crate::policy_budget::COMMON_MAX_ROUTE_MODEL_BYTES as u64,
            }
        }
        PolicyError::Code(PolicyErrorCode::PolicyDnsConflict) => {
            CompileError::PolicyDnsConflict("policy DNS conflict")
        }
        PolicyError::Code(_) => CompileError::InvalidPolicy("policy"),
    }
}

pub(crate) fn budget_error_to_compile(err: crate::policy_budget::BudgetError) -> CompileError {
    use crate::policy_budget::BudgetError;
    match err {
        BudgetError::Exceeded {
            dimension,
            actual,
            allowed,
        } => CompileError::PolicyBudgetExceeded {
            dimension,
            actual: Some(actual),
            allowed,
        },
        BudgetError::Overflow { dimension, allowed } => CompileError::PolicyBudgetExceeded {
            dimension,
            actual: None,
            allowed,
        },
        BudgetError::Policy(policy) => policy_error_to_compile(policy),
    }
}

fn build_hy2_proxy_outbound(
    endpoint: &CanonicalHy2Endpoint,
    authentication: &SecretMaterial,
    obfuscation_password: Option<&SecretMaterial>,
) -> Result<Value, CompileError> {
    if endpoint.schema_version != 1 {
        return Err(CompileError::SchemaVersion);
    }
    endpoint
        .secret_ref
        .validate()
        .map_err(|_| CompileError::SecretReference)?;
    if authentication.secret_ref != endpoint.secret_ref {
        return Err(CompileError::SecretReference);
    }
    if authentication.value.is_empty() {
        return Err(CompileError::EmptySecret);
    }

    let mut stream_settings = json!({
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": {
            "allowInsecure": false
        },
        "hysteriaSettings": {
            "version": 2,
            "auth": authentication.value
        }
    });
    let stream = stream_settings.as_object_mut().expect("JSON object");
    let tls = stream
        .get_mut("tlsSettings")
        .and_then(Value::as_object_mut)
        .expect("TLS object");
    if let Some(server_name) = &endpoint.server_name {
        tls.insert("serverName".to_owned(), json!(server_name));
    }
    if !endpoint.alpn.is_empty() {
        tls.insert("alpn".to_owned(), json!(endpoint.alpn));
    }
    if let Some(fingerprint) = &endpoint.fingerprint {
        tls.insert("fingerprint".to_owned(), json!(fingerprint));
    }

    if endpoint.port_hop.is_some()
        || endpoint.bandwidth.upload.is_some()
        || endpoint.bandwidth.download.is_some()
        || endpoint.obfuscation.is_some()
    {
        let mut final_mask = serde_json::Map::new();
        if endpoint.bandwidth.upload.is_some() || endpoint.bandwidth.download.is_some() {
            let mut quic = serde_json::Map::new();
            quic.insert("congestion".to_owned(), json!("brutal"));
            if let Some(upload) = &endpoint.bandwidth.upload {
                quic.insert("brutalUp".to_owned(), json!(upload));
            }
            if let Some(download) = &endpoint.bandwidth.download {
                quic.insert("brutalDown".to_owned(), json!(download));
            }
            final_mask.insert("quicParams".to_owned(), Value::Object(quic));
        }
        let mut udp_masks = Vec::new();
        if let Some(obfuscation) = &endpoint.obfuscation {
            let secret = obfuscation_password
                .filter(|secret| secret.secret_ref == obfuscation.password_ref)
                .filter(|secret| !secret.value.is_empty())
                .ok_or(CompileError::ObfuscationSecret)?;
            udp_masks.push(json!({
                "type": "salamander",
                "settings": {"password": secret.value}
            }));
        }
        if let Some(hop) = &endpoint.port_hop {
            // Hysteria hops from a new local socket too. The mask dials, and Xray
            // applies masks last to first with only the first allowed to dial.
            let mut settings = serde_json::Map::new();
            settings.insert("mode".to_owned(), json!("intervalLocal,intervalRemote"));
            if let Some(interval) = hop.interval_seconds {
                settings.insert("interval".to_owned(), json!(interval));
            }
            settings.insert("remotePorts".to_owned(), json!(hop.ports));
            udp_masks.push(json!({"type": "udphop", "settings": settings}));
        }
        if !udp_masks.is_empty() {
            final_mask.insert("udp".to_owned(), json!(udp_masks));
        }
        stream.insert("finalmask".to_owned(), Value::Object(final_mask));
    }

    Ok(json!({
        "tag": "elarni-proxy",
        "protocol": "hysteria",
        "settings": {
            "version": 2,
            "address": endpoint.host,
            "port": endpoint.port
        },
        "streamSettings": stream_settings
    }))
}

/// Structured warning emitted when a `SystemDomains` entry is suppressed because a definitely
/// protected policy rule takes precedence over local system DNS (Plan §2.5 F6, PR 21).
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDnsWarning {
    pub code: String,
    pub domain: String,
    pub rule_id: String,
}

/// Compiled v2 policy configuration paired with its validated [`PolicyManifest`],
/// [`PolicyBudgetReport`], and any structured DNS warnings (Plan §§2.5, 3.2, 3.5, PRs 09, 21).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledPolicyConfig {
    pub config: Vec<u8>,
    pub policy_manifest: crate::policy_manifest::PolicyManifest,
    pub budget: crate::policy_manifest::PolicyBudgetReport,
    pub dns_warnings: Vec<PolicyDnsWarning>,
}

pub fn compile_xray_config(request: &CompileRequest) -> Result<Vec<u8>, CompileError> {
    if request.endpoint.schema_version != 1 {
        return Err(CompileError::SchemaVersion);
    }
    if request.socks_port == 0 {
        return Err(CompileError::InvalidSocksPort);
    }
    let proxy_outbound = build_hy2_proxy_outbound(
        &request.endpoint,
        &request.authentication,
        request.obfuscation_password.as_ref(),
    )?;
    compile_server_config(
        proxy_outbound,
        &request.routes,
        None,
        request.socks_port,
        request.packet_backend,
        request.tun_mtu,
        &request.runtime,
    )
    .map(|(config, _, _, _)| config)
}

/// Compiles a standalone Hysteria2 endpoint under a compiled v2 route model, returning the
/// finalized [`PolicyManifest`] and [`PolicyBudgetReport`] alongside the exact compiled Xray JSON bytes.
#[allow(clippy::too_many_arguments)]
pub fn compile_xray_config_v2_with_manifest(
    endpoint: &CanonicalHy2Endpoint,
    authentication: &SecretMaterial,
    obfuscation_password: Option<&SecretMaterial>,
    routes_v2: &RouteModelV2,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &RuntimeOptions,
) -> Result<CompiledPolicyConfig, CompileError> {
    if endpoint.schema_version != 1 {
        return Err(CompileError::SchemaVersion);
    }
    if socks_port == 0 {
        return Err(CompileError::InvalidSocksPort);
    }
    let proxy_outbound = build_hy2_proxy_outbound(endpoint, authentication, obfuscation_password)?;
    let scaffold = routes_v2.dns_scaffold();
    let (config, policy_manifest, budget, dns_warnings) = compile_server_config(
        proxy_outbound,
        &scaffold,
        Some(routes_v2),
        socks_port,
        packet_backend,
        tun_mtu,
        runtime,
    )?;
    Ok(CompiledPolicyConfig {
        config,
        policy_manifest: policy_manifest.ok_or(CompileError::InvalidPolicy("policyManifest"))?,
        budget: budget.ok_or(CompileError::InvalidPolicy("policyManifest"))?,
        dns_warnings,
    })
}

/// One server's config. Fragmentation is best effort, as in `compile_profile`: a server that
/// cannot carry fragments connects without them; invalid fragment settings still fail.
#[allow(clippy::type_complexity)]
fn compile_server_config(
    proxy_outbound: Value,
    routes: &RouteModel,
    routes_v2: Option<&RouteModelV2>,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &RuntimeOptions,
) -> Result<
    (
        Vec<u8>,
        Option<crate::policy_manifest::PolicyManifest>,
        Option<crate::policy_manifest::PolicyBudgetReport>,
        Vec<PolicyDnsWarning>,
    ),
    CompileError,
> {
    let compile = |runtime: &RuntimeOptions| {
        compile_owned_config_internal(
            proxy_outbound.clone(),
            routes,
            routes_v2,
            socks_port,
            packet_backend,
            tun_mtu,
            runtime,
        )
    };
    match compile(runtime) {
        Err(CompileError::UnsupportedFragmentation) => {
            let mut unfragmented = runtime.clone();
            unfragmented.fragmentation_enabled = false;
            compile(&unfragmented)
        }
        result => result,
    }
}

pub fn compile_xray_outbound_config_with_options(
    mut outbound: Value,
    routes: &RouteModel,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &RuntimeOptions,
) -> Result<(Vec<u8>, String), CompileError> {
    if socks_port == 0 {
        return Err(CompileError::InvalidSocksPort);
    }
    let endpoint_host = normalize_client_outbound(&mut outbound)?;
    outbound["tag"] = json!("elarni-proxy");
    let (config, _, _, _) = compile_server_config(
        outbound,
        routes,
        None,
        socks_port,
        packet_backend,
        tun_mtu,
        runtime,
    )?;
    Ok((config, endpoint_host))
}

/// Compiles a standalone Xray outbound under a compiled v2 route model, returning the
/// finalized [`PolicyManifest`] and [`PolicyBudgetReport`] alongside the compiled config bytes and endpoint host.
pub fn compile_xray_outbound_config_v2_with_manifest(
    mut outbound: Value,
    routes_v2: &RouteModelV2,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &RuntimeOptions,
) -> Result<(CompiledPolicyConfig, String), CompileError> {
    if socks_port == 0 {
        return Err(CompileError::InvalidSocksPort);
    }
    let endpoint_host = normalize_client_outbound(&mut outbound)?;
    outbound["tag"] = json!("elarni-proxy");
    let scaffold = routes_v2.dns_scaffold();
    let (config, policy_manifest, budget, dns_warnings) = compile_server_config(
        outbound,
        &scaffold,
        Some(routes_v2),
        socks_port,
        packet_backend,
        tun_mtu,
        runtime,
    )?;
    Ok((
        CompiledPolicyConfig {
            config,
            policy_manifest: policy_manifest
                .ok_or(CompileError::InvalidPolicy("policyManifest"))?,
            budget: budget.ok_or(CompileError::InvalidPolicy("policyManifest"))?,
            dns_warnings,
        },
        endpoint_host,
    ))
}

/// Checks one client outbound and drops what a compiled config sets itself; returns its endpoint host.
fn normalize_client_outbound(outbound: &mut Value) -> Result<String, CompileError> {
    reject_ambiguous_keys(outbound)?;
    crate::profile::validate_provider_policy(outbound)?;
    normalize_legacy_reality_names(outbound)?;
    let object = outbound
        .as_object_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    const ALLOWED: &[&str] = &[
        "protocol",
        "sendThrough",
        "tag",
        "settings",
        "streamSettings",
        "proxySettings",
        "mux",
        "targetStrategy",
    ];
    if object.keys().any(|key| !ALLOWED.contains(&key.as_str()))
        || object
            .get("proxySettings")
            .is_some_and(|value| !value.is_null())
    {
        return Err(CompileError::InvalidOutbound);
    }
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .filter(|value| is_client_protocol(value))
        .ok_or(CompileError::InvalidOutbound)?
        .to_owned();
    let settings = object
        .get_mut("settings")
        .and_then(Value::as_object_mut)
        .ok_or(CompileError::InvalidOutbound)?;
    if protocol == "hysteria" && settings.get("version").and_then(Value::as_i64) != Some(2) {
        return Err(CompileError::InvalidOutbound);
    }
    if matches!(protocol.as_str(), "wireguard" | "amneziawg") {
        settings.insert("noKernelTun".to_owned(), json!(true));
    }
    let endpoint_host = outbound_host(settings).ok_or(CompileError::InvalidOutbound)?;
    object.remove("sendThrough");
    object.remove("proxySettings");
    Ok(endpoint_host)
}

pub(crate) fn normalize_legacy_reality_names(value: &mut Value) -> Result<(), CompileError> {
    match value {
        Value::Object(object) => {
            if let Some(reality) = object
                .get_mut("realitySettings")
                .and_then(Value::as_object_mut)
            {
                for key in ["target", "dest"] {
                    if reality.get(key).is_some_and(Value::is_null) {
                        reality.remove(key);
                    }
                }
                if let Some(server_names) = reality.remove("serverNames") {
                    let current_name = reality
                        .get("serverName")
                        .and_then(Value::as_str)
                        .filter(|name| !name.is_empty());
                    if current_name.is_none() && !server_names.is_null() {
                        let legacy_name = server_names
                            .as_array()
                            .and_then(|names| names.first())
                            .and_then(Value::as_str)
                            .filter(|name| !name.is_empty())
                            .ok_or(CompileError::InvalidOutbound)?;
                        reality.insert("serverName".to_owned(), json!(legacy_name));
                    }
                }
            }
            for child in object.values_mut() {
                normalize_legacy_reality_names(child)?;
            }
        }
        Value::Array(values) => {
            for child in values {
                normalize_legacy_reality_names(child)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn is_client_protocol(protocol: &str) -> bool {
    crate::profile::provider_policy_lists()
        .client_proxy_protocols
        .contains(protocol)
}

pub(crate) fn outbound_host(settings: &serde_json::Map<String, Value>) -> Option<String> {
    let server = if settings.get("address").is_some_and(Value::is_string) {
        settings
    } else if let Some(servers) = settings.get("vnext").or_else(|| settings.get("servers")) {
        let servers = servers.as_array()?;
        if servers.len() != 1 {
            return None;
        }
        servers.first()?.as_object()?
    } else {
        let endpoint = settings
            .get("peers")?
            .as_array()?
            .first()?
            .get("endpoint")?
            .as_str()?;
        let url = url::Url::parse(&format!("udp://{endpoint}")).ok()?;
        url.port().filter(|port| *port != 0)?;
        return url
            .host_str()
            .map(|host| host.trim_matches(['[', ']']).to_owned());
    };
    server
        .get("port")?
        .as_u64()
        .filter(|port| (1..=65535).contains(port))?;
    server
        .get("address")?
        .as_str()
        .filter(|host| {
            !host.is_empty() && host.len() <= 253 && !host.chars().any(char::is_whitespace)
        })
        .map(|host| server_host(host).to_owned())
}

/// Older imports stored an IPv6 server as "[2001:db8::1]"; Xray strips the brackets itself,
/// but the platform resolves any host that is not an IP literal.
pub(crate) fn server_host(address: &str) -> &str {
    address
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
        .unwrap_or(address)
}

/// Xray fields this crate finds, strips or validates by their exact spelling.
const CHECKED_KEYS: &[&str] = &[
    "address",
    "alpn",
    "balancerTag",
    "balancers",
    "burstObservatory",
    "connectivity",
    "customSockopt",
    "dest",
    "destination",
    "dialerProxy",
    "dns",
    "domainStrategy",
    "downloadSettings",
    "echConfigList",
    "echSockopt",
    "endpoint",
    "extra",
    "fallbackTag",
    "finalmask",
    "flow",
    "grpcSettings",
    "headers",
    "hosts",
    "httpMethod",
    "httpupgradeSettings",
    "inboundTag",
    "inbounds",
    "interface",
    "interval",
    "ip",
    "method",
    "mux",
    "network",
    "noKernelTun",
    "observatory",
    "outboundTag",
    "outbounds",
    "peers",
    "penetrate",
    "pingConfig",
    "port",
    "ports",
    "probeInterval",
    "probeURL",
    "protocol",
    "proxySettings",
    "quicParams",
    "realitySettings",
    "redirect",
    "reverse",
    "routing",
    "ruleTag",
    "rules",
    "sampling",
    "script",
    "security",
    "selector",
    "sendThrough",
    "serverName",
    "serverNames",
    "servers",
    "settings",
    "skipFallback",
    "sockopt",
    "splithttpSettings",
    "streamSettings",
    "subjectSelector",
    "systemLookup",
    "tag",
    "target",
    "targetStrategy",
    "tcp",
    "timeout",
    "tlsSettings",
    "tproxy",
    "transportLayer",
    "type",
    "udp",
    "udpHop",
    "useSystemHosts",
    "users",
    "vnext",
    "wsSettings",
    "xdriveSettings",
    "xhttpSettings",
];

/// Xray's encoding/json matches keys case-insensitively, also folds U+017F to s
/// and U+212A to k, and lets the last duplicate win. Provider JSON whose keys Xray
/// would read differently from this crate's exact-key checks is rejected.
/// Arbitrary key maps (`headers`, `hosts`) preserve their own key casing while still
/// rejecting non-ASCII-to-ASCII folding and duplicate folded keys.
pub(crate) fn reject_ambiguous_keys(value: &Value) -> Result<(), CompileError> {
    reject_ambiguous_keys_in(value, false)
}

fn reject_ambiguous_keys_in(value: &Value, in_arbitrary_map: bool) -> Result<(), CompileError> {
    match value {
        Value::Object(object) => {
            let mut seen = std::collections::BTreeSet::new();
            for (key, child) in object {
                let folded = crate::policy_manifest::fold_key(key);
                let miscased = !in_arbitrary_map
                    && CHECKED_KEYS
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(key) && name != key);
                if (!key.is_ascii() && folded.is_ascii())
                    || miscased
                    || !seen.insert(folded.clone())
                    || (!in_arbitrary_map && folded == "script" && !child.is_null() && child != "")
                {
                    return Err(CompileError::InvalidOutbound);
                }
                let child_is_arbitrary =
                    in_arbitrary_map || matches!(folded.as_str(), "headers" | "hosts");
                reject_ambiguous_keys_in(child, child_is_arbitrary)?;
            }
        }
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| reject_ambiguous_keys_in(item, in_arbitrary_map))?,
        _ => {}
    }
    Ok(())
}

/// VLESS reverse lets the server open connections into this device; a client
/// never needs it, so provider settings cannot enable it.
pub(crate) fn strip_vless_reverse(outbound: &mut Value) {
    if outbound["protocol"] != "vless" {
        return;
    }
    let Some(settings) = outbound.get_mut("settings").and_then(Value::as_object_mut) else {
        return;
    };
    settings.remove("reverse");
    for server in settings
        .get_mut("vnext")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        for user in server
            .get_mut("users")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(user) = user.as_object_mut() {
                user.remove("reverse");
            }
        }
    }
}

fn has_vless_flow(outbound: &Value) -> bool {
    let flow = |value: &Value| value["flow"].as_str().is_some_and(|flow| !flow.is_empty());
    let settings = &outbound["settings"];
    flow(settings)
        || settings["vnext"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|server| server["users"].as_array().into_iter().flatten().any(flow))
}

/// Puts the hello the user chose on a server's streams that send a TLS hello over TCP: its
/// stream and XHTTP's separate download stream. QUIC and cleartext streams have none.
pub(crate) fn apply_tls_fingerprint(outbound: &mut Value, runtime: &RuntimeOptions) {
    let Some(name) = runtime.tls_fingerprint.xray_name() else {
        return;
    };
    if outbound["protocol"].as_str().is_none_or(|protocol| {
        !is_client_protocol(protocol)
            || matches!(
                protocol,
                "hysteria" | "tuic" | "shadowquic" | "wireguard" | "amneziawg"
            )
    }) {
        return;
    }
    let mut paths = vec!["/streamSettings".to_owned()];
    if let Some((_, path)) =
        crate::profile::download_settings(&outbound["streamSettings"], "/streamSettings")
    {
        paths.push(path);
    }
    for path in paths {
        let Some(stream) = outbound.pointer_mut(&path).and_then(Value::as_object_mut) else {
            continue;
        };
        let network = stream
            .get("method")
            .filter(|value| !value.is_null())
            .or_else(|| stream.get("network"))
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if !matches!(
            network.as_str(),
            "tcp"
                | "raw"
                | "ws"
                | "websocket"
                | "grpc"
                | "gun"
                | "httpupgrade"
                | "xhttp"
                | "splithttp"
        ) {
            continue;
        }
        let security = stream
            .get("security")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let settings = match security.as_str() {
            "tls" => {
                let tls = stream.entry("tlsSettings").or_insert_with(|| json!({}));
                if tls.is_null() {
                    *tls = json!({});
                }
                // XHTTP with only h3 in its ALPN runs over QUIC.
                if tls.get("alpn") == Some(&json!(["h3"])) {
                    continue;
                }
                tls
            }
            "reality" => match stream.get_mut("realitySettings") {
                Some(reality) => reality,
                None => continue,
            },
            _ => continue,
        };
        if let Some(settings) = settings.as_object_mut() {
            settings.insert("fingerprint".to_owned(), json!(name));
        }
    }
}

/// Validates an ASCII single number or `low-high` fragmentation range within `min..=max`
/// and at most 11 bytes (`"65535-65535"`). Shared by `compiler.rs` and `settings.rs`.
pub(crate) fn valid_fragment_range(value: &str, min: u16, max: u16) -> bool {
    if value.len() > 11 {
        return false;
    }
    let parts: Vec<_> = value.split('-').collect();
    if parts.is_empty()
        || parts.len() > 2
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    match (
        parts[0].parse::<u16>(),
        parts[parts.len() - 1].parse::<u16>(),
    ) {
        (Ok(low), Ok(high)) => low >= min && low <= high && high <= max,
        _ => false,
    }
}

pub(crate) fn apply_outbound_runtime(
    proxy_outbound: &mut Value,
    runtime: &RuntimeOptions,
    fragment_tag: &str,
) -> Result<Option<Value>, CompileError> {
    if (runtime.fragment_packets != "tlshello"
        && !valid_fragment_range(&runtime.fragment_packets, 1, 65535))
        || !valid_fragment_range(&runtime.fragment_length, 1, 65535)
        || !valid_fragment_range(&runtime.fragment_interval, 0, 1000)
    {
        return Err(CompileError::InvalidFragmentation);
    }
    let fragment_outbound = if runtime.fragmentation_enabled {
        if proxy_outbound["protocol"] != "vless"
            || proxy_outbound
                .pointer("/proxySettings/tag")
                .and_then(Value::as_str)
                .is_some_and(|tag| !tag.is_empty())
        {
            return Err(CompileError::UnsupportedFragmentation);
        }
        let mut paths = vec!["/streamSettings".to_owned()];
        if let Some((_, path)) =
            crate::profile::download_settings(&proxy_outbound["streamSettings"], "/streamSettings")
        {
            paths.push(path);
        }
        let penetrate =
            proxy_outbound.pointer("/streamSettings/sockopt/penetrate") == Some(&Value::Bool(true));
        for path in paths {
            let stream = proxy_outbound
                .pointer_mut(&path)
                .and_then(Value::as_object_mut)
                .ok_or(CompileError::UnsupportedFragmentation)?;
            let network = stream
                .get("method")
                .filter(|value| !value.is_null())
                .or_else(|| stream.get("network"))
                .and_then(Value::as_str)
                .unwrap_or("tcp")
                .to_ascii_lowercase();
            let security = stream
                .get("security")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let xhttp = matches!(network.as_str(), "xhttp" | "splithttp");
            if (!matches!(network.as_str(), "tcp" | "raw") && !xhttp)
                || !matches!(security.as_str(), "tls" | "reality")
                || (xhttp
                    && security == "tls"
                    && stream.get("tlsSettings").and_then(|tls| tls.get("alpn"))
                        == Some(&json!(["h3"])))
            {
                return Err(CompileError::UnsupportedFragmentation);
            }
            // XHTTP can use a separate download connection; penetrate makes it
            // inherit the upload socket options instead.
            if penetrate && path != "/streamSettings" {
                continue;
            }
            let socket = stream.entry("sockopt").or_insert_with(|| json!({}));
            if socket.is_null() {
                *socket = json!({});
            }
            let socket = socket
                .as_object_mut()
                .ok_or(CompileError::UnsupportedFragmentation)?;
            if socket
                .get("dialerProxy")
                .is_some_and(|value| !value.is_null() && value != "")
            {
                return Err(CompileError::UnsupportedFragmentation);
            }
            socket.insert("dialerProxy".to_owned(), json!(fragment_tag));
        }
        Some(json!({
            "tag": fragment_tag, "protocol": "freedom",
            "settings": {
                "domainStrategy": target_strategy(runtime.preferred_ip),
                "fragment": {"packets": runtime.fragment_packets, "length": runtime.fragment_length, "interval": runtime.fragment_interval}
            }
        }))
    } else {
        None
    };
    if proxy_outbound["protocol"] == "vless" && proxy_outbound.get("mux").is_none_or(Value::is_null)
    {
        // Vision servers break mux connections that carry TCP.
        let enabled = runtime.mux_enabled && !has_vless_flow(proxy_outbound);
        proxy_outbound["mux"] = json!({"enabled": enabled});
    }
    Ok(fragment_outbound)
}

/// Xray answers only A and AAAA itself. Other lookups go to the first resolver with an
/// address, along the route of Xray's own queries: the forward loopback re-enters as its
/// DNS tag. HTTPS records stay empty because their address hints bypass FakeDNS. An empty
/// network keeps each query's own, so a TCP retry of a truncated answer is not truncated again.
///
/// Automatic follows the server: with `checkIPv6` the outbound finds out whether the route of
/// the apps reaches public IPv6, and leaves public addresses out of AAAA answers while it does
/// not. A server without IPv6 would only drop what apps send to them.
pub(crate) fn dns_forward_settings(servers: &Value, preferred_ip: PreferredIp) -> Value {
    let (address, port, network) = servers
        .as_array()
        .into_iter()
        .flatten()
        .find_map(dns_forward_target)
        .unwrap_or_else(|| ("1.1.1.1".to_owned(), 53, ""));
    let mut settings = json!({"address": address, "port": port, "network": network, "rules": [
        {"action": "hijack", "qType": "1,28"},
        {"action": "return", "qType": "64,65"},
        {"action": "direct"}
    ]});
    if preferred_ip == PreferredIp::Automatic {
        settings["checkIPv6"] = json!(true);
    }
    settings
}

/// Policy v2 variant of [`dns_forward_settings`] (Plan §2.5 F6, PR 21): never invents an
/// unconfigured plaintext `1.1.1.1:53` resolver when no configured plain/TCP forwarding IP exists
/// (e.g., named-DoH-only configurations). Returns `TXT` alongside `HTTPS`/`SVCB` and all other
/// non-A/AAAA record types by default in that case.
pub(crate) fn dns_forward_settings_v2(
    servers: &Value,
    preferred_ip: PreferredIp,
    force_tcp: bool,
) -> Value {
    let mut settings = if let Some((address, port, mut network)) = servers
        .as_array()
        .into_iter()
        .flatten()
        .find_map(dns_forward_target)
    {
        if force_tcp && network.is_empty() {
            network = "tcp";
        }
        json!({"address": address, "port": port, "network": network, "rules": [
            {"action": "hijack", "qType": "1,28"},
            {"action": "return", "qType": "64,65"},
            {"action": "direct"}
        ]})
    } else {
        json!({"rules": [
            {"action": "hijack", "qType": "1,28"},
            {"action": "return"}
        ]})
    };
    if preferred_ip == PreferredIp::Automatic {
        settings["checkIPv6"] = json!(true);
    }
    settings
}

// A server's IP address, or the IP host of a DoH or DoQ URL on port 53, where the public
// resolvers that serve those by IP also answer. One that skips fallback serves only its domains; the
// core asks the first of them for any name when it has no other, but forwards nothing there.
pub(crate) fn dns_forward_target(server: &Value) -> Option<(String, u16, &'static str)> {
    if server["skipFallback"] == true {
        return None;
    }
    let address = (server.as_str().or_else(|| server["address"].as_str())?).trim();
    if let Ok(ip) = address.parse::<IpAddr>() {
        let port = server["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .unwrap_or(53);
        return Some((ip.to_string(), port, ""));
    }
    let url = url::Url::parse(address).ok()?;
    // Hosts of schemes such as tcp:// stay opaque text in the URL parser.
    let ip = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()?;
    if url.scheme().starts_with("tcp") {
        return Some((ip.to_string(), url.port().unwrap_or(53), "tcp"));
    }
    Some((ip.to_string(), 53, ""))
}

/// The fields Custom DNS holds: a routing profile's DNS fields, nothing of its rules.
pub(crate) const CUSTOM_DNS_FIELDS: [&str; 10] = [
    "DnsLookups",
    "RemoteDNSType",
    "RemoteDNSDomain",
    "RemoteDNSIP",
    "DomesticDNSType",
    "DomesticDNSDomain",
    "DomesticDNSIP",
    "DomesticDNSDomains",
    "DnsHosts",
    "FakeDNS",
];

/// Whether a compiled `DnsHosts` key satisfies Xray's static-host key bounds.
pub(crate) fn valid_static_host_key(domain: &str) -> bool {
    !domain.is_empty() && domain.len() <= 253 && domain.is_ascii()
}

/// The unbracketed host of an HTTPS DoH URL, matching the key pinned in `static_hosts`.
pub(crate) fn doh_url_host(url: &url::Url) -> Option<&str> {
    (url.scheme() == "https")
        .then(|| url.host_str())
        .flatten()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
}

/// Whether a site rule references an external or built-in geodata list, which Custom DNS forbids.
pub(crate) fn is_geodata_site(site: &str) -> bool {
    let s = site.trim_start_matches('!').to_ascii_lowercase();
    "geosite: geoip: ext: ext-ip: ext-site: ext-domain:"
        .split_whitespace()
        .any(|p| s.starts_with(p))
}

/// Custom DNS read as a routing profile's DNS fields are, with their defaults and checks. It holds
/// DNS fields only, and neither its sites nor its fixed names refer to a geodata list: no profile's
/// files stand behind them. A fixed name is checked as Xray reads a site rule.
pub(crate) fn custom_dns_route_model(
    custom: &Value,
) -> Result<crate::model::RouteModel, CompileError> {
    let fields = custom.as_object().ok_or(CompileError::InvalidDns)?;
    let site =
        |site: &str| is_geodata_site(site) || unreadable_geodata(site) || invalid_regexp(site);
    if fields
        .keys()
        .any(|key| !CUSTOM_DNS_FIELDS.contains(&key.as_str()))
        || fields
            .get("DomesticDNSDomains")
            .and_then(Value::as_array)
            .is_some_and(|sites| sites.iter().filter_map(Value::as_str).any(is_geodata_site))
        // Ordered lookups' resolvers: no downloaded list and no geodata site either.
        || fields
            .get("DnsLookups")
            .and_then(|lookups| lookups.get("Resolvers"))
            .and_then(Value::as_array)
            .is_some_and(|resolvers| {
                resolvers.iter().any(|resolver| {
                    resolver
                        .get("Lists")
                        .and_then(Value::as_array)
                        .is_some_and(|lists| !lists.is_empty())
                        || resolver
                            .get("Domains")
                            .and_then(Value::as_array)
                            .is_some_and(|sites| {
                                sites.iter().filter_map(Value::as_str).any(is_geodata_site)
                            })
                })
            })
        || fields
            .get("DnsHosts")
            .and_then(Value::as_object)
            // Xray gets each fixed name in lower case.
            .is_some_and(|hosts| hosts.keys().any(|name| site(&name.to_ascii_lowercase())))
    {
        return Err(CompileError::InvalidDns);
    }
    serde_json::from_value::<crate::routing::HappRoutingProfile>(custom.clone())
        .map_err(|_| CompileError::InvalidDns)?
        .to_route_model()
        .map_err(|_| CompileError::InvalidDns)
}

/// Custom DNS checked as the tunnel reads it before it is saved: a config is compiled with it, as
/// [`validate_routing_model`] does for a profile, so whatever the compiler refuses is refused here.
pub(crate) fn validate_custom_dns(custom: &Value) -> Result<(), CompileError> {
    let runtime = RuntimeOptions {
        profile_dns_mode: crate::model::ProfileDnsMode::Custom,
        custom_dns: Some(custom.clone()),
        ..RuntimeOptions::default()
    };
    // Its own route model stands in for a profile's: Custom's resolvers replace its DNS anyway.
    let routes = custom_dns_route_model(custom)?;
    compile_owned_config(
        json!({"protocol": "blackhole", "settings": {}}),
        &routes,
        1080,
        PacketBackend::NativeTun2Proxy,
        1500,
        &runtime,
    )
    .map(|_| ())
    .map_err(|_| CompileError::InvalidDns)
}

/// The resolvers of Custom DNS while it is chosen; `None` for any other choice, and for Custom
/// without resolvers, which the app's default resolver stands in for.
pub(crate) fn custom_dns_routes(
    runtime: &RuntimeOptions,
) -> Result<Option<crate::model::RouteModel>, CompileError> {
    if runtime.profile_dns_mode != crate::model::ProfileDnsMode::Custom {
        return Ok(None);
    }
    runtime
        .custom_dns
        .as_ref()
        .map(custom_dns_route_model)
        .transpose()
}

pub(crate) fn compile_owned_config(
    proxy_outbound: Value,
    routes: &RouteModel,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &RuntimeOptions,
) -> Result<Vec<u8>, CompileError> {
    compile_owned_config_internal(
        proxy_outbound,
        routes,
        None,
        socks_port,
        packet_backend,
        tun_mtu,
        runtime,
    )
    .map(|(config, _, _, _)| config)
}

#[allow(clippy::type_complexity)]
fn compile_owned_config_internal(
    mut proxy_outbound: Value,
    routes: &RouteModel,
    routes_v2: Option<&RouteModelV2>,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &RuntimeOptions,
) -> Result<
    (
        Vec<u8>,
        Option<crate::policy_manifest::PolicyManifest>,
        Option<crate::policy_manifest::PolicyBudgetReport>,
        Vec<PolicyDnsWarning>,
    ),
    CompileError,
> {
    if let Some(v2) = routes_v2 {
        crate::policy::validate_policy_routing_structure(v2, runtime.policy_routing.as_ref())
            .map_err(policy_error_to_compile)?;
        if let Some(pr) = &runtime.policy_routing {
            check_policy_input_budget(&proxy_outbound, v2, runtime, pr.budget_class)?;
        }
    } else if runtime.policy_routing.is_some() {
        return Err(CompileError::InvalidPolicy("routesV2"));
    }
    let mut default_dns_routes;
    let routes = if let Some(custom) = custom_dns_routes(runtime)? {
        // Custom DNS takes the resolvers alone: the rules, the fallback and the hosts stay the
        // profile's, and Custom's own hosts join them, answering for a name both list.
        default_dns_routes = routes.clone();
        default_dns_routes.dns_servers = custom.dns_servers;
        default_dns_routes.dns_policy = custom.dns_policy;
        default_dns_routes.fake_dns = custom.fake_dns;
        default_dns_routes.static_hosts.extend(custom.static_hosts);
        &default_dns_routes
    } else if runtime.use_dns_from_json
        && runtime.profile_dns_mode != crate::model::ProfileDnsMode::Custom
    {
        routes
    } else {
        default_dns_routes = routes.clone();
        default_dns_routes.dns_servers = vec!["1.1.1.1".to_owned()];
        default_dns_routes.dns_policy = None;
        default_dns_routes.fake_dns = false;
        &default_dns_routes
    };
    strip_vless_reverse(&mut proxy_outbound);
    apply_tls_fingerprint(&mut proxy_outbound, runtime);
    let fragment_outbound =
        apply_outbound_runtime(&mut proxy_outbound, runtime, "elarni-fragment")?;
    if !(1280..=9000).contains(&tun_mtu) {
        return Err(CompileError::InvalidTunMtu);
    }
    crate::routing::validate_effective_targets(routes).map_err(|_| CompileError::InvalidRoute)?;
    let mut routing_rules = if routes_v2.is_some() {
        Vec::new()
    } else {
        compile_routes(&routes.rules, routes.fallback_action)?
    };
    let mut dns_servers = routes
        .dns_servers
        .iter()
        .map(|server| {
            validate_dns_resolver_address(server, false)?;
            Ok(json!(dns_server_text(server)))
        })
        .collect::<Result<Vec<_>, CompileError>>()?;
    if dns_servers.is_empty() || dns_servers.len() > 4 {
        return Err(CompileError::InvalidDns);
    }
    if routes.static_hosts.len() > crate::routing::MAX_DNS_HOSTS {
        return Err(CompileError::InvalidStaticHost);
    }
    let mut static_hosts = routes
        .static_hosts
        .iter()
        .map(|(domain, addresses)| {
            if !valid_static_host_key(domain) || addresses.is_empty() || addresses.len() > 4 {
                return Err(CompileError::InvalidStaticHost);
            }
            let addresses = addresses
                .iter()
                .map(|address| {
                    address
                        .parse::<IpAddr>()
                        .map(|_| address.clone())
                        .map_err(|_| CompileError::InvalidStaticHost)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((domain.to_ascii_lowercase(), json!(addresses)))
        })
        .collect::<Result<serde_json::Map<String, Value>, _>>()?;

    let mut dns_bootstrap_outbounds = Vec::new();
    // The resolver asked first for the names no resolver has as its own: it alone takes the
    // server whatever the rules say, and Fake DNS asks it for the names that keep their address.
    let mut primary = 0;
    let mut system_domains = Vec::new();
    let mut dns_warnings = Vec::new();
    if let Some(policy) = &routes.dns_policy {
        dns_servers.clear();
        let lookups = policy.ordered();
        if lookups.is_empty() || lookups.len() > crate::routing::MAX_DNS_LOOKUPS {
            return Err(CompileError::InvalidDns);
        }
        primary = lookups
            .iter()
            .position(|lookup| lookup.domains.is_none())
            .ok_or(CompileError::InvalidDns)?;
        if policy.system_domains.len() > crate::routing::MAX_SYSTEM_DNS_NAMES
            || policy.system_domains.iter().any(|name| {
                crate::dns_names::parse_dns_name(name).is_none_or(|parsed| &parsed.key() != name)
            })
        {
            return Err(CompileError::InvalidDns);
        }
        if !runtime.system_dns_unavailable {
            if let Some(v2) = routes_v2 {
                let (filtered, warnings) =
                    resolve_system_domains_v2(v2, &policy.system_domains, false)?;
                system_domains = filtered;
                dns_warnings = warnings;
            } else {
                system_domains.clone_from(&policy.system_domains);
            }
        }
        for (index, lookup) in lookups.iter().enumerate() {
            let resolver = &crate::model::DnsResolver {
                address: dns_server_text(&lookup.address),
                bootstrap_ips: lookup.bootstrap_ips.clone(),
            };
            let url = valid_doh_dns_server(&resolver.address);
            let tcp_dns = valid_tcp_dns_server(&resolver.address);
            validate_dns_resolver_address(&resolver.address, false)?;
            if tcp_dns.is_some() && !resolver.bootstrap_ips.is_empty() {
                return Err(CompileError::InvalidDns);
            }
            // Without a bootstrap IP the proxy resolves a DoH server's name; any
            // other route would make Xray's DNS resolve that name through itself.
            let named_doh = url.as_ref().is_some_and(|url| {
                url.scheme() == "https" && matches!(url.host(), Some(url::Host::Domain(_)))
            });
            if !resolver.bootstrap_ips.is_empty() || named_doh {
                let host = url
                    .as_ref()
                    .and_then(doh_url_host)
                    .ok_or(CompileError::InvalidDns)?;
                let port = url
                    .as_ref()
                    .and_then(|url| url.port_or_known_default())
                    .ok_or(CompileError::InvalidDns)?;
                let mut settings = json!({"domainStrategy": "AsIs"});
                if !resolver.bootstrap_ips.is_empty() {
                    if resolver.bootstrap_ips.len() != 1
                        || resolver
                            .bootstrap_ips
                            .iter()
                            .any(|ip| ip.parse::<IpAddr>().is_err())
                    {
                        return Err(CompileError::InvalidDns);
                    }
                    let addresses = json!(resolver.bootstrap_ips);
                    if static_hosts
                        .get(host)
                        .is_some_and(|existing| existing != &addresses)
                    {
                        return Err(CompileError::InvalidDns);
                    }
                    static_hosts.insert(host.to_owned(), addresses);
                    let address = resolver.bootstrap_ips[0]
                        .parse::<IpAddr>()
                        .map_err(|_| CompileError::InvalidDns)?;
                    settings["redirect"] =
                        json!(std::net::SocketAddr::new(address, port).to_string());
                }
                let tag = format!("elarni-dns-bootstrap-{index}");
                dns_bootstrap_outbounds.push(json!({
                    "tag": tag,
                    "protocol": "freedom",
                    "settings": settings,
                    "targetStrategy": "AsIs",
                    "streamSettings": {"sockopt": {"dialerProxy": "elarni-proxy"}}
                }));
                let mut bootstrap_rule = json!({
                    "type": "field", "network": "tcp", "port": port,
                    "inboundTag": ["elarni-dns-client"],
                    "outboundTag": tag
                });
                if host.parse::<IpAddr>().is_ok() {
                    bootstrap_rule["ip"] = json!([host]);
                } else {
                    bootstrap_rule["domain"] = json!([format!("full:{host}")]);
                }
                routing_rules.insert(dns_bootstrap_outbounds.len() - 1, bootstrap_rule);
            }
            let mut server = json!({"address": resolver.address});
            if index == primary {
                // Xray waits 4 s for a stalled resolver before the next one or an answer.
                server["timeoutMs"] = json!(2000);
            }
            if index == primary || (routes_v2.is_some() && lookup.domains.is_none()) {
                // Like DoH above, general resolvers' own queries take the proxy whatever the
                // fallback (including secondary general fallbacks in v2); an HTTP proxy carries
                // no UDP.
                if let Some((tcp_ip, tcp_port)) = tcp_dns {
                    routing_rules.insert(
                        0,
                        json!({
                            "type": "field", "network": "tcp", "port": tcp_port,
                            "inboundTag": ["elarni-dns-client"],
                            "ip": [tcp_ip.to_string()], "outboundTag": "elarni-proxy"
                        }),
                    );
                    if routes_v2.is_some() && proxy_outbound["protocol"] == "http" {
                        routing_rules.insert(
                            0,
                            json!({
                                "type": "field", "network": "udp", "port": tcp_port,
                                "inboundTag": ["elarni-dns-client"],
                                "ip": [tcp_ip.to_string()], "outboundTag": "elarni-block"
                            }),
                        );
                    }
                } else if resolver.address.parse::<IpAddr>().is_ok()
                    && proxy_outbound["protocol"] != "http"
                {
                    routing_rules.insert(
                        0,
                        json!({
                            "type": "field", "network": "tcp,udp", "port": 53,
                            "inboundTag": ["elarni-dns-client"],
                            "ip": [resolver.address], "outboundTag": "elarni-proxy"
                        }),
                    );
                } else if let Some(url) = url.as_ref()
                    && let Some(host) =
                        doh_url_host(url).filter(|host| host.parse::<IpAddr>().is_ok())
                    && let Some(port) = url.port_or_known_default()
                {
                    if resolver.bootstrap_ips.is_empty() {
                        routing_rules.insert(
                            0,
                            json!({
                                "type": "field", "network": "tcp", "port": port,
                                "inboundTag": ["elarni-dns-client"],
                                "ip": [host], "outboundTag": "elarni-proxy"
                            }),
                        );
                    }
                    // The DNS outbound forwards non-A/AAAA record types (MX, TXT, SRV) to the
                    // IP-literal DoH resolver on port 53 via elarni-dns-client; bind that
                    // destination and transport to the proxy too.
                    let fwd_net = if proxy_outbound["protocol"] == "http" {
                        "tcp"
                    } else {
                        "tcp,udp"
                    };
                    if port != 53 || fwd_net != "tcp" || !resolver.bootstrap_ips.is_empty() {
                        routing_rules.insert(
                            0,
                            json!({
                                "type": "field", "network": fwd_net, "port": 53,
                                "inboundTag": ["elarni-dns-client"],
                                "ip": [host], "outboundTag": "elarni-proxy"
                            }),
                        );
                    }
                    if routes_v2.is_some() && proxy_outbound["protocol"] == "http" {
                        routing_rules.insert(
                            0,
                            json!({
                                "type": "field", "network": "udp", "port": 53,
                                "inboundTag": ["elarni-dns-client"],
                                "ip": [host], "outboundTag": "elarni-block"
                            }),
                        );
                    }
                }
            }
            if let Some(domains) = &lookup.domains {
                if domains.len() > crate::routing::MAX_ROUTING_TARGETS
                    || domains.iter().any(|domain| {
                        domain.is_empty()
                            || domain.len() > 512
                            || unreadable_geodata(domain)
                            || invalid_regexp(domain)
                            || domain.chars().any(char::is_whitespace)
                            || domain.parse::<IpAddr>().is_ok()
                            || domain.contains('/')
                    })
                {
                    return Err(CompileError::InvalidDns);
                }
                server["domains"] = json!(domains);
                server["skipFallback"] = json!(true);
            }
            dns_servers.push(server);
        }
        // Legacy v1 only: when no policy server carries an IP (e.g., named remote DoH with
        // skipFallback domestic or named domestic DoH), dns_forward_settings falls back to
        // 1.1.1.1:53; pin it to proxy. Policy v2 returns non-A/AAAA without inventing 1.1.1.1:53.
        if routes_v2.is_none() && dns_servers.iter().find_map(dns_forward_target).is_none() {
            let fwd_net = if proxy_outbound["protocol"] == "http" {
                "tcp"
            } else {
                "tcp,udp"
            };
            routing_rules.insert(
                0,
                json!({
                    "type": "field", "network": fwd_net, "port": 53,
                    "inboundTag": ["elarni-dns-client"],
                    "ip": ["1.1.1.1"], "outboundTag": "elarni-proxy"
                }),
            );
        }
    }

    if routes.fake_dns {
        // The first resolver again, for the names that keep their real address. It ends the query:
        // a name it cannot find is not found, not given a fake address by the next server.
        let mut real = match &dns_servers[primary] {
            Value::String(address) => json!({"address": address}),
            server => server.clone(),
        };
        real["domains"] = json!(FAKE_DNS_REAL_NAMES);
        real["skipFallback"] = json!(true);
        real["finalQuery"] = json!(true);
        dns_servers.push(real);
        dns_servers.insert(0, json!("fakedns"));
    }
    let domain_strategy = match routes.domain_strategy.unwrap_or(RouteDomainStrategy::AsIs) {
        RouteDomainStrategy::AsIs => "AsIs",
        RouteDomainStrategy::IpIfNonMatch => "IPIfNonMatch",
        RouteDomainStrategy::IpOnDemand => "IPOnDemand",
    };
    if !(30..=3_600).contains(&runtime.connection_idle_seconds) {
        return Err(CompileError::InvalidConnectionIdle);
    }
    let sniffing = if routes.fake_dns {
        crate::profile::fake_dns_sniffing()
    } else {
        json!({"enabled": runtime.sniffing_enabled, "destOverride": ["http", "tls", "quic"], "routeOnly": true})
    };

    if runtime.allow_lan && runtime.inbound_auth.is_none() {
        return Err(CompileError::InvalidInbound);
    }
    if runtime.inbound_auth.as_ref().is_some_and(|auth| {
        !(1..=255).contains(&auth.username.len()) || !(1..=255).contains(&auth.password.len())
    }) {
        return Err(CompileError::InvalidInbound);
    }
    let listen = if runtime.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut socks_settings = json!({"auth": "noauth", "udp": true});
    let mut http_settings = json!({});
    if let Some(auth) = &runtime.inbound_auth {
        let accounts = json!([{"user": auth.username, "pass": auth.password}]);
        socks_settings["auth"] = json!("password");
        socks_settings["accounts"] = accounts.clone();
        http_settings["accounts"] = accounts;
    }
    // Only the Apple packet bridge asks for this: it sends every destination of an app socket through
    // one UDP association, and the core keeps such an association as one socket with one public port,
    // as its TUN does. Other SOCKS clients (proxy-only mode) keep the stock UDP handling.
    if runtime.udp_socket_flows {
        socks_settings["udpSocketFlows"] = json!(true);
    }
    let socks_inbound = json!({
            "tag": "elarni-socks",
            "listen": listen,
            "port": socks_port,
            "protocol": "socks",
            "settings": socks_settings,
            "sniffing": sniffing
    });
    let mut inbounds = vec![socks_inbound];
    if packet_backend == PacketBackend::XrayTun {
        inbounds.insert(
            0,
            json!({
                "tag": "elarni-tun",
                "port": 0,
                "protocol": "tun",
                "settings": {
                    "name": "elarni-tun",
                    "mtu": tun_mtu
                },
                "sniffing": sniffing
            }),
        );
    }
    if runtime.http_inbound_enabled {
        let http_port = runtime
            .http_port
            .or_else(|| socks_port.checked_add(1))
            .filter(|port| *port != 0 && *port != socks_port)
            .ok_or(CompileError::InvalidInbound)?;
        inbounds.push(json!({
            "tag": "elarni-http",
            "listen": listen,
            "port": http_port,
            "protocol": "http",
            "settings": http_settings,
            "sniffing": sniffing
        }));
    }
    let mut outbounds = vec![
        proxy_outbound,
        json!({
            "tag": "elarni-direct",
            "protocol": "freedom",
            "settings": {"domainStrategy": target_strategy(runtime.preferred_ip)},
            "targetStrategy": target_strategy(runtime.preferred_ip)
        }),
        json!({
            "tag": "elarni-block",
            "protocol": "blackhole",
            "settings": {"response": {"type": "none"}}
        }),
    ];
    outbounds.extend(dns_bootstrap_outbounds);
    outbounds.extend(fragment_outbound);
    outbounds.push(json!({
        "tag": "elarni-dns-forward",
        "protocol": "loopback",
        "settings": {"inboundTag": "elarni-dns-client"}
    }));
    let dns_out_settings = if routes_v2.is_some() {
        dns_forward_settings_v2(
            &json!(dns_servers),
            runtime.preferred_ip,
            outbounds[0]["protocol"] == "http",
        )
    } else {
        dns_forward_settings(&json!(dns_servers), runtime.preferred_ip)
    };
    outbounds.push(json!({
        "tag": "elarni-dns",
        "protocol": "dns",
        "streamSettings": {"sockopt": {"dialerProxy": "elarni-dns-forward"}},
        "settings": dns_out_settings
    }));
    routing_rules.insert(
        0,
        json!({
            "type": "field",
            "network": "tcp,udp",
            "port": 53,
            "inboundTag": ["elarni-socks", "elarni-http", "elarni-tun"],
            "outboundTag": "elarni-dns"
        }),
    );
    let mut config = json!({
        "log": {
            "access": "none",
            "error": "none",
            "loglevel": "none"
        },
        "dns": {
            "tag": "elarni-dns-client",
            "queryStrategy": query_strategy(runtime.preferred_ip),
            // An expired answer is served while it refreshes; without a bound Xray never
            // cleans its cache.
            "serveStale": true,
            "serveExpiredTTL": 3600,
            "servers": dns_servers,
            "hosts": static_hosts,
            "disableFallbackIfMatch": routes.dns_policy.as_ref()
                .is_some_and(|policy| policy.ordered().iter().any(|lookup| lookup.domains.is_some())),
            "useSystemHosts": false
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": domain_strategy,
            "rules": routing_rules
        },
        "policy": {
            "levels": {
                "0": {"connIdle": runtime.connection_idle_seconds}
            }
        }
    });
    if routes.fake_dns {
        config["fakeDns"] =
            if routes_v2.is_some() && config["dns"]["queryStrategy"].as_str() != Some("UseIPv4") {
                json!([
                    {"ipPool": "198.18.0.0/15", "poolSize": 65535},
                    {"ipPool": "fc00::/18", "poolSize": 65535}
                ])
            } else {
                json!([{"ipPool": "198.18.0.0/15", "poolSize": 65535}])
            };
    }
    // Asked of the network's own resolver after the fixed addresses and before Fake DNS and the
    // resolvers, for these names only; a name it cannot answer goes on as any other. It routes
    // nothing: the connections to the answers follow the rules.
    if !system_domains.is_empty() {
        config["dns"]["systemLookup"] = json!({"domains": system_domains});
    }
    // The tunnel tells a dead server from an idle one by these counters.
    config["stats"] = json!({});
    config["policy"]["system"] = json!({
        "statsInboundUplink": true,
        "statsInboundDownlink": true
    });
    close_with_app(&mut config);
    if let Some(v2) = routes_v2 {
        let primary_is_client = config["outbounds"][0]["protocol"]
            .as_str()
            .is_some_and(is_client_protocol);
        let primary_is_http = config["outbounds"][0]["protocol"].as_str() == Some("http");
        let dns_snapshot = config["dns"].clone();
        let direct_tags = BTreeSet::from(["elarni-direct".to_owned()]);
        let no_direct_balancers = BTreeSet::new();
        if let Some(rules_arr) = config["routing"]["rules"].as_array_mut() {
            ensure_protected_dns_pin_rules(
                &dns_snapshot,
                rules_arr,
                &[],
                &direct_tags,
                &no_direct_balancers,
                "elarni-dns-client",
                primary_is_http,
                |rule| {
                    rule["outboundTag"] = json!("elarni-proxy");
                },
                "elarni-block",
            )?;
        }
        let mut registry =
            crate::outbound_registry::OutboundRegistry::from_compiled_config_with_options(
                &config,
                "elarni-",
                runtime.preferred_ip,
                &[],
            )
            .map_err(|_| CompileError::InvalidOutbound)?;
        let tunnel_hosts = config["dns"]["hosts"].clone();
        let mut restart_reasons = Vec::new();
        let layer = compile_policy_layer(
            v2,
            runtime.policy_routing.as_ref(),
            runtime,
            runtime.preferred_ip,
            &tunnel_hosts,
            &mut registry,
            &[],
            &mut restart_reasons,
            PolicyRouteTargets {
                proxy_tag: "elarni-proxy",
                direct_tag: "elarni-direct",
                block_tag: "elarni-block",
                fallback_when_none: "elarni-block",
                fallback_when_none_uses_proxy: false,
                default_graph_has_client: primary_is_client,
            },
        )?;
        let base_idx = config["outbounds"]
            .as_array()
            .ok_or(CompileError::InvalidOutbound)?
            .len();
        let placed_tags: Vec<String> = layer
            .extra_outbounds
            .iter()
            .map(|(tag, _)| tag.clone())
            .collect();
        if let Some(outbounds) = config["outbounds"].as_array_mut() {
            for (_, outbound) in layer.extra_outbounds {
                outbounds.push(outbound);
            }
        }
        if !layer.balancers.is_empty() {
            config["routing"]["balancers"] = Value::Array(layer.balancers);
        }
        if !layer.policy_hosts.is_empty() {
            config[crate::profile::POLICY_HOSTS_KEY] = Value::Object(layer.policy_hosts);
        }
        if !layer.policy_strategies.is_empty() {
            config[crate::profile::POLICY_STRATEGIES_KEY] = Value::Object(layer.policy_strategies);
        }
        config[crate::policy_manifest::POLICY_MARKER_KEY] = layer.policy_marker;
        if let Some(rules) = config["routing"]["rules"].as_array_mut() {
            rules.extend(layer.routes.xray_rules());
        }
        apply_policy_preferred_ip_dns(
            &mut config,
            v2,
            runtime.policy_routing.as_ref(),
            runtime.preferred_ip,
            "elarni-dns",
        )?;
        let needs_default_dns = layer.manifest_draft.requires_default_proxy
            || routes_need_preliminary_dns(&config, v2, &[]);
        let default_http_tags: Vec<&str> = if needs_default_dns && primary_is_http {
            vec!["elarni-proxy"]
        } else {
            Vec::new()
        };
        validate_policy_dns_compatibility(
            &config["dns"],
            v2,
            runtime.policy_routing.as_ref(),
            &default_http_tags,
            false,
        )?;
        // Populate final physical endpoint paths for placed policy outbounds before budget check.
        let eps = crate::profile::profile_endpoints(&config)?;
        for (offset, tag) in placed_tags.iter().enumerate() {
            let idx = base_idx + offset;
            let placed =
                crate::outbound_registry::placed_endpoints_for_outbound(&eps, idx, Some(idx));
            registry
                .set_endpoints(tag, placed)
                .map_err(|_| CompileError::InvalidOutbound)?;
        }
        apply_per_app_routing_with_registry(
            &mut config,
            runtime,
            "elarni-",
            PerAppSystem::THIS,
            Some(&mut registry),
            &[],
            Some(&mut restart_reasons),
        )?;
        block_tun_own_subnets(&mut config, "elarni-block", packet_backend);
        if let Some(pr) = &runtime.policy_routing {
            enforce_policy_compile_budget(
                &registry,
                &config,
                pr.budget_class,
                layer.reachable_groups,
                layer.max_members_per_group,
            )?;
        } else if config["outbounds"]
            .as_array()
            .is_none_or(|items| items.len() > crate::policy_budget::COMMON_MAX_OUTBOUNDS)
        {
            return Err(CompileError::InvalidOutbound);
        }
        let summary = registry.budget_summary().map_err(budget_error_to_compile)?;
        let policy_servers = summary
            .policy_fixed_outbounds
            .saturating_add(summary.policy_group_outbounds);
        let bytes = serde_json::to_vec(&config).map_err(|_| CompileError::InvalidRoute)?;
        let (manifest, budget) = layer
            .manifest_draft
            .finalize(&bytes, &config, policy_servers)
            .map_err(|_| CompileError::InvalidPolicy("policyManifest"))?;
        Ok((bytes, Some(manifest), Some(budget), dns_warnings))
    } else {
        apply_per_app_routing(&mut config, runtime, "elarni-")?;
        if config["outbounds"]
            .as_array()
            .is_none_or(|items| items.len() > crate::policy_budget::COMMON_MAX_OUTBOUNDS)
        {
            return Err(CompileError::InvalidOutbound);
        }
        block_tun_own_subnets(&mut config, "elarni-block", packet_backend);
        let bytes = serde_json::to_vec(&config).map_err(|_| CompileError::InvalidRoute)?;
        Ok((bytes, None, None, Vec::new()))
    }
}

/// The TUN's own subnets: Android's VpnService (Platform.kt) and the desktop TUN
/// (windows_tun_config.go) hold their resolver there, and the Mac and iPhone tunnel
/// (TunnelSettingsFactory.swift) its addresses. Nothing else answers in them, so a
/// Private DNS probe on 853 or a subnet broadcast (NetBIOS, Spotify discovery) would
/// leave by a rule for private ranges and hang until its timeout.
const TUN_OWN_SUBNETS: [&str; 5] = [
    "198.51.100.252/30",
    "fdfe:dcba:9876::/126",
    "fd76:6f75:7465::/126",
    APPLE_TUNNEL_SUBNETS[0],
    APPLE_TUNNEL_SUBNETS[1],
];

/// The Mac and iPhone tunnel's own subnets. With the native backend (the iPhone always, the
/// Mac by default) tun2proxy carries the tunnel's packets into the SOCKS inbound, so its
/// probes and broadcasts arrive there and not at a TUN inbound.
const APPLE_TUNNEL_SUBNETS: [&str; 2] = ["192.0.2.0/30", "2001:db8::/126"];

/// Ends tunnel traffic to its own subnets, except DNS, ahead of every other rule, the
/// per-app gate included: at the TUN inbound, or with the native backend at the SOCKS
/// inbound that tun2proxy feeds.
pub(crate) fn block_tun_own_subnets(
    config: &mut Value,
    block_tag: &str,
    packet_backend: PacketBackend,
) {
    let inbound_tag = |protocol: &str| {
        config["inbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|inbound| inbound["protocol"] == protocol)
            .and_then(|inbound| inbound["tag"].as_str())
            .map(str::to_owned)
    };
    let block = match packet_backend {
        PacketBackend::XrayTun => inbound_tag("tun").map(|tag| (tag, TUN_OWN_SUBNETS.as_slice())),
        PacketBackend::NativeTun2Proxy => {
            inbound_tag("socks").map(|tag| (tag, APPLE_TUNNEL_SUBNETS.as_slice()))
        }
    };
    let Some((inbound, subnets)) = block else {
        return;
    };
    if let Some(rules) = config["routing"]["rules"].as_array_mut() {
        rules.insert(
            0,
            json!({"type": "field", "inboundTag": [inbound], "network": "tcp,udp",
                "ip": subnets, "port": "1-52,54-65535", "outboundTag": block_tag}),
        );
    }
}

/// A per-app proxy target: SOCKS5 or HTTP on this device, without credentials.
fn per_app_proxy_outbound(text: &str, config: &Value) -> Result<Value, CompileError> {
    let parsed =
        crate::per_app::parse_per_app_proxy(text).map_err(|_| CompileError::InvalidRoute)?;
    // One of this config's own listeners would loop.
    if config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|inbound| inbound["port"].as_u64() == Some(u64::from(parsed.port)))
    {
        return Err(CompileError::InvalidRoute);
    }
    Ok(json!({
        "protocol": parsed.protocol,
        "settings": {"servers": [{"address": parsed.host, "port": parsed.port}]}
    }))
}

/// A per-app server target: a node's outbound, or its profile's first one.
fn per_app_server_outbound(
    server: &Value,
    runtime: &RuntimeOptions,
) -> Result<Value, CompileError> {
    let mut outbound = match server.get("outbounds") {
        Some(outbounds) => outbounds
            .get(0)
            .cloned()
            .ok_or(CompileError::InvalidOutbound)?,
        None => server.clone(),
    };
    reject_ambiguous_keys(&outbound)?;
    strip_vless_reverse(&mut outbound);
    outbound
        .as_object_mut()
        .ok_or(CompileError::InvalidOutbound)?
        .remove("tag");
    // shortcut: a chained server (dialerProxy via sockopt, downloadSettings, or echSockopt)
    // cannot be a per-app target, and the target skips fragmentation and mux settings; copy its
    // dependencies and runtime when users need them. Empty dialerProxy ("") is unchained.
    if crate::profile::has_invalid_dialer_proxy(&outbound) {
        return Err(CompileError::InvalidOutbound);
    }
    if !crate::profile::outbound_dependencies(&outbound).is_empty() {
        return Err(CompileError::PerAppTargetChained);
    }
    normalize_client_outbound(&mut outbound)?;
    apply_tls_fingerprint(&mut outbound, runtime);
    Ok(outbound)
}

/// Xray keeps a proxied connection up to `downlinkOnly` (1 s) after the app closes its side, so a burst of short
/// connections holds hundreds of TLS sessions. Close with the app, as the mihomo clients do, unless the profile sets
/// its own value. The cost: an app that half-closes and then waits for the reply loses it.
pub(crate) fn close_with_app(config: &mut Value) {
    let Some(policy) = config
        .as_object_mut()
        .map(|root| root.entry("policy").or_insert_with(|| json!({})))
    else {
        return;
    };
    let Some(levels) = policy
        .as_object_mut()
        .map(|policy| policy.entry("levels").or_insert_with(|| json!({})))
    else {
        return;
    };
    if let Some(level) = levels
        .as_object_mut()
        .map(|levels| levels.entry("0").or_insert_with(|| json!({})))
        .and_then(Value::as_object_mut)
    {
        level.entry("downlinkOnly").or_insert(json!(0));
    }
}

/// Tags of the per-app rules start with this. The connections view (Dart, Kotlin) and the live
/// rule reload (libXray's opened.go) tell a per-app decision by it.
pub(crate) const PER_APP_RULE_PREFIX: &str = "elarni-per-app-";

/// 64-bit FNV-1a, which names a per-app target's outbound after its settings.
pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    fnv1a_64_from(0xcbf2_9ce4_8422_2325, bytes)
}

pub(crate) const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// Goes on with a 64-bit FNV-1a hash from `state`.
pub(crate) fn fnv1a_64_from(state: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(state, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME)
    })
}

/// What stands for a secret in the settings a per-app target's outbound is named after.
pub(crate) const PER_APP_NAME_PLACEHOLDER: &str = "elarni-secret";

#[cfg(test)]
pub use crate::outbound_registry::sanitized_outbound_name_settings as per_app_name_settings;

/// The system that matches the per-app rules.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum PerAppSystem {
    Android,
    Windows,
    Other,
}

impl PerAppSystem {
    /// The app compiles in its own process on the device that matches the rules (Dart FFI on the
    /// desktop, JNI on Android, Swift on the Mac and iPhone), so this build's system is theirs.
    pub(crate) const THIS: Self = if cfg!(windows) {
        Self::Windows
    } else if cfg!(target_os = "android") {
        Self::Android
    } else {
        Self::Other
    };
}

/// `prefix` names this config's own direct and block outbounds.
pub(crate) fn apply_per_app_routing(
    config: &mut Value,
    runtime: &RuntimeOptions,
    prefix: &str,
) -> Result<(), CompileError> {
    apply_per_app_routing_on(config, runtime, prefix, PerAppSystem::THIS)
}

/// apply_per_app_routing for rules that `system` matches.
pub(crate) fn apply_per_app_routing_on(
    config: &mut Value,
    runtime: &RuntimeOptions,
    prefix: &str,
    system: PerAppSystem,
) -> Result<(), CompileError> {
    apply_per_app_routing_with_registry(config, runtime, prefix, system, None, &[], None)
}

/// Applies per-app process gating and places per-app server/local-proxy outbounds through the
/// compile-scoped [`OutboundRegistry`], enforcing F1 (never reusing primary or Recovery tags) and
/// F4 (sanitized-settings hash naming, provider namespace/wildcard checks, full-config
/// deduplication within [`OwnershipDomain::PerApp`], and retained-name reconciliation).
pub(crate) fn apply_per_app_routing_with_registry(
    config: &mut Value,
    runtime: &RuntimeOptions,
    prefix: &str,
    system: PerAppSystem,
    registry: Option<&mut crate::outbound_registry::OutboundRegistry>,
    retained: &[crate::outbound_registry::RetainedOutbound],
    restart_reasons: Option<&mut Vec<crate::outbound_registry::RestartReason>>,
) -> Result<(), CompileError> {
    use crate::model::PerAppMode;
    use crate::outbound_registry::{
        EffectiveOutboundConfig, HelperOwnerKind, LogicalOwner, MAX_COLLISION_SUFFIXES,
        OutboundRegistry, OutboundRegistryError, OwnershipDomain, PlacementRequest,
        placed_endpoints_for_outbound,
    };
    if runtime.per_app_processes.len() > crate::per_app::MAX_PER_APP_RULES
        || runtime
            .per_app_processes
            .iter()
            .any(|name| !crate::per_app::valid_per_app_process(name))
    {
        return Err(CompileError::InvalidRoute);
    }
    let (windows, android) = (
        system == PerAppSystem::Windows,
        system == PerAppSystem::Android,
    );
    let mut targeted = BTreeSet::new();
    for item in &runtime.per_app_targets {
        let payload = match item.target.as_str() {
            "direct" | "routing" | "block" => item.server.is_none() && item.proxy.is_none(),
            "server" => item.server.is_some() && item.proxy.is_none(),
            "proxy" => item.server.is_none() && item.proxy.is_some(),
            _ => false,
        };
        if !payload
            || !runtime.per_app_processes.contains(&item.process)
            || !targeted.insert(item.process.as_str())
        {
            return Err(CompileError::InvalidRoute);
        }
    }
    if runtime.per_app_mode == PerAppMode::Off {
        return Ok(());
    }
    let tun_tag = config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|inbound| inbound["protocol"] == "tun")
        .and_then(|inbound| inbound["tag"].as_str())
        .ok_or(CompileError::InvalidInbound)?
        .to_owned();
    if runtime.per_app_processes.is_empty() {
        return Err(CompileError::InvalidRoute);
    }
    let mut owned_registry;
    let registry = match registry {
        Some(existing) => {
            existing.sync_namespace_from_config(config);
            existing
        }
        None => {
            owned_registry = OutboundRegistry::from_compiled_config_with_options(
                config,
                prefix,
                runtime.preferred_ip,
                &[],
            )
            .map_err(|_| CompileError::InvalidOutbound)?;
            &mut owned_registry
        }
    };
    // Re-enter the existing policy after matching the originating process. This
    // retains provider balancers, app overrides, DNS capture and local listeners.
    let reentry = (0..=MAX_COLLISION_SUFFIXES)
        .map(|index| format!("elarni-apps-{index}"))
        .find(|tag| {
            registry.namespace().is_available(tag)
                && !registry.is_reserved(tag)
                && registry.entry(tag).is_none()
        })
        .ok_or(CompileError::InvalidRoute)?;
    registry.namespace_mut().add_occupied(reentry.clone());
    let rules = config["routing"]["rules"]
        .as_array_mut()
        .ok_or(CompileError::InvalidRoute)?;
    for rule in rules.iter_mut() {
        if let Some(tags) = rule["inboundTag"].as_array_mut() {
            for tag in tags {
                if *tag == tun_tag {
                    *tag = json!(reentry);
                }
            }
        }
    }
    let direct_tag = format!("{prefix}direct");
    let block_tag = format!("{prefix}block");
    let (selected, remaining) = match runtime.per_app_mode {
        PerAppMode::Bypass => (direct_tag.as_str(), reentry.as_str()),
        PerAppMode::ProxyOnly => (reentry.as_str(), direct_tag.as_str()),
        PerAppMode::Off => unreachable!(),
    };
    let existing_outbound_tags: BTreeSet<String> = config["outbounds"]
        .as_array()
        .ok_or(CompileError::InvalidOutbound)?
        .iter()
        .filter_map(|outbound| outbound["tag"].as_str().map(str::to_owned))
        .collect();
    let dns_hosts = config["dns"]["hosts"].clone();
    let dns_index = crate::profile::DnsHostViewIndex::new(&dns_hosts);
    // Each target's outbound tag is allocated through `OutboundRegistry` under `OwnershipDomain::PerApp`:
    // named after sanitized public settings (`fnv1a_64`), never reusing primary/Recovery tags (F1),
    // avoiding provider tags and wildcard selectors (F4), deduplicating only on full effective
    // configuration match within `PerApp`, and reconciling against retained tags when provided.
    // Legacy Per-App server/local-proxy outbounds do not inherit tunnel/candidate `preferred_ip`.
    let mut extra: BTreeMap<String, (Value, Vec<crate::profile::ProfileEndpoint>)> =
        BTreeMap::new();
    let mut tags: BTreeMap<&str, String> = BTreeMap::new();
    let mut pending_targets: Vec<(&str, Value, Vec<crate::profile::ProfileEndpoint>)> = Vec::new();
    let mut pending_requests: Vec<PlacementRequest> = Vec::new();
    for item in &runtime.per_app_targets {
        match item.target.as_str() {
            "direct" => {
                tags.insert(&item.process, direct_tag.clone());
            }
            "routing" => {
                tags.insert(&item.process, reentry.clone());
            }
            "block" => {
                tags.insert(&item.process, block_tag.clone());
            }
            kind => {
                let outbound = match kind {
                    "server" => per_app_server_outbound(item.server.as_ref().unwrap(), runtime)?,
                    _ => per_app_proxy_outbound(item.proxy.as_ref().unwrap(), config)?,
                };
                let synthetic = json!({"outbounds": [&outbound], "dns": {"hosts": &dns_hosts}});
                let eps = crate::profile::profile_endpoints(&synthetic).unwrap_or_default();
                let dns_view = dns_index.view_for(&eps, 0);
                let placed_eps = placed_endpoints_for_outbound(&eps, 0, None);
                let effective = EffectiveOutboundConfig::new(
                    outbound.clone(),
                    PreferredIp::Automatic,
                    dns_view,
                    BTreeMap::new(),
                )
                .map_err(|_| CompileError::InvalidOutbound)?;
                pending_targets.push((&item.process, outbound, eps));
                pending_requests.push(PlacementRequest::new(
                    OwnershipDomain::PerApp,
                    effective,
                    LogicalOwner::PerApp {
                        process: item.process.clone(),
                    },
                    placed_eps,
                ));
            }
        }
    }
    if !pending_requests.is_empty() {
        let mut local_reasons = Vec::new();
        let reasons = restart_reasons.unwrap_or(&mut local_reasons);
        let assigned = registry
            .reconcile_retained_step(&pending_requests, retained, reasons)
            .map_err(|err| match err {
                OutboundRegistryError::BudgetExceeded(_)
                | OutboundRegistryError::InvalidOutbound => CompileError::InvalidOutbound,
                _ => CompileError::InvalidRoute,
            })?;
        for ((process, outbound, eps), tag) in pending_targets.into_iter().zip(assigned) {
            if !existing_outbound_tags.contains(&tag) {
                extra.entry(tag.clone()).or_insert((outbound, eps));
            }
            tags.insert(process, tag);
        }
    }
    // In the order of their tags, whatever the order of the targets (BTreeMap is tag-sorted).
    let extra: Vec<(String, Value, Vec<crate::profile::ProfileEndpoint>)> = extra
        .into_iter()
        .map(|(tag, (outbound, eps))| (tag, outbound, eps))
        .collect();
    // The router takes the first rule that matches, so the more specific rule comes first,
    // whatever the order of the list and of the targets. First the rules that match a program by
    // itself (its name, path or folder), then the "children:" rules, which match it through what
    // started it (Claude Code listed on its own, started by a listed Claude); within each, by
    // per_app_rule_order, then in the list's order. A listed rule without a target of its own
    // takes the mode's.
    let tag_of = |rule: &str| {
        tags.get(rule)
            .cloned()
            .unwrap_or_else(|| selected.to_owned())
    };
    let order = |rule: &str| per_app_rule_order(rule, windows);
    let mut entries: Vec<(&str, String, _)> = Vec::new();
    for (position, rule) in runtime.per_app_processes.iter().enumerate() {
        let tag = tag_of(rule);
        if let Some(program) = rule.strip_prefix("children:") {
            // "children:X" also matches X itself, unless X is listed on its own, in any spelling
            // the matcher takes for X.
            let own = per_app_rule_identity(program, windows);
            if !runtime.per_app_processes.iter().any(|name| {
                !name.starts_with("children:") && per_app_rule_identity(name, windows) == own
            }) {
                entries.push((program, tag.clone(), (false, order(program), position)));
            }
            entries.push((rule, tag, (true, order(rule), position)));
        } else {
            entries.push((rule, tag, (false, order(rule), position)));
        }
    }
    // "-1" names the owner of a flow the lookup could not find, on every platform; a listed
    // app's flow must not leave the tunnel for that. Listing "-1" gives it a target instead.
    // Android blocks such a flow (below).
    if !android
        && runtime.per_app_mode == PerAppMode::ProxyOnly
        && !runtime.per_app_processes.iter().any(|name| name == "-1")
    {
        let position = runtime.per_app_processes.len();
        entries.push(("-1", selected.to_owned(), (false, order("-1"), position)));
    }
    entries.sort_by_key(|(_, _, order)| *order);
    // Neighbours with the same target share one rule.
    let mut listed: Vec<(String, Vec<&str>)> = Vec::new();
    for (process, tag, _) in entries {
        match listed.last_mut() {
            Some((last, processes)) if *last == tag => processes.push(process),
            _ => listed.push((tag, vec![process])),
        }
    }
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or(CompileError::InvalidOutbound)?;
    if (android || listed.iter().any(|(tag, _)| *tag == block_tag))
        && outbounds
            .iter()
            .all(|outbound| outbound["tag"] != block_tag.as_str())
    {
        return Err(CompileError::InvalidOutbound);
    }
    // Rule tags let the connections view tell a per-app decision from normal routing. Xray
    // refuses two rules with one tag, so each listed rule is numbered.
    let dns = json!({"type":"field", "inboundTag":[tun_tag], "network":"tcp,udp",
        "port":53, "outboundTag":reentry, "ruleTag":format!("{PER_APP_RULE_PREFIX}dns")});
    let mut private_dns = Vec::new();
    let mut gate = Vec::new();
    if android {
        // An app that Android keeps out of the VPN can still bind a socket to the tunnel's
        // interface, and Android names no owner for a socket of such an app. It names that of
        // every app in the VPN as long as the socket exists, which the core asks for as the flow
        // arrives, so a flow without an owner is an outsider's or what is left of a closed socket.
        // Neither may use the tunnel, its DNS included.
        //
        // "Only listed" keeps Android's resolver out as well. It asks the tunnel's DNS as the app
        // that wants the name, except with a Private DNS provider: then it asks for the provider's
        // address as itself, and connects to the provider for every app. That question and those
        // connections go on: no other name is answered, and the connections reach the provider
        // whatever address they are for.
        if let Some(host) = private_dns_provider(runtime)
            && runtime.per_app_mode == PerAppMode::ProxyOnly
        {
            for (name, network, port, protocol, settings) in [
                (
                    "private-dns",
                    "tcp",
                    853,
                    "freedom",
                    json!({"redirect": format!("{host}:853")}),
                ),
                (
                    "private-dns-name",
                    "tcp,udp",
                    53,
                    "dns",
                    // Looked up, not handed on: a rule reads a message's first question alone, and
                    // this action refuses a message with another one.
                    json!({"rules": [
                        {"action": "hijack", "qType": "1,28", "domain": [format!("full:{host}")]},
                        // REFUSED
                        {"action": "return", "rCode": 5}]}),
                ),
            ] {
                let tag = (0..=MAX_COLLISION_SUFFIXES)
                    .map(|index| format!("{prefix}{name}-{index}"))
                    .find(|tag| {
                        registry.namespace().is_available(tag)
                            && !registry.is_reserved(tag)
                            && registry.entry(tag).is_none()
                    })
                    .ok_or(CompileError::InvalidRoute)?;
                registry.namespace_mut().add_occupied(tag.clone());
                gate.push(
                    json!({"type":"field", "inboundTag":[tun_tag], "network":network, "port":port,
                    "process":["-1"], "outboundTag":tag,
                    "ruleTag":format!("{PER_APP_RULE_PREFIX}{name}")}),
                );
                private_dns.push(
                    json!({"tag": tag, "protocol": protocol, "settings": settings,
                    "streamSettings": {"sockopt": {"dialerProxy": reentry}}}),
                );
            }
        }
        gate.push(
            json!({"type":"field", "inboundTag":[tun_tag], "network":"tcp,udp",
            "process":["-1"], "outboundTag":block_tag,
            "ruleTag":format!("{PER_APP_RULE_PREFIX}unknown")}),
        );
    }
    gate.push(dns);
    gate.extend(listed.iter().enumerate().map(|(index, (tag, processes))| {
        json!({"type":"field", "inboundTag":[tun_tag],
        "network":"tcp,udp", "process":processes, "outboundTag":tag,
        "ruleTag":format!("{PER_APP_RULE_PREFIX}listed-{index}")})
    }));
    gate.push(
        json!({"type":"field", "inboundTag":[tun_tag], "network":"tcp,udp",
        "outboundTag":remaining, "ruleTag":format!("{PER_APP_RULE_PREFIX}other")}),
    );
    config["routing"]["rules"]
        .as_array_mut()
        .ok_or(CompileError::InvalidRoute)?
        .splice(0..0, gate);
    let outbounds = config["outbounds"]
        .as_array_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    let base_index = outbounds.len();
    for (offset, (tag, mut outbound, eps)) in extra.into_iter().enumerate() {
        let placed_eps = placed_endpoints_for_outbound(&eps, 0, Some(base_index + offset));
        registry
            .set_endpoints(&tag, placed_eps)
            .map_err(|_| CompileError::InvalidOutbound)?;
        outbound["tag"] = json!(tag);
        outbounds.push(outbound);
    }
    let reentry_outbound =
        json!({"tag": reentry, "protocol": "loopback", "settings": {"inboundTag": reentry}});
    let reentry_effective = EffectiveOutboundConfig::from_outbound(reentry_outbound.clone())
        .map_err(|_| CompileError::InvalidOutbound)?;
    registry
        .register_helper_with_tag(
            reentry.clone(),
            reentry_effective,
            HelperOwnerKind::PerAppReentry,
            Vec::new(),
        )
        .map_err(|_| CompileError::InvalidOutbound)?;
    outbounds.push(reentry_outbound);
    for outbound in private_dns {
        let effective = EffectiveOutboundConfig::from_outbound(outbound.clone())
            .map_err(|_| CompileError::InvalidOutbound)?;
        let tag = outbound["tag"].as_str().unwrap_or_default().to_owned();
        registry
            .register_helper_with_tag(tag, effective, HelperOwnerKind::Other, Vec::new())
            .map_err(|_| CompileError::InvalidOutbound)?;
        outbounds.push(outbound);
    }
    if outbounds.len() > crate::policy_budget::COMMON_MAX_OUTBOUNDS {
        return Err(CompileError::InvalidOutbound);
    }
    Ok(())
}

/// The Private DNS provider that Android's resolver asks for every app; None without one, and for
/// text that is no host name.
fn private_dns_provider(runtime: &RuntimeOptions) -> Option<&str> {
    runtime.private_dns_host.as_deref().filter(|host| {
        host.len() <= 253
            && host.parse::<std::net::IpAddr>().is_err()
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
    })
}

/// How specific a listed per-app rule is, the most specific first, judged without "children:":
/// 0. a named app: `service:`, `flatpak:`, an `appimage:` image (an `exact:` one first), or on
///    Windows a Microsoft Store package's folder, which matches the package wherever its programs
///    run (a hosted app runs System32's WWAHost.exe, a background task backgroundTaskHost.exe);
/// 1. a program's path, an `exact:` one first;
/// 2. a bare name, which matches in any folder (an Android package, "-1");
/// 3. a folder, the deeper one first, then an `exact:` one.
fn per_app_rule_order(rule: &str, windows: bool) -> (u8, Reverse<usize>, bool) {
    let inner = rule.strip_prefix("children:").unwrap_or(rule);
    let separator = |c: char| c == '/' || c == '\\';
    if inner.starts_with("service:")
        || inner.starts_with("flatpak:")
        || (windows && package_family_folder(inner))
    {
        return (0, Reverse(0), false);
    }
    let (path, exact) = match inner.strip_prefix("exact:") {
        Some(path) => (path, true),
        None => (inner, false),
    };
    if path
        .strip_prefix("appimage:")
        .is_some_and(|image| !image.ends_with(separator))
    {
        return (0, Reverse(0), !exact);
    }
    if path.ends_with(separator) {
        let folder = path.strip_prefix("appimage:").unwrap_or(path);
        let depth = folder
            .split(separator)
            .filter(|part| !part.is_empty())
            .count();
        (3, Reverse(depth), !exact)
    } else if path.contains(separator) {
        (1, Reverse(0), !exact)
    } else {
        (2, Reverse(0), false)
    }
}

/// Whether a rule is a folder that the Windows matcher takes as a Microsoft Store package
/// (Xray-core's process_follow.go packageFamilyFolder, condition.go `Packages`):
/// `<volume>\WindowsApps\<name>_<publisher>\`, or one version's folder,
/// `<name>_<version>_<arch>_<resource>_<publisher>\`. An `exact:` folder is only a folder.
fn package_family_folder(rule: &str) -> bool {
    const PARENT: &str = "/windowsapps/";
    if rule.starts_with("exact:") || rule.starts_with("appimage:") {
        return false;
    }
    let path = rule.to_lowercase().replace('\\', "/");
    let Some(at) = path.find(PARENT) else {
        return false;
    };
    let Some(folder) = path[at + PARENT.len()..]
        .strip_suffix('/')
        .filter(|folder| !folder.contains('/'))
    else {
        return false;
    };
    let name = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    };
    let publisher = |id: &str| {
        id.len() == 13
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    let version = |version: &str| {
        version.split('.').count() == 4
            && version
                .split('.')
                .all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
    };
    match folder.split('_').collect::<Vec<_>>()[..] {
        [family, id] => name(family) && publisher(id),
        [family, number, arch, _, id] => {
            name(family)
                && version(number)
                && ["x86", "x64", "arm", "arm64", "neutral", "x86a64"].contains(&arch)
                && publisher(id)
        }
        _ => false,
    }
}

/// A listed rule as the process matcher tells it from another (Xray-core's condition.go
/// NewProcessNameMatcher), so one program listed in two spellings counts as one: without
/// `exact:`, on Windows in lower case and with `/` for `\`, and a bare name without ".exe".
fn per_app_rule_identity(rule: &str, windows: bool) -> String {
    let rule = rule.strip_prefix("exact:").unwrap_or(rule);
    let identity = if windows {
        rule.to_lowercase().replace('\\', "/")
    } else {
        rule.to_owned()
    };
    match identity.strip_suffix(".exe") {
        Some(name) if !identity.contains(['/', ':']) => name.to_owned(),
        _ => identity,
    }
}

/// Names FakeDNS must not answer, because the address is what the asker needs:
/// - Windows compares the answer for `dns.msftncsi.com` with a fixed address and reports
///   "No internet" (and Office and Store sign-in fail) when it differs;
/// - names that mean the user's own machine or LAN (a local helper's `localhost.` name, the
///   special-use zones, a single-label name): with a fake address the connection goes to the server,
///   and with "not found" the system can still ask the LAN by mDNS, LLMNR or NetBIOS;
/// - the carrier's Wi-Fi calling gateway.
pub(crate) const FAKE_DNS_REAL_NAMES: [&str; 15] = [
    "full:dns.msftncsi.com",
    "domain:msftncsi.com",
    "domain:msftconnecttest.com",
    "full:localhost.ptlogin2.qq.com",
    "full:localhost.sec.qq.com",
    "full:local.adguard.org",
    "full:injections.adguard.org",
    "domain:lan",
    "domain:local",
    "domain:localdomain",
    "domain:localhost",
    "domain:home.arpa",
    "domain:internal",
    "domain:pub.3gppnetwork.org",
    "regexp:^[^.]+$",
];

pub(crate) fn validate_routing_model(
    routes: &crate::model::RouteModel,
) -> Result<(), CompileError> {
    // Compile with a blocking outbound: routing validation needs no endpoint or credentials.
    compile_owned_config(
        json!({"protocol": "blackhole", "settings": {}}),
        routes,
        1080,
        PacketBackend::NativeTun2Proxy,
        1500,
        &crate::model::RuntimeOptions::default(),
    )
    .map(|_| ())
}

/// Apps resolve through Xray's DNS; IPv6 answers would take them past an IPv4 preference.
fn query_strategy(preferred_ip: PreferredIp) -> &'static str {
    match preferred_ip {
        PreferredIp::Ipv4 => "UseIPv4",
        PreferredIp::Ipv6 | PreferredIp::Automatic => "UseIP",
    }
}

fn target_strategy(preferred_ip: PreferredIp) -> &'static str {
    match preferred_ip {
        PreferredIp::Ipv4 => "ForceIPv4",
        PreferredIp::Ipv6 => "ForceIPv6",
        PreferredIp::Automatic => "AsIs",
    }
}

// Xray refuses to load a geodata reference without its file, code or an attribute after '@',
// and a dotless rule with a dot (common/geodata/rule_parser.go); a negation may stand on either side.
pub(crate) fn unreadable_geodata(target: &str) -> bool {
    let target = target.trim_start_matches('!');
    if let Some(substring) = target.strip_prefix("dotless:") {
        // Xray matches it with the regexp ^[^.]*<text>[^.]*$, which the text can break.
        return substring.contains('.')
            || invalid_regexp(&format!("regexp:^[^.]*{substring}[^.]*$"));
    }
    let code = if let Some(code) = target
        .strip_prefix("geoip:")
        .or_else(|| target.strip_prefix("geosite:"))
    {
        code
    } else if let Some(reference) = ["ext:", "ext-ip:", "ext-domain:", "ext-site:"]
        .iter()
        .find_map(|prefix| target.strip_prefix(prefix))
    {
        match reference.split_once(':') {
            Some((file, code)) if !file.is_empty() => code,
            _ => return true,
        }
    } else {
        return false;
    };
    let code = code.trim_start_matches('!');
    code.is_empty() || code.starts_with('@') || code.ends_with('@') || code.contains("@@")
}

// Xray compiles a `regexp:` rule with Go's regexp package and refuses the whole config on an error.
// This follows Go's regexp/syntax parser (Perl flags).
// shortcut: `\p{Name}` accepts any name; a Unicode table list would catch unknown names.
pub(crate) fn invalid_regexp(target: &str) -> bool {
    let Some(pattern) = target.strip_prefix("regexp:") else {
        return false;
    };
    go_regexp_valid(&pattern.chars().collect::<Vec<_>>()).is_none()
}

#[derive(Clone, Copy, PartialEq)]
enum Last {
    Nothing,
    Operand,
    Repeat,
    Lazy,
}

// Some(()) when Go compiles the pattern.
fn go_regexp_valid(chars: &[char]) -> Option<()> {
    let (mut depth, mut last, mut i) = (0usize, Last::Nothing, 0usize);
    while i < chars.len() {
        match chars[i] {
            '\\' if chars.get(i + 1) == Some(&'Q') => {
                // \Q...\E, or \Q to the end, is literal text.
                let rest = &chars[i + 2..];
                let end = (0..rest.len())
                    .find(|&k| rest[k] == '\\' && rest.get(k + 1) == Some(&'E'))
                    .unwrap_or(rest.len());
                if end > 0 {
                    last = Last::Operand;
                }
                i += 2 + end + if end < rest.len() { 2 } else { 0 };
                continue;
            }
            '\\' => {
                i = escape(chars, i + 1, false)?.0;
                last = Last::Operand;
                continue;
            }
            '[' => {
                i = class(chars, i + 1)?;
                last = Last::Operand;
                continue;
            }
            '(' if chars.get(i + 1) == Some(&'?') => {
                let (next, group) = group_flags(chars, i + 2)?;
                depth += usize::from(group);
                last = Last::Nothing;
                i = next;
                continue;
            }
            '(' => {
                depth += 1;
                last = Last::Nothing;
            }
            ')' => {
                depth = depth.checked_sub(1)?;
                last = Last::Operand;
            }
            '|' => last = Last::Nothing,
            '*' | '+' | '?' => last = repeat(last, chars[i] == '?')?,
            '{' => match counted(chars, i + 1).ok()? {
                Some(next) => {
                    last = repeat(last, false)?;
                    i = next;
                    continue;
                }
                None => last = Last::Operand,
            },
            _ => last = Last::Operand,
        }
        i += 1;
    }
    (depth == 0).then_some(())
}

fn repeat(last: Last, question: bool) -> Option<Last> {
    match last {
        Last::Operand => Some(Last::Repeat),
        Last::Repeat if question => Some(Last::Lazy),
        _ => None,
    }
}

// After "{": the index past {n}, {n,} or {n,m}; None when it isn't a repeat (a literal '{'
// then); an error for counts Go refuses (over 1000, or max below min).
fn counted(chars: &[char], mut i: usize) -> Result<Option<usize>, ()> {
    let number = |i: &mut usize| {
        let start = *i;
        while chars.get(*i).is_some_and(char::is_ascii_digit) {
            *i += 1;
        }
        (*i > start).then(|| {
            chars[start..*i]
                .iter()
                .collect::<String>()
                .parse::<u32>()
                .unwrap_or(u32::MAX)
        })
    };
    let Some(min) = number(&mut i) else {
        return Ok(None);
    };
    let max = if chars.get(i) == Some(&',') {
        i += 1;
        if chars.get(i) == Some(&'}') {
            None
        } else {
            let Some(max) = number(&mut i) else {
                return Ok(None);
            };
            Some(max)
        }
    } else {
        Some(min)
    };
    if chars.get(i) != Some(&'}') {
        return Ok(None);
    }
    if min > 1000 || max.is_some_and(|max| max > 1000 || max < min) {
        return Err(());
    }
    Ok(Some(i + 1))
}

// After "(?": flags, "P<name>" or "<name>". The index past the header and whether it opens a group.
fn group_flags(chars: &[char], mut i: usize) -> Option<(usize, bool)> {
    let named = match chars.get(i) {
        Some('P') if chars.get(i + 1) == Some(&'<') => Some(i + 2),
        Some('<') => Some(i + 1),
        _ => None,
    };
    if let Some(start) = named {
        let end = start + chars[start..].iter().position(|&c| c == '>')?;
        let name = &chars[start..end];
        return (!name.is_empty() && name.iter().all(|&c| c == '_' || c.is_ascii_alphanumeric()))
            .then_some((end + 1, true));
    }
    let (mut negated, mut flag_since_sign) = (false, false);
    loop {
        match *chars.get(i)? {
            'i' | 'm' | 's' | 'U' => flag_since_sign = true,
            '-' if !negated => (negated, flag_since_sign) = (true, false),
            c @ (':' | ')') if !negated || flag_since_sign => return Some((i + 1, c == ':')),
            _ => return None,
        }
        i += 1;
    }
}

// After "[": the index past the closing ']'.
fn class(chars: &[char], mut i: usize) -> Option<usize> {
    if chars.get(i) == Some(&'^') {
        i += 1;
    }
    let mut first = true;
    loop {
        let c = *chars.get(i)?;
        if c == ']' && !first {
            return Some(i + 1);
        }
        first = false;
        // [:alpha:] ends at the next ":]"; without one the '[' is a literal.
        if c == '['
            && chars.get(i + 1) == Some(&':')
            && let Some(end) = (i + 2..chars.len().saturating_sub(1))
                .find(|&k| chars[k] == ':' && chars[k + 1] == ']')
        {
            let name: String = chars[i + 2..end].iter().collect();
            const POSIX: [&str; 14] = [
                "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print",
                "punct", "space", "upper", "word", "xdigit",
            ];
            if !POSIX.contains(&name.strip_prefix('^').unwrap_or(&name)) {
                return None;
            }
            i = end + 2;
            continue;
        }
        if c == '\\' && chars.get(i + 1).is_some_and(|c| "dDsSwWpP".contains(*c)) {
            i = escape(chars, i + 1, true)?.0;
            continue;
        }
        let (next, low) = class_char(chars, i)?;
        i = next;
        if chars.get(i) == Some(&'-') && chars.get(i + 1).is_some_and(|&c| c != ']') {
            let (next, high) = class_char(chars, i + 1)?;
            if high < low {
                return None;
            }
            i = next;
        }
    }
}

fn class_char(chars: &[char], i: usize) -> Option<(usize, u32)> {
    match *chars.get(i)? {
        '\\' => {
            let (next, value) = escape(chars, i + 1, true)?;
            Some((next, value?))
        }
        c => Some((i + 1, c as u32)),
    }
}

// After "\": the index past the escape and the character it stands for (None for a class or an
// assertion). Inside a class only character escapes and \d \s \w \p are allowed.
fn escape(chars: &[char], i: usize, in_class: bool) -> Option<(usize, Option<u32>)> {
    let c = *chars.get(i)?;
    let hex = |s: &[char]| u32::from_str_radix(&s.iter().collect::<String>(), 16).ok();
    match c {
        'A' | 'z' | 'b' | 'B' if !in_class => Some((i + 1, None)),
        'd' | 'D' | 's' | 'S' | 'w' | 'W' => Some((i + 1, None)),
        'p' | 'P' => match chars.get(i + 1)? {
            '{' => {
                let end = i + 2 + chars[i + 2..].iter().position(|&c| c == '}')?;
                let name = &chars[i + 2..end];
                let name = name.strip_prefix(&['^']).unwrap_or(name);
                (!name.is_empty()).then_some((end + 1, None))
            }
            _ => Some((i + 2, None)),
        },
        '1'..='7' if !chars.get(i + 1).is_some_and(|c| ('0'..='7').contains(c)) => None,
        '0'..='7' => {
            let mut end = i + 1;
            while end < i + 3 && chars.get(end).is_some_and(|c| ('0'..='7').contains(c)) {
                end += 1;
            }
            Some((
                end,
                u32::from_str_radix(&chars[i..end].iter().collect::<String>(), 8).ok(),
            ))
        }
        'x' if chars.get(i + 1) == Some(&'{') => {
            let end = i + 2 + chars[i + 2..].iter().position(|&c| c == '}')?;
            let digits = &chars[i + 2..end];
            let value = (!digits.is_empty() && digits.iter().all(char::is_ascii_hexdigit))
                .then(|| hex(digits))
                .flatten()
                .filter(|&v| v <= 0x10FFFF)?;
            Some((end + 1, Some(value)))
        }
        'x' => {
            let digits = chars.get(i + 1..i + 3)?;
            digits
                .iter()
                .all(char::is_ascii_hexdigit)
                .then(|| (i + 3, hex(digits)))
        }
        'a' => Some((i + 1, Some(7))),
        'f' => Some((i + 1, Some(12))),
        'n' => Some((i + 1, Some(10))),
        'r' => Some((i + 1, Some(13))),
        't' => Some((i + 1, Some(9))),
        'v' => Some((i + 1, Some(11))),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => Some((i + 1, Some(c as u32))),
        _ => None,
    }
}

pub(crate) fn valid_ip_target(target: &str) -> bool {
    // Xray accepts negated IP rules and external geodata references.
    let target = target.trim_start_matches('!');
    if ["geoip:", "ext:", "ext-ip:"]
        .iter()
        .any(|prefix| target.starts_with(prefix))
    {
        return true;
    }
    let (address, prefix) = target
        .split_once('/')
        .map_or((target, None), |(ip, prefix)| (ip, Some(prefix)));
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    // Xray reads IPv4-mapped IPv6 addresses as IPv4.
    let ipv4 = match address {
        IpAddr::V4(_) => true,
        IpAddr::V6(address) => address.to_ipv4_mapped().is_some(),
    };
    // Rust's parse also accepts a leading '+', which Xray rejects.
    prefix.is_none_or(|prefix| {
        prefix.bytes().all(|b| b.is_ascii_digit())
            && prefix
                .parse::<u8>()
                .is_ok_and(|prefix| prefix <= if ipv4 { 32 } else { 128 })
    })
}

/// The rule for what no other rule matched. It always matches, which would end Xray's first pass
/// for every connection and leave IPIfNonMatch without its second, so the core reads `fallback`:
/// the rules ahead of it are tried with a name's addresses before it applies.
pub(crate) fn fallback_rule(outbound: impl Into<Value>) -> Value {
    json!({"type": "field", "network": "tcp,udp", "outboundTag": outbound.into(), "fallback": true})
}

pub(crate) fn compile_routes(
    rules: &[RouteRule],
    fallback_action: Option<RouteAction>,
) -> Result<Vec<Value>, CompileError> {
    if rules.len() > 128 {
        return Err(CompileError::InvalidRoute);
    }
    let mut target_count = 0usize;
    let mut result = Vec::with_capacity(rules.len() + 1);
    for rule in rules {
        if rule.domains.is_empty() && rule.ips.is_empty() {
            return Err(CompileError::InvalidRoute);
        }
        target_count = target_count
            .checked_add(rule.domains.len() + rule.ips.len())
            .ok_or(CompileError::InvalidRoute)?;
        if target_count > crate::routing::MAX_ROUTING_TARGETS {
            return Err(CompileError::InvalidRoute);
        }
        let mut claimed = BTreeSet::new();
        for target in rule.domains.iter().chain(&rule.ips) {
            if target.is_empty()
                || target.len() > 512
                || unreadable_geodata(target)
                || invalid_regexp(target)
                || !claimed.insert(target.clone())
            {
                return Err(CompileError::InvalidRoute);
            }
        }
        if !rule.ips.iter().all(|target| valid_ip_target(target)) {
            return Err(CompileError::InvalidRoute);
        }
        let outbound = match rule.action {
            RouteAction::Proxy => "elarni-proxy",
            RouteAction::Direct => "elarni-direct",
            RouteAction::Block => "elarni-block",
        };
        // Action lists are alternatives; Xray ANDs fields within a single rule.
        if !rule.domains.is_empty() {
            let domains: Vec<_> = rule
                .domains
                .iter()
                .map(|domain| {
                    // Happ suffix lists use domain:.ru; Xray expects domain:ru.
                    domain
                        .strip_prefix("domain:.")
                        .map_or_else(|| domain.clone(), |suffix| format!("domain:{suffix}"))
                })
                .collect();
            result.push(json!({"type": "field", "outboundTag": outbound, "domain": domains}));
        }
        if !rule.ips.is_empty() {
            result.push(json!({"type": "field", "outboundTag": outbound, "ip": rule.ips}));
        }
    }
    let fallback = match fallback_action.unwrap_or(RouteAction::Block) {
        RouteAction::Proxy => "elarni-proxy",
        RouteAction::Direct => "elarni-direct",
        RouteAction::Block => "elarni-block",
    };
    result.push(fallback_rule(fallback));
    Ok(result)
}

/// Kind of Xray field arm emitted for one logical [`EffectiveRuleV2`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompiledRouteArmKind {
    Domain,
    Ip,
}

/// One compiled Xray field routing rule paired with its logical v2 rule identity.
#[derive(Clone, Eq, PartialEq)]
pub struct CompiledRouteArmV2 {
    pub logical_rule_id: String,
    pub logical_index: u32,
    pub arm: CompiledRouteArmKind,
    pub rule: Value,
}

// Redacts logical rule IDs, domains, and IPs carried inside compiled routing rules.
impl std::fmt::Debug for CompiledRouteArmV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CompiledRouteArmV2([REDACTED], logical_index={}, arm={:?})",
            self.logical_index, self.arm
        )
    }
}

/// Ordered Xray routing rules expanded from a [`RouteModelV2`] in strict first-match order.
#[derive(Clone, Eq, PartialEq)]
pub struct CompiledRoutesV2 {
    pub arms: Vec<CompiledRouteArmV2>,
    pub fallback: Value,
}

impl std::fmt::Debug for CompiledRoutesV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CompiledRoutesV2(arms={})", self.arms.len())
    }
}

impl CompiledRoutesV2 {
    /// Flattens the ordered domain/IP arms followed by the fallback rule into Xray's rule list.
    pub fn xray_rules(&self) -> Vec<Value> {
        let mut out = Vec::with_capacity(self.arms.len() + 1);
        out.extend(self.arms.iter().map(|arm| arm.rule.clone()));
        out.push(self.fallback.clone());
        out
    }
}

/// Expands one logical [`EffectiveRuleV2`] into one or two adjacent Xray field rules (domain arm
/// first, then IP arm) sharing the same logical rule ID and index.
pub fn expand_effective_rule_v2(
    rule: &EffectiveRuleV2,
    outbound_tag: &str,
) -> Result<Vec<CompiledRouteArmV2>, CompileError> {
    if outbound_tag.is_empty() || (rule.domains.is_empty() && rule.ips.is_empty()) {
        return Err(CompileError::InvalidRoute);
    }
    let mut claimed = BTreeSet::new();
    for target in rule.domains.iter().chain(&rule.ips) {
        if target.is_empty()
            || target.len() > 512
            || unreadable_geodata(target)
            || invalid_regexp(target)
            || !claimed.insert(target.as_str())
        {
            return Err(CompileError::InvalidRoute);
        }
    }
    if !rule.ips.iter().all(|target| valid_ip_target(target)) {
        return Err(CompileError::InvalidRoute);
    }
    let mut arms = Vec::with_capacity(2);
    // Domain and IP matchers are alternatives; Xray ANDs fields within a single rule.
    if !rule.domains.is_empty() {
        let domains: Vec<_> = rule
            .domains
            .iter()
            .map(|domain| {
                domain
                    .strip_prefix("domain:.")
                    .map_or_else(|| domain.clone(), |suffix| format!("domain:{suffix}"))
            })
            .collect();
        arms.push(CompiledRouteArmV2 {
            logical_rule_id: rule.id.clone(),
            logical_index: rule.origin.index(),
            arm: CompiledRouteArmKind::Domain,
            rule: json!({"type": "field", "outboundTag": outbound_tag, "domain": domains}),
        });
    }
    if !rule.ips.is_empty() {
        arms.push(CompiledRouteArmV2 {
            logical_rule_id: rule.id.clone(),
            logical_index: rule.origin.index(),
            arm: CompiledRouteArmKind::Ip,
            rule: json!({"type": "field", "outboundTag": outbound_tag, "ip": rule.ips}),
        });
    }
    Ok(arms)
}

/// Built-in target tags and default-proxy reachability context supplied to
/// [`compile_policy_layer`].
#[derive(Clone, Copy)]
pub(crate) struct PolicyRouteTargets<'a> {
    pub(crate) proxy_tag: &'a str,
    pub(crate) direct_tag: &'a str,
    pub(crate) block_tag: &'a str,
    pub(crate) fallback_when_none: &'a str,
    pub(crate) fallback_when_none_uses_proxy: bool,
    pub(crate) default_graph_has_client: bool,
}

/// Compiled fixed-server and server-group policy layer ready to merge into either a standalone
/// outbound config or a provider profile tunnel (Plan §§2.2, 3.2, 4.3 PRs 08–09).
pub(crate) struct CompiledPolicyLayer {
    pub(crate) routes: CompiledRoutesV2,
    pub(crate) balancers: Vec<Value>,
    pub(crate) extra_outbounds: Vec<(String, Value)>,
    pub(crate) policy_hosts: serde_json::Map<String, Value>,
    pub(crate) policy_strategies: serde_json::Map<String, Value>,
    pub(crate) policy_marker: Value,
    pub(crate) manifest_draft: crate::policy_manifest::PolicyManifestDraft,
    pub(crate) reachable_groups: usize,
    pub(crate) max_members_per_group: usize,
}

struct ExtractedPolicyServer {
    outbound: Value,
    effective: crate::outbound_registry::EffectiveOutboundConfig,
    endpoints: Vec<crate::outbound_registry::PlacedEndpointPath>,
    scoped_hosts: BTreeMap<String, Vec<String>>,
    strategy_override: Option<&'static str>,
    is_http: bool,
}

fn is_non_client_xray_protocol(protocol: &str) -> bool {
    matches!(protocol, "freedom" | "blackhole" | "dns" | "loopback")
}

fn has_malformed_sockopt(outbound: &Value) -> bool {
    let bad_obj = |val: Option<&Value>| val.is_some_and(|v| !v.is_null() && !v.is_object());
    if bad_obj(outbound.pointer("/streamSettings/sockopt"))
        || bad_obj(outbound.pointer("/streamSettings/tlsSettings/echSockopt"))
    {
        return true;
    }
    if let Some((download, _)) =
        crate::profile::download_settings(&outbound["streamSettings"], "/streamSettings")
        && (bad_obj(download.pointer("/sockopt"))
            || bad_obj(download.pointer("/tlsSettings/echSockopt")))
    {
        return true;
    }
    false
}

fn inspect_fixed_target_groups(profile: &Value) -> Result<(), CompileError> {
    let Some(groups_val) = profile.get("elarniGroups") else {
        return Ok(());
    };
    let groups = groups_val.as_array().ok_or(CompileError::InvalidOutbound)?;
    if groups.len() > crate::policy_budget::COMMON_MAX_OUTBOUNDS {
        return Err(CompileError::InvalidOutbound);
    }
    let outbounds = profile["outbounds"]
        .as_array()
        .ok_or(CompileError::InvalidOutbound)?;
    let outbound_tags: BTreeSet<&str> =
        outbounds.iter().filter_map(|o| o["tag"].as_str()).collect();
    let mut group_names = BTreeSet::new();
    let mut group_options: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut has_ambiguous_group = false;
    for item in groups {
        let obj = item.as_object().ok_or(CompileError::InvalidOutbound)?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(CompileError::InvalidOutbound)?;
        if !outbound_tags.contains(name) || !group_names.insert(name) {
            return Err(CompileError::InvalidOutbound);
        }
        let kind = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or(CompileError::InvalidOutbound)?;
        let options_arr = obj
            .get("options")
            .and_then(Value::as_array)
            .filter(|arr| {
                !arr.is_empty() && arr.len() <= crate::policy_budget::COMMON_MAX_OUTBOUNDS
            })
            .ok_or(CompileError::InvalidOutbound)?;
        let mut opts = Vec::with_capacity(options_arr.len());
        for opt in options_arr {
            opts.push(opt.as_str().ok_or(CompileError::InvalidOutbound)?);
        }
        if kind != "select" {
            has_ambiguous_group = true;
        } else {
            let selected = obj
                .get("selected")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if !selected.is_some_and(|sel| opts.contains(&sel)) {
                has_ambiguous_group = true;
            }
        }
        group_options.insert(name, opts);
    }
    let edges: BTreeMap<&str, Vec<&str>> = group_options
        .iter()
        .map(|(&name, opts)| {
            let next: Vec<&str> = opts
                .iter()
                .copied()
                .filter(|opt| group_names.contains(opt))
                .collect();
            (name, next)
        })
        .collect();
    crate::policy::validate_acyclic_group_graph(&edges).map_err(policy_error_to_compile)?;
    if has_ambiguous_group {
        return Err(CompileError::PolicyTargetAmbiguous);
    }
    Ok(())
}

fn apply_target_preferred_ip(
    outbound: &mut Value,
    preferred_ip: Option<PreferredIp>,
) -> Result<Option<&'static str>, CompileError> {
    let strategy = match preferred_ip {
        Some(PreferredIp::Ipv4) => "ForceIPv4",
        Some(PreferredIp::Ipv6) => "ForceIPv6",
        Some(PreferredIp::Automatic) | None => return Ok(None),
    };
    let protocol = outbound["protocol"]
        .as_str()
        .ok_or(CompileError::InvalidOutbound)?;
    if matches!(protocol, "wireguard" | "amneziawg") {
        let settings = outbound
            .get_mut("settings")
            .and_then(Value::as_object_mut)
            .ok_or(CompileError::InvalidOutbound)?;
        settings.insert("domainStrategy".to_owned(), json!(strategy));
        return Ok(None);
    }
    // ShadowQUIC forbids streamSettings in Xray; record its strategy in elarniPolicyStrategies.
    if protocol == "shadowquic" {
        return Ok(Some(strategy));
    }
    let set_sockopt_strategy =
        |stream: &mut serde_json::Map<String, Value>| -> Result<(), CompileError> {
            let sockopt = stream.entry("sockopt").or_insert_with(|| json!({}));
            if sockopt.is_null() {
                *sockopt = json!({});
            }
            let sockopt = sockopt
                .as_object_mut()
                .ok_or(CompileError::InvalidOutbound)?;
            sockopt.insert("domainStrategy".to_owned(), json!(strategy));
            Ok(())
        };
    let root = outbound
        .as_object_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    let stream_val = root.entry("streamSettings").or_insert_with(|| json!({}));
    if stream_val.is_null() {
        *stream_val = json!({});
    }
    let stream_obj = stream_val
        .as_object_mut()
        .ok_or(CompileError::InvalidOutbound)?;
    set_sockopt_strategy(stream_obj)?;
    let penetrate =
        outbound.pointer("/streamSettings/sockopt/penetrate") == Some(&Value::Bool(true));
    if !penetrate
        && let Some((_, dl_path)) =
            crate::profile::download_settings(&outbound["streamSettings"], "/streamSettings")
        && let Some(dl_obj) = outbound
            .pointer_mut(&dl_path)
            .and_then(Value::as_object_mut)
    {
        set_sockopt_strategy(dl_obj)?;
    }
    Ok(None)
}

fn extract_policy_server_target(
    target: &PolicyServerTarget,
    tunnel_dns_hosts: &Value,
    runtime: &RuntimeOptions,
) -> Result<ExtractedPolicyServer, CompileError> {
    if !target.server.is_object() {
        return Err(CompileError::PolicyTargetMalformed);
    }
    reject_ambiguous_keys(&target.server).map_err(|_| CompileError::PolicyTargetMalformed)?;
    crate::policy::validate_policy_server_dns_hosts(&target.dns_hosts)
        .map_err(policy_error_to_compile)?;

    let check_client_protocol = |outbound: &Value| -> Result<(), CompileError> {
        let obj = outbound
            .as_object()
            .ok_or(CompileError::PolicyTargetMalformed)?;
        let protocol = obj
            .get("protocol")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(CompileError::PolicyTargetMalformed)?;
        if is_non_client_xray_protocol(protocol) {
            return Err(CompileError::PolicyTargetAmbiguous);
        }
        if !is_client_protocol(protocol) {
            return Err(CompileError::PolicyTargetUnsupportedProtocol);
        }
        if protocol == "hysteria" {
            let settings = obj
                .get("settings")
                .and_then(Value::as_object)
                .ok_or(CompileError::PolicyTargetMalformed)?;
            let version = settings
                .get("version")
                .ok_or(CompileError::PolicyTargetMalformed)?;
            if !(version.is_i64() || version.is_u64()) {
                return Err(CompileError::PolicyTargetMalformed);
            }
            if version.as_u64() != Some(2) {
                return Err(CompileError::PolicyTargetUnsupportedProtocol);
            }
        }
        Ok(())
    };

    let is_profile = target.server.get("outbounds").is_some();
    let (first_raw, profile_dns_hosts) = if is_profile {
        let mut profile = target.server.clone();
        crate::profile::validate_provider_policy_profile(&profile)
            .map_err(|_| CompileError::PolicyTargetMalformed)?;
        let outbounds_arr = profile["outbounds"]
            .as_array()
            .ok_or(CompileError::PolicyTargetMalformed)?;
        if outbounds_arr.is_empty() {
            return Err(CompileError::PolicyTargetMissingClient);
        }
        if outbounds_arr.len() > crate::policy_budget::COMMON_MAX_OUTBOUNDS {
            return Err(CompileError::PolicyBudgetExceeded {
                dimension: crate::policy_budget::BudgetDimension::FinalOutbounds,
                actual: Some(outbounds_arr.len() as u64),
                allowed: crate::policy_budget::COMMON_MAX_OUTBOUNDS as u64,
            });
        }
        inspect_fixed_target_groups(&profile).map_err(|err| match err {
            CompileError::InvalidOutbound => CompileError::PolicyTargetMalformed,
            other => other,
        })?;
        crate::profile::apply_group_selections(&mut profile)
            .map_err(|_| CompileError::PolicyTargetMalformed)?;
        if profile
            .pointer("/routing/rules")
            .is_some_and(|v| !v.is_null() && !v.is_array())
        {
            return Err(CompileError::PolicyTargetMalformed);
        }
        let first = profile["outbounds"][0].clone();
        check_client_protocol(&first)?;
        // Check chained dependencies on the first outbound before ambiguity so chained profiles
        // report PolicyTargetChained instead of PolicyTargetAmbiguous.
        check_fixed_outbound_unchained(&first)?;
        let outbounds = profile["outbounds"]
            .as_array()
            .ok_or(CompileError::PolicyTargetMalformed)?;
        if crate::profile::chooses_among_servers(&profile, outbounds) {
            return Err(CompileError::PolicyTargetAmbiguous);
        }
        let dns_hosts = match profile.pointer("/dns/hosts") {
            None | Some(Value::Null) => serde_json::Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => return Err(CompileError::InvalidDns),
        };
        (first, dns_hosts)
    } else {
        let first = target.server.clone();
        check_client_protocol(&first)?;
        crate::profile::validate_provider_policy(&first)
            .map_err(|_| CompileError::PolicyTargetMalformed)?;
        check_fixed_outbound_unchained(&first)?;
        (first, serde_json::Map::new())
    };

    let mut wrapper = json!({"outbounds": [first_raw]});
    crate::profile::migrate_removed_keys(&mut wrapper)
        .map_err(|_| CompileError::PolicyTargetMalformed)?;
    let mut outbound = wrapper["outbounds"][0].take();
    check_fixed_outbound_unchained(&outbound)?;
    strip_vless_reverse(&mut outbound);
    if let Some(obj) = outbound.as_object_mut() {
        obj.remove("tag");
        obj.remove("sendThrough");
    }
    normalize_client_outbound(&mut outbound).map_err(|_| CompileError::PolicyTargetMalformed)?;
    // Validate every endpoint (including XHTTP downloadSettings and WireGuard peers).
    let _ = crate::profile::profile_endpoints(&json!({"outbounds": [&outbound]}))
        .map_err(|_| CompileError::PolicyTargetMalformed)?;
    apply_tls_fingerprint(&mut outbound, runtime);
    let strategy_override = apply_target_preferred_ip(&mut outbound, target.preferred_ip)
        .map_err(|_| CompileError::PolicyTargetMalformed)?;

    // Build target-scoped DNS hosts: explicit PolicyServerTarget.dns_hosts wins over the target
    // profile's dns.hosts; unrelated host entries never enter scoped_hosts or tunnel dns.hosts.
    let mut target_own_hosts = profile_dns_hosts;
    let named = target.dns_hosts.iter();
    crate::profile::replace_hosts(
        &mut target_own_hosts,
        named.map(|(domain, addrs)| (domain.clone(), json!(addrs))),
    );
    let target_exact_keys: BTreeSet<String> = target_own_hosts
        .keys()
        .filter_map(|key| crate::profile::exact_host_key(key))
        .collect();

    // Effective DNS view for full-config deduplication and target-overlaid endpoint resolution:
    // tunnel hosts overlaid by target's exact host mappings (target wins on conflict; unrelated
    // exact hosts are ignored). Preserves both target alias chains (e.g. fixed.test -> alias.test
    // -> 192.0.2.42) and explicit blocked target overrides (#3 / []) without falling back to
    // primary's dns.hosts.
    let mut effective_dns_hosts = tunnel_dns_hosts.as_object().cloned().unwrap_or_default();
    let exact = target_own_hosts
        .iter()
        .filter(|(name, _)| crate::profile::exact_host_key(name).is_some());
    crate::profile::replace_hosts(
        &mut effective_dns_hosts,
        exact.map(|(name, val)| (name.clone(), val.clone())),
    );
    let effective_dns_val = Value::Object(effective_dns_hosts);
    let by_name = crate::profile::host_answers(effective_dns_val.as_object().into_iter().flatten());
    let effective_eps = crate::profile::profile_endpoints(&json!({
        "outbounds": [&outbound],
        "dns": {"hosts": &effective_dns_val},
    }))
    .map_err(|_| CompileError::PolicyTargetMalformed)?;
    let mut scoped_hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if !target_exact_keys.is_empty() {
        for ep in effective_eps
            .iter()
            .filter(|ep| ep.physical && ep.address_path.starts_with("/outbounds/0/"))
        {
            if ep.host.parse::<IpAddr>().is_ok() {
                continue;
            }
            let h_key = ep.host.to_ascii_lowercase();
            let chain = crate::profile::led_names(vec![h_key.clone()], &by_name);
            if chain.iter().any(|name| target_exact_keys.contains(name)) {
                scoped_hosts.insert(h_key, ep.addresses.clone());
            }
        }
    }
    let dns_view = crate::profile::outbound_dns_view(&effective_eps, 0, &effective_dns_val);
    let placed_eps =
        crate::outbound_registry::placed_endpoints_for_outbound(&effective_eps, 0, None);
    let effective_ip = target.preferred_ip.unwrap_or(PreferredIp::Automatic);
    let effective = crate::outbound_registry::EffectiveOutboundConfig::new(
        outbound.clone(),
        effective_ip,
        dns_view,
        scoped_hosts.clone(),
    )
    .map_err(|_| CompileError::PolicyTargetMalformed)?;
    let is_http = outbound["protocol"].as_str() == Some("http");
    Ok(ExtractedPolicyServer {
        outbound,
        effective,
        endpoints: placed_eps,
        scoped_hosts,
        strategy_override,
        is_http,
    })
}

/// Whether a rule may name the server [config]: what compiling a tunnel answers for it.
pub(crate) fn policy_target_eligibility(config: &Value) -> crate::policy::NodeEligibility {
    use crate::policy::{NodeEligibility, PolicyErrorCode};
    let target = PolicyServerTarget {
        slot: 0,
        server: config.clone(),
        preferred_ip: None,
        dns_hosts: BTreeMap::new(),
    };
    let Err(error) =
        extract_policy_server_target(&target, &Value::Null, &RuntimeOptions::default())
    else {
        return NodeEligibility::Eligible;
    };
    match error.policy_error_code() {
        Some(PolicyErrorCode::PolicyTargetChained) => NodeEligibility::Chained,
        Some(PolicyErrorCode::PolicyTargetAmbiguous) => NodeEligibility::Ambiguous,
        Some(PolicyErrorCode::PolicyGroupCycle) => NodeEligibility::GroupCycle,
        _ => NodeEligibility::Ineligible,
    }
}

fn check_fixed_outbound_unchained(raw: &Value) -> Result<(), CompileError> {
    if has_malformed_sockopt(raw) || crate::profile::has_invalid_dialer_proxy(raw) {
        return Err(CompileError::PolicyTargetMalformed);
    }
    if !crate::profile::outbound_dependencies(raw).is_empty() {
        return Err(CompileError::PolicyTargetChained);
    }
    // Check all split-HTTP / XHTTP downloadSettings paths unconditionally (even when
    // `streamSettings.sockopt.penetrate == true` or both top-level and `extra` exist).
    for dl_path in [
        "/streamSettings/xhttpSettings/downloadSettings",
        "/streamSettings/xhttpSettings/extra/downloadSettings",
        "/streamSettings/splithttpSettings/downloadSettings",
        "/streamSettings/splithttpSettings/extra/downloadSettings",
    ] {
        if let Some(dl) = raw.pointer(dl_path).filter(|v| !v.is_null()) {
            if !dl.is_object() {
                return Err(CompileError::PolicyTargetMalformed);
            }
            for sock_path in ["/sockopt", "/tlsSettings/echSockopt"] {
                if let Some(sock) = dl.pointer(sock_path).filter(|v| !v.is_null()) {
                    if !sock.is_object() {
                        return Err(CompileError::PolicyTargetMalformed);
                    }
                    if let Some(dp) = sock.get("dialerProxy").filter(|v| !v.is_null()) {
                        let tag = dp.as_str().ok_or(CompileError::PolicyTargetMalformed)?;
                        if !tag.is_empty() {
                            return Err(CompileError::PolicyTargetChained);
                        }
                    }
                }
            }
        }
    }
    // Reject any non-empty legacy `proxySettings.tag` on any protocol (including WireGuard).
    if let Some(proxy) = raw.get("proxySettings").filter(|v| !v.is_null()) {
        let proxy_obj = proxy
            .as_object()
            .ok_or(CompileError::PolicyTargetMalformed)?;
        if let Some(tag_val) = proxy_obj.get("tag").filter(|v| !v.is_null()) {
            let tag = tag_val
                .as_str()
                .ok_or(CompileError::PolicyTargetMalformed)?;
            if !tag.is_empty() {
                return Err(CompileError::PolicyTargetChained);
            }
        }
    }
    Ok(())
}

fn expand_policy_rule_arms(
    rule: &EffectiveRuleV2,
    outbound_tag: &str,
    rule_tag_prefix: Option<&str>,
    http_udp_block_tag: Option<&str>,
) -> Result<Vec<CompiledRouteArmV2>, CompileError> {
    let base = expand_effective_rule_v2(rule, outbound_tag)?;
    let logical_index = rule.origin.index();
    let mut out = Vec::with_capacity(if http_udp_block_tag.is_some() {
        base.len() * 2
    } else {
        base.len()
    });
    for mut arm in base {
        let arm_suffix = match arm.arm {
            CompiledRouteArmKind::Domain => "domain",
            CompiledRouteArmKind::Ip => "ip",
        };
        if let Some(block_tag) = http_udp_block_tag {
            let mut tcp_rule = arm.rule.clone();
            tcp_rule["network"] = json!("tcp");
            if let Some(prefix) = rule_tag_prefix {
                tcp_rule["ruleTag"] = json!(format!("{prefix}{logical_index}-{arm_suffix}-tcp"));
            }
            out.push(CompiledRouteArmV2 {
                logical_rule_id: arm.logical_rule_id.clone(),
                logical_index: arm.logical_index,
                arm: arm.arm,
                rule: tcp_rule,
            });
            let mut udp_rule = arm.rule;
            udp_rule["network"] = json!("udp");
            udp_rule["outboundTag"] = json!(block_tag);
            if let Some(prefix) = rule_tag_prefix {
                udp_rule["ruleTag"] =
                    json!(format!("{prefix}{logical_index}-{arm_suffix}-udp-drop"));
            }
            out.push(CompiledRouteArmV2 {
                logical_rule_id: arm.logical_rule_id,
                logical_index: arm.logical_index,
                arm: arm.arm,
                rule: udp_rule,
            });
        } else {
            if let Some(prefix) = rule_tag_prefix {
                arm.rule["ruleTag"] = json!(format!("{prefix}{logical_index}-{arm_suffix}"));
            }
            out.push(arm);
        }
    }
    Ok(out)
}

fn expand_policy_group_rule_arms(
    rule: &EffectiveRuleV2,
    balancer_tag: &str,
    rule_tag_prefix: &str,
    http_udp_block_tag: Option<&str>,
) -> Result<(Vec<CompiledRouteArmV2>, Vec<String>), CompileError> {
    let base = expand_effective_rule_v2(rule, balancer_tag)?;
    let logical_index = rule.origin.index();
    let mut out = Vec::with_capacity(if http_udp_block_tag.is_some() {
        base.len() * 2
    } else {
        base.len()
    });
    let mut balancer_rule_tags = Vec::with_capacity(base.len());
    for mut arm in base {
        let arm_suffix = match arm.arm {
            CompiledRouteArmKind::Domain => "domain",
            CompiledRouteArmKind::Ip => "ip",
        };
        if let Some(block_tag) = http_udp_block_tag {
            let tcp_tag = format!("{rule_tag_prefix}{logical_index}-{arm_suffix}-tcp");
            let mut tcp_rule = arm.rule.clone();
            if let Some(obj) = tcp_rule.as_object_mut() {
                obj.remove("outboundTag");
                obj.insert("balancerTag".to_owned(), json!(balancer_tag));
                obj.insert("network".to_owned(), json!("tcp"));
                obj.insert("ruleTag".to_owned(), json!(tcp_tag));
            }
            balancer_rule_tags.push(tcp_tag);
            out.push(CompiledRouteArmV2 {
                logical_rule_id: arm.logical_rule_id.clone(),
                logical_index: arm.logical_index,
                arm: arm.arm,
                rule: tcp_rule,
            });
            let mut udp_rule = arm.rule;
            if let Some(obj) = udp_rule.as_object_mut() {
                obj.insert("network".to_owned(), json!("udp"));
                obj.insert("outboundTag".to_owned(), json!(block_tag));
                obj.insert(
                    "ruleTag".to_owned(),
                    json!(format!(
                        "{rule_tag_prefix}{logical_index}-{arm_suffix}-udp-drop"
                    )),
                );
            }
            out.push(CompiledRouteArmV2 {
                logical_rule_id: arm.logical_rule_id,
                logical_index: arm.logical_index,
                arm: arm.arm,
                rule: udp_rule,
            });
        } else {
            let rule_tag = format!("{rule_tag_prefix}{logical_index}-{arm_suffix}");
            if let Some(obj) = arm.rule.as_object_mut() {
                obj.remove("outboundTag");
                obj.insert("balancerTag".to_owned(), json!(balancer_tag));
                obj.insert("ruleTag".to_owned(), json!(rule_tag));
            }
            balancer_rule_tags.push(rule_tag);
            out.push(arm);
        }
    }
    Ok((out, balancer_rule_tags))
}

fn compute_requires_default_proxy(
    routes_v2: &RouteModelV2,
    fallback_when_none_uses_proxy: bool,
    default_graph_has_client: bool,
) -> bool {
    if !default_graph_has_client {
        return false;
    }
    let has_proxy_rule = routes_v2
        .rules
        .iter()
        .any(|rule| matches!(rule.target, EffectiveTarget::Proxy));
    let fallback_uses_proxy = match routes_v2.fallback_action {
        Some(RouteAction::Proxy) => true,
        Some(RouteAction::Direct | RouteAction::Block) => false,
        None => fallback_when_none_uses_proxy,
    };
    has_proxy_rule || fallback_uses_proxy
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_policy_layer(
    routes_v2: &RouteModelV2,
    policy_routing: Option<&PolicyRoutingRuntime>,
    runtime: &RuntimeOptions,
    tunnel_preferred_ip: PreferredIp,
    tunnel_dns_hosts: &Value,
    registry: &mut crate::outbound_registry::OutboundRegistry,
    retained: &[crate::outbound_registry::RetainedOutbound],
    restart_reasons: &mut Vec<crate::outbound_registry::RestartReason>,
    targets: PolicyRouteTargets<'_>,
) -> Result<CompiledPolicyLayer, CompileError> {
    use crate::outbound_registry::{
        LogicalOwner, OutboundRegistryError, OwnershipDomain, POLICY_FIXED_RULE_PREFIX,
        POLICY_GROUP_RULE_PREFIX, POLICY_RULE_PREFIX, PlacementRequest,
    };
    use crate::policy::PolicyGroupStrategy;
    use crate::policy_manifest::{
        EXACT_SELECTOR_PREFIX, PolicyGroupManifest, PolicyManifestDraft, PolicyMemberManifest,
        PolicyOwnerManifest, PolicyRuleManifest, policy_marker_json,
    };

    crate::policy::validate_policy_routing_structure(routes_v2, policy_routing)
        .map_err(policy_error_to_compile)?;

    let (reachable_server_slots, _) = reachable_policy_slots(routes_v2, policy_routing);
    let mixed_ip_prefs =
        has_mixed_policy_preferred_ip(routes_v2, policy_routing, tunnel_preferred_ip);
    let mut extracted_by_slot: BTreeMap<u32, ExtractedPolicyServer> = BTreeMap::new();
    let mut groups_by_slot: BTreeMap<u32, &crate::model::PolicyGroupRuntime> = BTreeMap::new();
    if let Some(pr) = policy_routing {
        for server_target in &pr.servers {
            if !reachable_server_slots.contains(&server_target.slot) {
                continue;
            }
            let effective_pref = server_target
                .preferred_ip
                .or_else(|| mixed_ip_prefs.then_some(tunnel_preferred_ip));
            let mut target_with_pref = server_target.clone();
            target_with_pref.preferred_ip = effective_pref;
            let extracted =
                extract_policy_server_target(&target_with_pref, tunnel_dns_hosts, runtime)?;
            extracted_by_slot.insert(server_target.slot, extracted);
        }
        for group in &pr.groups {
            groups_by_slot.insert(group.slot, group);
        }
    }

    enum PlacementBinding {
        Fixed {
            rule_idx: usize,
            server_slot: u32,
        },
        GroupMember {
            group_slot: u32,
            member_slot: u32,
            server_slot: u32,
        },
    }

    let mut bindings: Vec<PlacementBinding> = Vec::new();
    let mut placement_requests: Vec<PlacementRequest> = Vec::new();
    let mut reachable_group_slots: BTreeSet<u32> = BTreeSet::new();

    for (rule_idx, rule) in routes_v2.rules.iter().enumerate() {
        match rule.target {
            EffectiveTarget::Server { slot } => {
                let extracted = extracted_by_slot
                    .get(&slot)
                    .ok_or(CompileError::PolicyReferenceMissing)?;
                bindings.push(PlacementBinding::Fixed {
                    rule_idx,
                    server_slot: slot,
                });
                placement_requests.push(PlacementRequest::new(
                    OwnershipDomain::PolicyFixed,
                    extracted.effective.clone(),
                    LogicalOwner::PolicyFixed {
                        rule_id: rule.id.clone(),
                        server_slot: slot,
                    },
                    extracted.endpoints.clone(),
                ));
            }
            EffectiveTarget::Group { slot } => {
                if !groups_by_slot.contains_key(&slot) {
                    return Err(CompileError::PolicyReferenceMissing);
                }
                reachable_group_slots.insert(slot);
            }
            EffectiveTarget::Block
            | EffectiveTarget::Direct
            | EffectiveTarget::Proxy
            | EffectiveTarget::Unavailable { .. } => {}
        }
    }

    let mut max_members_per_group = 0usize;
    for &group_slot in &reachable_group_slots {
        let group = groups_by_slot[&group_slot];
        max_members_per_group = max_members_per_group.max(group.members.len());
        for (member_idx, &server_slot) in group.members.iter().enumerate() {
            let extracted = extracted_by_slot
                .get(&server_slot)
                .ok_or(CompileError::PolicyReferenceMissing)?;
            let member_slot = member_idx as u32;
            bindings.push(PlacementBinding::GroupMember {
                group_slot,
                member_slot,
                server_slot,
            });
            placement_requests.push(PlacementRequest::new(
                OwnershipDomain::PolicyGroup,
                extracted.effective.clone(),
                LogicalOwner::PolicyGroupMember {
                    group_slot,
                    member_slot,
                    server_slot,
                },
                extracted.endpoints.clone(),
            ));
        }
    }

    let mut tag_by_rule: BTreeMap<usize, String> = BTreeMap::new();
    let mut group_member_tags: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    let mut materialized: BTreeMap<String, Value> = BTreeMap::new();
    let mut policy_hosts = serde_json::Map::new();
    let mut policy_strategies = serde_json::Map::new();

    if !placement_requests.is_empty() {
        let assigned = registry
            .reconcile_retained_step(&placement_requests, retained, restart_reasons)
            .map_err(|err| match err {
                OutboundRegistryError::BudgetExceeded(budget) => budget_error_to_compile(budget),
                OutboundRegistryError::InvalidOutbound => CompileError::InvalidOutbound,
                _ => CompileError::InvalidRoute,
            })?;
        for (binding, tag) in bindings.into_iter().zip(assigned) {
            let server_slot = match binding {
                PlacementBinding::Fixed {
                    rule_idx,
                    server_slot,
                } => {
                    tag_by_rule.insert(rule_idx, tag.clone());
                    server_slot
                }
                PlacementBinding::GroupMember {
                    group_slot,
                    member_slot,
                    server_slot,
                } => {
                    group_member_tags
                        .entry(group_slot)
                        .or_default()
                        .push((member_slot, tag.clone()));
                    server_slot
                }
            };
            let extracted = &extracted_by_slot[&server_slot];
            materialized.entry(tag.clone()).or_insert_with(|| {
                let mut outbound = extracted.outbound.clone();
                outbound["tag"] = json!(tag);
                outbound
            });
            if !extracted.scoped_hosts.is_empty() {
                let host_map: serde_json::Map<String, Value> = extracted
                    .scoped_hosts
                    .iter()
                    .map(|(k, v)| (k.clone(), json!(v)))
                    .collect();
                policy_hosts
                    .entry(tag.clone())
                    .or_insert_with(|| Value::Object(host_map));
            }
            if let Some(strategy) = extracted.strategy_override {
                policy_strategies
                    .entry(tag.clone())
                    .or_insert_with(|| json!(strategy));
            }
        }
    }

    // Always place the reserved fail-closed policy blackhole outbound for v2 policy compilation
    // so the top-level elarniPolicy marker, PolicyManifest.blockTag, and exact group selectors
    // always bind to a dedicated blackhole outbound disjoint from primary/Recovery tags.
    let had_block = registry.entries().any(|entry| {
        entry.domain == OwnershipDomain::Helper
            && entry.owners.contains(&LogicalOwner::Helper {
                kind: crate::outbound_registry::HelperOwnerKind::PolicyBlock,
            })
    });
    let policy_block_tag = registry.allocate_policy_block().map_err(|err| match err {
        OutboundRegistryError::BudgetExceeded(budget) => budget_error_to_compile(budget),
        _ => CompileError::InvalidOutbound,
    })?;
    if !had_block {
        materialized
            .entry(policy_block_tag.clone())
            .or_insert_with(|| {
                json!({
                    "tag": policy_block_tag,
                    "protocol": "blackhole",
                    "settings": {"response": {"type": "none"}}
                })
            });
    }

    let exact_block_selector = format!("{EXACT_SELECTOR_PREFIX}{policy_block_tag}");
    let mut balancers: Vec<Value> = Vec::with_capacity(reachable_group_slots.len());
    let mut groups_manifest: Vec<PolicyGroupManifest> =
        Vec::with_capacity(reachable_group_slots.len());
    let mut owners_manifest: Vec<PolicyOwnerManifest> = Vec::new();
    let mut group_balancer_by_slot: BTreeMap<u32, String> = BTreeMap::new();
    let mut group_all_http: BTreeMap<u32, bool> = BTreeMap::new();

    for &group_slot in &reachable_group_slots {
        let group = groups_by_slot[&group_slot];
        let balancer_tag = registry
            .allocate_policy_balancer_tag(group_slot)
            .map_err(|_| CompileError::InvalidRoute)?;
        balancers.push(json!({
            "tag": balancer_tag,
            "selector": [exact_block_selector],
        }));
        let assigned_members = group_member_tags.remove(&group_slot).unwrap_or_default();
        let mut seen_tags_in_group: BTreeSet<String> = BTreeSet::new();
        let mut members_manifest: Vec<PolicyMemberManifest> =
            Vec::with_capacity(assigned_members.len());
        for (member_slot, tag) in assigned_members {
            if !seen_tags_in_group.insert(tag.clone()) {
                return Err(CompileError::InvalidPolicy("groups.members"));
            }
            members_manifest.push(PolicyMemberManifest {
                slot: member_slot,
                tag: tag.clone(),
                prepared: true,
            });
            owners_manifest.push(PolicyOwnerManifest {
                tag,
                group: group_slot,
                member: member_slot,
            });
        }
        let all_http = !group.members.is_empty()
            && group
                .members
                .iter()
                .all(|server_slot| extracted_by_slot[server_slot].is_http);
        group_all_http.insert(group_slot, all_http);
        group_balancer_by_slot.insert(group_slot, balancer_tag.clone());
        groups_manifest.push(PolicyGroupManifest {
            slot: group_slot,
            balancer: balancer_tag,
            strategy: group.strategy,
            members: members_manifest,
            selected: if group.strategy == PolicyGroupStrategy::Select {
                group.selected
            } else {
                None
            },
            interval_seconds: None,
            tolerance_ms: None,
        });
    }

    let unavailable_prefix = format!("{POLICY_RULE_PREFIX}unavailable-rule-");
    let mut arms = Vec::with_capacity(routes_v2.rules.len());
    let mut rules_manifest: Vec<PolicyRuleManifest> = Vec::new();
    for (rule_idx, rule) in routes_v2.rules.iter().enumerate() {
        match rule.target {
            EffectiveTarget::Proxy => {
                arms.extend(expand_policy_rule_arms(
                    rule,
                    targets.proxy_tag,
                    None,
                    None,
                )?);
            }
            EffectiveTarget::Direct => {
                arms.extend(expand_policy_rule_arms(
                    rule,
                    targets.direct_tag,
                    None,
                    None,
                )?);
            }
            EffectiveTarget::Block => {
                arms.extend(expand_policy_rule_arms(
                    rule,
                    targets.block_tag,
                    None,
                    None,
                )?);
            }
            EffectiveTarget::Unavailable { .. } => {
                arms.extend(expand_policy_rule_arms(
                    rule,
                    &policy_block_tag,
                    Some(&unavailable_prefix),
                    None,
                )?);
            }
            EffectiveTarget::Server { slot } => {
                let tag = tag_by_rule
                    .get(&rule_idx)
                    .ok_or(CompileError::PolicyReferenceMissing)?;
                let extracted = &extracted_by_slot[&slot];
                let udp_drop = extracted.is_http.then_some(policy_block_tag.as_str());
                arms.extend(expand_policy_rule_arms(
                    rule,
                    tag,
                    Some(POLICY_FIXED_RULE_PREFIX),
                    udp_drop,
                )?);
            }
            EffectiveTarget::Group { slot } => {
                let balancer_tag = group_balancer_by_slot
                    .get(&slot)
                    .ok_or(CompileError::PolicyReferenceMissing)?;
                let udp_drop = group_all_http
                    .get(&slot)
                    .copied()
                    .unwrap_or(false)
                    .then_some(policy_block_tag.as_str());
                let (group_arms, rule_tags) = expand_policy_group_rule_arms(
                    rule,
                    balancer_tag,
                    POLICY_GROUP_RULE_PREFIX,
                    udp_drop,
                )?;
                arms.extend(group_arms);
                rules_manifest.push(PolicyRuleManifest {
                    slot: rules_manifest.len() as u32,
                    tags: rule_tags,
                    group: slot,
                });
            }
        }
    }

    let fallback_tag = match routes_v2.fallback_action {
        Some(RouteAction::Proxy) => targets.proxy_tag,
        Some(RouteAction::Direct) => targets.direct_tag,
        Some(RouteAction::Block) => targets.block_tag,
        None => targets.fallback_when_none,
    };
    let revision = policy_routing.and_then(|pr| pr.revision).unwrap_or(0);
    let requires_default_proxy = compute_requires_default_proxy(
        routes_v2,
        targets.fallback_when_none_uses_proxy,
        targets.default_graph_has_client,
    );
    let policy_marker = policy_marker_json(revision, &policy_block_tag);
    let manifest_draft = PolicyManifestDraft {
        revision,
        block_tag: policy_block_tag,
        requires_default_proxy,
        groups: groups_manifest,
        rules: rules_manifest,
        owners: owners_manifest,
    };

    Ok(CompiledPolicyLayer {
        routes: CompiledRoutesV2 {
            arms,
            fallback: fallback_rule(fallback_tag),
        },
        balancers,
        extra_outbounds: materialized.into_iter().collect(),
        policy_hosts,
        policy_strategies,
        policy_marker,
        manifest_draft,
        reachable_groups: reachable_group_slots.len(),
        max_members_per_group,
    })
}

/// Returns the `(server_slots, group_slots)` reachable from `routes_v2` (direct fixed server
/// rules plus members of referenced policy groups). Unreachable optional-only policy targets are
/// excluded so they are neither extracted nor charged as mandatory primary inputs.
pub(crate) fn reachable_policy_slots(
    routes_v2: &RouteModelV2,
    policy_routing: Option<&PolicyRoutingRuntime>,
) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let mut server_slots = BTreeSet::new();
    let mut group_slots = BTreeSet::new();
    for rule in &routes_v2.rules {
        match rule.target {
            EffectiveTarget::Server { slot } => {
                server_slots.insert(slot);
            }
            EffectiveTarget::Group { slot } => {
                group_slots.insert(slot);
            }
            EffectiveTarget::Block
            | EffectiveTarget::Direct
            | EffectiveTarget::Proxy
            | EffectiveTarget::Unavailable { .. } => {}
        }
    }
    if let Some(pr) = policy_routing {
        for group in &pr.groups {
            if group_slots.contains(&group.slot) {
                server_slots.extend(group.members.iter().copied());
            }
        }
    }
    (server_slots, group_slots)
}

/// Tracks committed serialized input bytes and already-charged `policyRouting` server/group slots
/// so shared policy targets are charged once and optional-only targets commit transactionally.
#[derive(Clone, Default)]
pub(crate) struct ChargedPolicyInputs {
    pub(crate) bytes: usize,
    pub(crate) server_slots: BTreeSet<u32>,
    pub(crate) group_slots: BTreeSet<u32>,
}

/// Enforces the device-class combined serialized input byte budget (e.g. 768 KiB on iOS)
/// for required primary-reachable inputs before profile/target extraction or expansion (Plan §2.2).
///
/// Optional Recovery inputs (`failoverServers`, `failoverCandidates`, and optional-only
/// `policyRouting` targets referenced only by distinct backup candidates) are staged individually
/// via [`stage_optional_policy_input_bytes`] and committed only after successful admission.
pub(crate) fn check_policy_input_budget(
    primary_input: &Value,
    routes_v2: &RouteModelV2,
    runtime: &RuntimeOptions,
    budget_class: DeviceClass,
) -> Result<ChargedPolicyInputs, CompileError> {
    fn charge<T: serde::Serialize>(
        total: &mut usize,
        value: &T,
        limit: usize,
    ) -> Result<(), CompileError> {
        *total = crate::policy_budget::checked_add_serialized_json_bytes(
            *total,
            value,
            limit,
            crate::policy_budget::BudgetDimension::InputBytes,
        )
        .map_err(budget_error_to_compile)?;
        Ok(())
    }

    let (reachable_servers, reachable_groups) =
        reachable_policy_slots(routes_v2, runtime.policy_routing.as_ref());
    let limits = crate::policy_budget::PolicyBudgetLimits::for_device_class(budget_class, true);
    let Some(max_input_bytes) = limits.input_bytes else {
        return Ok(ChargedPolicyInputs {
            bytes: 0,
            server_slots: reachable_servers,
            group_slots: reachable_groups,
        });
    };
    let max_input_bytes = usize::try_from(max_input_bytes).unwrap_or(usize::MAX);
    let mut total = 0usize;
    charge(&mut total, primary_input, max_input_bytes)?;
    charge(&mut total, routes_v2, max_input_bytes)?;
    if let Some(pr) = &runtime.policy_routing {
        for target in &pr.servers {
            if !reachable_servers.contains(&target.slot) {
                continue;
            }
            charge(&mut total, &target.server, max_input_bytes)?;
            if !target.dns_hosts.is_empty() {
                charge(&mut total, &target.dns_hosts, max_input_bytes)?;
            }
        }
        for group in &pr.groups {
            if reachable_groups.contains(&group.slot) {
                charge(&mut total, group, max_input_bytes)?;
            }
        }
    }
    for per_app in &runtime.per_app_targets {
        if let Some(server) = &per_app.server {
            charge(&mut total, server, max_input_bytes)?;
        }
    }
    if let Some(custom_dns) = &runtime.custom_dns {
        charge(&mut total, custom_dns, max_input_bytes)?;
    }
    Ok(ChargedPolicyInputs {
        bytes: total,
        server_slots: reachable_servers,
        group_slots: reachable_groups,
    })
}

/// Stages one optional Recovery candidate's serialized input bytes — including any newly reachable
/// `policyRouting` server/group slots not yet charged by primary or previously admitted candidates
/// — against `limits.input_bytes` without mutating `charged`, returning the updated snapshot to
/// commit only on successful admission.
pub(crate) fn stage_optional_policy_input_bytes(
    charged: &ChargedPolicyInputs,
    server: &Value,
    routes: Option<&RouteModel>,
    routes_v2: Option<&RouteModelV2>,
    policy_routing: Option<&PolicyRoutingRuntime>,
    limits: &crate::policy_budget::PolicyBudgetLimits,
) -> Result<ChargedPolicyInputs, CompileError> {
    let mut next = charged.clone();
    let Some(max_input_bytes) = limits.input_bytes else {
        return Ok(next);
    };
    let max_input_bytes = usize::try_from(max_input_bytes).unwrap_or(usize::MAX);
    next.bytes = crate::policy_budget::checked_add_serialized_json_bytes(
        next.bytes,
        server,
        max_input_bytes,
        crate::policy_budget::BudgetDimension::InputBytes,
    )
    .map_err(budget_error_to_compile)?;
    if let Some(cand_routes) = routes {
        next.bytes = crate::policy_budget::checked_add_serialized_json_bytes(
            next.bytes,
            cand_routes,
            max_input_bytes,
            crate::policy_budget::BudgetDimension::InputBytes,
        )
        .map_err(budget_error_to_compile)?;
    }
    if let Some(cand_routes_v2) = routes_v2 {
        next.bytes = crate::policy_budget::checked_add_serialized_json_bytes(
            next.bytes,
            cand_routes_v2,
            max_input_bytes,
            crate::policy_budget::BudgetDimension::InputBytes,
        )
        .map_err(budget_error_to_compile)?;
        if let Some(pr) = policy_routing {
            let (cand_servers, cand_groups) = reachable_policy_slots(cand_routes_v2, Some(pr));
            for target in &pr.servers {
                if cand_servers.contains(&target.slot) && next.server_slots.insert(target.slot) {
                    next.bytes = crate::policy_budget::checked_add_serialized_json_bytes(
                        next.bytes,
                        &target.server,
                        max_input_bytes,
                        crate::policy_budget::BudgetDimension::InputBytes,
                    )
                    .map_err(budget_error_to_compile)?;
                    if !target.dns_hosts.is_empty() {
                        next.bytes = crate::policy_budget::checked_add_serialized_json_bytes(
                            next.bytes,
                            &target.dns_hosts,
                            max_input_bytes,
                            crate::policy_budget::BudgetDimension::InputBytes,
                        )
                        .map_err(budget_error_to_compile)?;
                    }
                }
            }
            for group in &pr.groups {
                if cand_groups.contains(&group.slot) && next.group_slots.insert(group.slot) {
                    next.bytes = crate::policy_budget::checked_add_serialized_json_bytes(
                        next.bytes,
                        group,
                        max_input_bytes,
                        crate::policy_budget::BudgetDimension::InputBytes,
                    )
                    .map_err(budget_error_to_compile)?;
                }
            }
        }
    }
    Ok(next)
}

pub(crate) fn enforce_policy_compile_budget(
    registry: &crate::outbound_registry::OutboundRegistry,
    config: &Value,
    budget_class: DeviceClass,
    reachable_groups: usize,
    max_members_per_group: usize,
) -> Result<(), CompileError> {
    let limits = crate::policy_budget::PolicyBudgetLimits::for_device_class(budget_class, true);
    let summary = registry.budget_summary().map_err(budget_error_to_compile)?;
    let policy_servers = summary
        .policy_fixed_outbounds
        .checked_add(summary.policy_group_outbounds)
        .ok_or(CompileError::PolicyBudgetExceeded {
            dimension: crate::policy_budget::BudgetDimension::AdditionalUniquePolicyServers,
            actual: None,
            allowed: limits.additional_unique_policy_servers,
        })?;
    if policy_servers > limits.additional_unique_policy_servers {
        return Err(CompileError::PolicyBudgetExceeded {
            dimension: crate::policy_budget::BudgetDimension::AdditionalUniquePolicyServers,
            actual: Some(policy_servers),
            allowed: limits.additional_unique_policy_servers,
        });
    }
    if (reachable_groups as u64) > limits.reachable_policy_groups {
        return Err(CompileError::PolicyBudgetExceeded {
            dimension: crate::policy_budget::BudgetDimension::ReachablePolicyGroups,
            actual: Some(reachable_groups as u64),
            allowed: limits.reachable_policy_groups,
        });
    }
    if (max_members_per_group as u64) > limits.members_per_reachable_group {
        return Err(CompileError::PolicyBudgetExceeded {
            dimension: crate::policy_budget::BudgetDimension::MembersPerReachableGroup,
            actual: Some(max_members_per_group as u64),
            allowed: limits.members_per_reachable_group,
        });
    }
    registry
        .check_final_config_budget(config, &limits)
        .map_err(budget_error_to_compile)?;
    Ok(())
}

pub(crate) fn parse_strict_decimal_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn has_valid_percent_escapes(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// Strictly validates a scheme-with-authority DNS URL (`https://`, `h2c://`) so Rust validation
/// agrees with Go's RFC 3986 `net/url.Parse` used by Xray (`app/dns/nameserver.go`):
/// requires an explicit `scheme://` authority with non-empty host, decimal-only non-zero port,
/// no userinfo/fragment/backslashes, and valid `%HH` percent-escapes across the original string.
fn parse_strict_url_dns_server(address: &str, expected_scheme: &str) -> Option<url::Url> {
    if address.is_empty()
        || address.trim() != address
        || address.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let prefix = address.get(..expected_scheme.len())?;
    if !prefix.eq_ignore_ascii_case(expected_scheme) {
        return None;
    }
    let after_scheme = address.get(expected_scheme.len()..)?.strip_prefix("://")?;
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if authority.is_empty()
        || authority.chars().any(|c| {
            matches!(
                c,
                '\\' | '@' | '%' | '<' | '>' | '"' | '{' | '}' | '|' | '^' | '`'
            )
        })
    {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_host, tail) = after_open.split_once(']')?;
        ipv6_host.parse::<std::net::Ipv6Addr>().ok()?;
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            parse_strict_decimal_port(port_str)?;
        }
    } else if let Some((raw_host, port_str)) = authority.split_once(':') {
        if raw_host.is_empty() || port_str.contains(':') {
            return None;
        }
        parse_strict_decimal_port(port_str)?;
    }
    if !has_valid_percent_escapes(address) {
        return None;
    }
    let url = url::Url::parse(address).ok()?;
    if url.scheme() != expected_scheme
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return None;
    }
    Some(url)
}

/// What Xray escapes itself in the path of a resolver's URL. It then builds the whole path anew, and
/// an escaped slash in it becomes a plain one.
const DOH_ESCAPED: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// The resolver that a DNS over HTTPS address names, and the address in the one form that the config
/// carries. Saved settings hold spaces around an address and in its path, and an empty port.
fn doh_dns_server(address: &str) -> Option<(String, url::Url)> {
    let address = address.trim();
    if address.chars().any(char::is_control) {
        return None;
    }
    let (scheme, rest) = address.split_once("://")?;
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let authority = authority.strip_suffix(':').unwrap_or(authority);
    let path = percent_encoding::utf8_percent_encode(path, DOH_ESCAPED);
    let text = format!("{scheme}://{authority}{path}");
    let url = parse_strict_url_dns_server(&text, "https")?;
    // Xray takes "192.0.2.010" and "0x7f.1" for names, so no rule for the address would hold them.
    if let Some(url::Host::Ipv4(ip)) = url.host()
        && authority.split(':').next()?.parse() != Ok(ip)
    {
        return None;
    }
    // Xray checks the certificate of an international name only under its ASCII form.
    let text = if text.is_ascii() {
        text
    } else {
        text.replacen(authority.split(':').next()?, url.host_str()?, 1)
    };
    Some((text, url))
}

/// Parses a validated `https://` DoH DNS resolver (Plan §2.5 F6).
pub(crate) fn valid_doh_dns_server(address: &str) -> Option<url::Url> {
    doh_dns_server(address).map(|(_, url)| url)
}

/// A resolver's address as the config carries it: what the checks, rules and redirects read.
pub(crate) fn dns_server_text(address: &str) -> String {
    doh_dns_server(address).map_or_else(|| address.to_owned(), |(text, _)| text)
}

fn valid_h2c_dns_server(address: &str) -> Option<url::Url> {
    parse_strict_url_dns_server(address, "h2c")
}

/// Parses a validated `tcp://<ip>[:port]` plain-IP TCP DNS resolver (Plan §2.5 F6).
/// Rejects `tcp+local://`, hostnames, userinfo, paths, queries, fragments, and port 0.
pub(crate) fn valid_tcp_dns_server(address: &str) -> Option<(IpAddr, u16)> {
    let rest = address.strip_prefix("tcp://")?;
    if rest.is_empty()
        || rest.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return None;
    }
    if let Some(after_open) = rest.strip_prefix('[') {
        let (host, tail) = after_open.split_once(']')?;
        let ip = host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            53
        } else {
            let port_str = tail.strip_prefix(':')?;
            parse_strict_decimal_port(port_str)?
        };
        return Some((IpAddr::V6(ip), port));
    }
    if let Ok(ip) = rest.parse::<std::net::Ipv4Addr>() {
        return Some((IpAddr::V4(ip), 53));
    }
    let (host, port_str) = rest.rsplit_once(':')?;
    let ip = host.parse::<std::net::Ipv4Addr>().ok()?;
    let port = parse_strict_decimal_port(port_str)?;
    Some((IpAddr::V4(ip), port))
}

/// Shared strict DNS resolver validator used identically across standalone
/// compilation and inherited provider DNS validation (Plan §2.5 F6, PR 21).
pub(crate) fn validate_dns_resolver_address(
    address: &str,
    allow_provider_schemes: bool,
) -> Result<DnsServerTransport, CompileError> {
    if allow_provider_schemes && crate::profile::uses_fake_dns(&json!({"servers": [address]})) {
        return Ok(DnsServerTransport::FakeDns);
    }
    if address.parse::<IpAddr>().is_ok() {
        return Ok(DnsServerTransport::UdpOnly);
    }
    if valid_tcp_dns_server(address).is_some()
        || valid_doh_dns_server(address).is_some()
        || allow_provider_schemes && valid_h2c_dns_server(address).is_some()
    {
        return Ok(DnsServerTransport::TcpCapable);
    }
    Err(CompileError::InvalidDns)
}

/// Validates a JSON DNS server entry (either a bare string or an object with `"address"` and
/// optional non-zero `"port"`).
pub(crate) fn validate_dns_server_entry(
    server: &Value,
    allow_provider_schemes: bool,
) -> Result<DnsServerTransport, CompileError> {
    let addr = server
        .as_str()
        .or_else(|| server.get("address").and_then(Value::as_str))
        .ok_or(CompileError::InvalidDns)?;
    if addr == "fakedns" {
        return Ok(DnsServerTransport::FakeDns);
    }
    if let Some(obj) = server.as_object()
        && let Some(port_val) = obj.get("port").filter(|v| !v.is_null())
    {
        let valid_port = port_val
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .is_some_and(|p| p != 0);
        if !valid_port {
            return Err(CompileError::InvalidDns);
        }
    }
    validate_dns_resolver_address(addr, allow_provider_schemes)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DomainPattern {
    Full(String),
    Suffix(String),
    Keyword(String),
    Dotless(String),
    Opaque,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OverlapKind {
    Disjoint,
    Definite,
    Ambiguous,
}

fn ends_label(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix)
        .is_some_and(|head| head.ends_with('.'))
}

fn parse_domain_pattern(raw: &str) -> DomainPattern {
    if raw.is_empty() || raw.starts_with('!') {
        return DomainPattern::Opaque;
    }
    if let Some(exact) = raw.strip_prefix("full:") {
        return crate::dns_names::canonical_query_name(exact)
            .map_or(DomainPattern::Opaque, DomainPattern::Full);
    }
    if let Some(suffix) = raw.strip_prefix("domain:") {
        let suffix = suffix.strip_prefix('.').unwrap_or(suffix);
        return crate::dns_names::canonical_query_name(suffix)
            .map_or(DomainPattern::Opaque, DomainPattern::Suffix);
    }
    if let Some(keyword) = raw.strip_prefix("keyword:") {
        if keyword.is_empty() {
            return DomainPattern::Opaque;
        }
        return DomainPattern::Keyword(keyword.to_ascii_lowercase());
    }
    if let Some(dotless) = raw.strip_prefix("dotless:") {
        return DomainPattern::Dotless(dotless.to_ascii_lowercase());
    }
    if ["regexp:", "geosite:", "ext:", "ext-domain:", "ext-site:"]
        .iter()
        .any(|prefix| raw.starts_with(prefix))
    {
        return DomainPattern::Opaque;
    }
    DomainPattern::Keyword(raw.to_ascii_lowercase())
}

fn matcher_covers_dns_name(pattern: &DomainPattern, name: &crate::dns_names::DnsName) -> bool {
    use crate::dns_names::DnsName;
    match (pattern, name) {
        (DomainPattern::Full(x), DnsName::Exact(d)) => x == d,
        (DomainPattern::Suffix(s), DnsName::Exact(d)) => d == s || ends_label(d, s),
        (DomainPattern::Keyword(k), DnsName::Exact(d)) => d.contains(k.as_str()),
        (DomainPattern::Dotless(k), DnsName::Exact(d)) => {
            !d.contains('.') && d.contains(k.as_str())
        }
        (DomainPattern::Suffix(s), DnsName::Wildcard(w)) => w == s || ends_label(w, s),
        (DomainPattern::Keyword(k), DnsName::Wildcard(w)) => w.contains(k.as_str()),
        _ => false,
    }
}

fn matcher_overlaps_dns_name(
    pattern: &DomainPattern,
    name: &crate::dns_names::DnsName,
) -> OverlapKind {
    use crate::dns_names::DnsName;
    match (pattern, name) {
        (DomainPattern::Opaque, _) => OverlapKind::Ambiguous,
        (DomainPattern::Full(x), DnsName::Exact(d)) => {
            if x == d {
                OverlapKind::Definite
            } else {
                OverlapKind::Disjoint
            }
        }
        (DomainPattern::Suffix(s), DnsName::Exact(d)) => {
            if d == s || ends_label(d, s) {
                OverlapKind::Definite
            } else {
                OverlapKind::Disjoint
            }
        }
        (DomainPattern::Keyword(k), DnsName::Exact(d)) => {
            if d.contains(k.as_str()) {
                OverlapKind::Definite
            } else {
                OverlapKind::Disjoint
            }
        }
        (DomainPattern::Dotless(k), DnsName::Exact(d)) => {
            if !d.contains('.') && d.contains(k.as_str()) {
                OverlapKind::Definite
            } else {
                OverlapKind::Disjoint
            }
        }
        (DomainPattern::Full(x), DnsName::Wildcard(w)) => {
            if ends_label(x, w) {
                OverlapKind::Definite
            } else {
                OverlapKind::Disjoint
            }
        }
        (DomainPattern::Suffix(s), DnsName::Wildcard(w)) => {
            if w == s || ends_label(w, s) || ends_label(s, w) {
                OverlapKind::Definite
            } else {
                OverlapKind::Disjoint
            }
        }
        (DomainPattern::Keyword(_), DnsName::Wildcard(_)) => OverlapKind::Definite,
        (DomainPattern::Dotless(_), DnsName::Wildcard(_)) => OverlapKind::Disjoint,
    }
}

fn matcher_covered_by(child: &DomainPattern, parent: &DomainPattern) -> bool {
    match (child, parent) {
        (DomainPattern::Full(c), DomainPattern::Full(p)) => c == p,
        (DomainPattern::Full(c), DomainPattern::Suffix(p)) => c == p || ends_label(c, p),
        (DomainPattern::Full(c), DomainPattern::Keyword(p)) => c.contains(p.as_str()),
        (DomainPattern::Full(c), DomainPattern::Dotless(p)) => {
            !c.contains('.') && c.contains(p.as_str())
        }
        (DomainPattern::Suffix(c), DomainPattern::Suffix(p)) => c == p || ends_label(c, p),
        (DomainPattern::Suffix(c), DomainPattern::Keyword(p)) => c.contains(p.as_str()),
        (DomainPattern::Keyword(c), DomainPattern::Keyword(p)) => c.contains(p.as_str()),
        (DomainPattern::Dotless(c), DomainPattern::Dotless(p)) => c.contains(p.as_str()),
        _ => false,
    }
}

fn matchers_may_overlap(a: &DomainPattern, b: &DomainPattern) -> bool {
    match (a, b) {
        (DomainPattern::Opaque, _) | (_, DomainPattern::Opaque) => true,
        (DomainPattern::Full(_), other) => matcher_covered_by(a, other),
        (other, DomainPattern::Full(_)) => matcher_covered_by(b, other),
        (DomainPattern::Suffix(x), DomainPattern::Suffix(y)) => {
            x == y || ends_label(x, y) || ends_label(y, x)
        }
        (DomainPattern::Suffix(_), DomainPattern::Keyword(_))
        | (DomainPattern::Keyword(_), DomainPattern::Suffix(_)) => true,
        (DomainPattern::Suffix(x), DomainPattern::Dotless(k))
        | (DomainPattern::Dotless(k), DomainPattern::Suffix(x)) => {
            !x.contains('.') && x.contains(k.as_str())
        }
        (DomainPattern::Keyword(_), DomainPattern::Keyword(_))
        | (DomainPattern::Keyword(_), DomainPattern::Dotless(_))
        | (DomainPattern::Dotless(_), DomainPattern::Keyword(_))
        | (DomainPattern::Dotless(_), DomainPattern::Dotless(_)) => true,
    }
}

/// Evaluates `SystemDomains` against ordered `RouteModelV2` rules (Plan §2.5 F6, PR 21):
/// - Disables system DNS cleanly when `system_dns_unavailable` (Strict mode).
/// - Suppresses local resolution for definitely protected entries and records a structured warning.
/// - Refuses ambiguous unsafe overlaps (opaque `geosite:` / `ext:` / `regexp:` protected rules)
///   with `CompileError::PolicyDnsConflict`.
pub(crate) fn resolve_system_domains_v2(
    routes: &RouteModelV2,
    system_domains: &[String],
    system_dns_unavailable: bool,
) -> Result<(Vec<String>, Vec<PolicyDnsWarning>), CompileError> {
    if system_dns_unavailable || system_domains.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut kept = Vec::with_capacity(system_domains.len());
    let mut warnings = Vec::new();
    for raw_entry in system_domains {
        let entry = crate::dns_names::parse_dns_name(raw_entry).ok_or(CompileError::InvalidDns)?;
        let mut direct_patterns: Vec<DomainPattern> = Vec::new();
        let mut suppressed = false;
        'rules: for rule in &routes.rules {
            if rule.domains.is_empty() {
                continue;
            }
            if rule.target == EffectiveTarget::Direct {
                for raw_matcher in &rule.domains {
                    let pattern = parse_domain_pattern(raw_matcher);
                    if matcher_covers_dns_name(&pattern, &entry) {
                        break 'rules;
                    }
                    if !matches!(pattern, DomainPattern::Opaque) {
                        direct_patterns.push(pattern);
                    }
                }
            } else {
                for raw_matcher in &rule.domains {
                    let pattern = parse_domain_pattern(raw_matcher);
                    if !matches!(pattern, DomainPattern::Opaque)
                        && direct_patterns
                            .iter()
                            .any(|direct| matcher_covered_by(&pattern, direct))
                    {
                        continue;
                    }
                    match matcher_overlaps_dns_name(&pattern, &entry) {
                        OverlapKind::Disjoint => {}
                        OverlapKind::Definite => {
                            suppressed = true;
                            warnings.push(PolicyDnsWarning {
                                code: "system_domain_suppressed".to_owned(),
                                domain: raw_entry.clone(),
                                rule_id: rule.id.clone(),
                            });
                            break 'rules;
                        }
                        OverlapKind::Ambiguous => {
                            return Err(CompileError::PolicyDnsConflict(
                                "systemDomains overlaps an opaque protected rule",
                            ));
                        }
                    }
                }
            }
        }
        if !suppressed {
            kept.push(raw_entry.clone());
        }
    }
    Ok((kept, warnings))
}

/// Reports whether compiled routing can trigger preliminary DNS lookups via `elarni-dns-client`
/// before a final rule target is known (`IPIfNonMatch` or `IPOnDemand` with at least one IP rule).
pub(crate) fn routes_need_preliminary_dns(
    config: &Value,
    routes_v2: &RouteModelV2,
    provider_rules: &[Value],
) -> bool {
    let strategy = config
        .pointer("/routing/domainStrategy")
        .and_then(Value::as_str);
    if !matches!(strategy, Some("IPIfNonMatch" | "IPOnDemand")) {
        return false;
    }
    routes_v2.rules.iter().any(|rule| !rule.ips.is_empty())
        || provider_rules.iter().any(|rule| {
            rule.get("ip")
                .and_then(Value::as_array)
                .is_some_and(|ips| !ips.is_empty())
        })
}

fn json_field_ci<'a>(value: &'a Value, canonical_lower: &str) -> Option<&'a Value> {
    let obj = value.as_object()?;
    if let Some(exact) = obj.get(canonical_lower) {
        return Some(exact);
    }
    obj.iter()
        .find(|(k, _)| crate::policy_manifest::fold_key(k) == canonical_lower)
        .map(|(_, v)| v)
}

/// Decodes an Xray `conf.StringList` (`infra/conf/common.go:28-41`):
/// - JSON array: elements are preserved verbatim (no comma splitting inside elements).
/// - JSON string: split on `,` (`strings.Split(rawstr, ",")`).
/// - Missing / null / empty array: `None` (unrestricted).
fn xray_string_list_items(val: Option<&Value>) -> Option<Vec<&str>> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.split(',').collect()),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                None
            } else {
                Some(items.iter().filter_map(Value::as_str).collect())
            }
        }
        _ => Some(Vec::new()),
    }
}

/// Matches Xray `conf.NetworkList` (`infra/conf/common.go:92-110`):
/// - JSON string: split on `,`, each entry compared case-insensitively (`Network.Build`).
/// - JSON array: each array element compared verbatim case-insensitively (NO comma splitting).
/// - Missing / null / empty array: unrestricted (`true`).
fn xray_network_covers(network: Option<&Value>, req_net: &str) -> bool {
    match network {
        None | Some(Value::Null) => true,
        Some(Value::String(raw)) => raw
            .split(',')
            .any(|part| part.eq_ignore_ascii_case(req_net)),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return true;
            }
            items
                .iter()
                .filter_map(Value::as_str)
                .any(|item| item.eq_ignore_ascii_case(req_net))
        }
        _ => false,
    }
}

fn xray_port_covers(port_val: Option<&Value>, req_port: u16) -> bool {
    match port_val {
        None | Some(Value::Null) => true,
        Some(Value::Number(num)) => num.as_u64() == Some(u64::from(req_port)),
        Some(Value::String(raw)) => {
            if raw.trim().is_empty() {
                return true;
            }
            raw.split(',').any(|segment| {
                let seg = segment.trim();
                if let Some((start_s, end_s)) = seg.split_once('-') {
                    if let (Ok(start), Ok(end)) =
                        (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
                    {
                        return start <= req_port && req_port <= end;
                    }
                    return false;
                }
                seg.parse::<u16>() == Ok(req_port)
            })
        }
        _ => false,
    }
}

fn rule_has_extra_matchers(rule: &Value) -> bool {
    const EXTRA: &[&str] = &[
        "protocol",
        "source",
        "sourceip",
        "sourceport",
        "user",
        "attrs",
        "process",
        "localip",
        "localport",
        "localos",
        "vlessroute",
    ];
    rule.as_object().is_some_and(|obj| {
        obj.iter().any(|(key, v)| {
            let folded = crate::policy_manifest::fold_key(key);
            EXTRA.iter().any(|extra| folded == *extra)
                && match v {
                    Value::Null => false,
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(m) => !m.is_empty(),
                    // Xray StringList unmarshals "" into [""] (non-empty matcher that restricts the rule).
                    _ => true,
                }
        })
    })
}

/// Xray `RawFieldRule` (`infra/conf/router.go:185-199`) reads `domain` and then replaces it with
/// `domains` whenever `domains` is present and non-null.
fn rule_domains_field(rule: &Value) -> Option<&Value> {
    if let Some(domains) = json_field_ci(rule, "domains").filter(|v| !v.is_null()) {
        return Some(domains);
    }
    json_field_ci(rule, "domain").filter(|v| !v.is_null())
}

fn rule_inbound_matches(rule: &Value, dns_tag: &str) -> bool {
    match xray_string_list_items(json_field_ci(rule, "inboundtag")) {
        None => true,
        Some(tags) => tags.into_iter().any(|t| t == dns_tag),
    }
}

fn rule_ip_covers_exact(rule: &Value, req_ip: Option<&str>) -> Option<bool> {
    let ips = xray_string_list_items(json_field_ci(rule, "ip"))?;
    let Some(target_ip) = req_ip else {
        return Some(false);
    };
    let parsed_target = target_ip.parse::<IpAddr>().ok();
    let matched = ips.into_iter().any(|entry| {
        if entry == target_ip {
            return true;
        }
        if let (Some(target), Some((base, prefix))) = (parsed_target, entry.split_once('/'))
            && let (Ok(base_ip), Ok(bits)) = (base.parse::<IpAddr>(), prefix.parse::<u8>())
        {
            return match (target, base_ip) {
                (IpAddr::V4(t), IpAddr::V4(b)) => bits == 32 && t == b,
                (IpAddr::V6(t), IpAddr::V6(b)) => bits == 128 && t == b,
                _ => false,
            };
        }
        false
    });
    Some(matched)
}

fn rule_domain_covers_exact(rule: &Value, req_domain: Option<&str>) -> Option<bool> {
    let domains = xray_string_list_items(rule_domains_field(rule))?;
    let Some(target_dom) = req_domain else {
        return Some(false);
    };
    let target_lower = target_dom.to_ascii_lowercase();
    let matched = domains.into_iter().any(|entry| {
        if let Some(full) = entry.strip_prefix("full:") {
            full.eq_ignore_ascii_case(&target_lower)
        } else if let Some(suffix) = entry.strip_prefix("domain:") {
            let suffix = suffix
                .strip_prefix('.')
                .unwrap_or(suffix)
                .to_ascii_lowercase();
            target_lower == suffix || ends_label(&target_lower, &suffix)
        } else {
            false
        }
    });
    Some(matched)
}

fn rule_explicitly_pins_dns_inbound(rule: &Value, dns_tag: &str) -> bool {
    xray_string_list_items(json_field_ci(rule, "inboundtag"))
        .is_some_and(|tags| tags.into_iter().any(|t| t == dns_tag))
}

struct DnsPinTarget<'a> {
    network: &'a str,
    port: u16,
    ip: Option<&'a str>,
    domain: Option<&'a str>,
    expect_block_tag: Option<&'a str>,
}

fn dns_transport_covered_protected(
    rules: &[Value],
    downstream_rules: &[Value],
    direct_outbound_tags: &BTreeSet<String>,
    direct_balancer_tags: &BTreeSet<String>,
    dns_tag: &str,
    target: &DnsPinTarget<'_>,
) -> bool {
    for rule in rules.iter().chain(downstream_rules.iter()) {
        if !rule_inbound_matches(rule, dns_tag) {
            continue;
        }
        if !xray_network_covers(json_field_ci(rule, "network"), target.network)
            || !xray_port_covers(json_field_ci(rule, "port"), target.port)
        {
            continue;
        }
        let target_tag = json_field_ci(rule, "outboundtag")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let balancer_tag = json_field_ci(rule, "balancertag")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let is_direct = target_tag.is_some_and(|tag| direct_outbound_tags.contains(tag))
            || (target_tag.is_none()
                && balancer_tag.is_some_and(|bal| direct_balancer_tags.contains(bal)));
        if is_direct {
            // Treat extra matchers asymmetrically: they can never prove an earlier Direct rule
            // is harmless (e.g. `localOS` matches the current host OS in Xray). If this Direct
            // rule's inbound/network/port/ip/domain can match before any protected pin covers
            // the target, the lookup is NOT safely covered.
            let ip_may_match = match rule_ip_covers_exact(rule, target.ip) {
                None => true,
                Some(true) => true,
                Some(false) => {
                    xray_string_list_items(json_field_ci(rule, "ip")).is_some_and(|ips| {
                        ips.into_iter().any(|e| {
                            e.starts_with('!')
                                || e.starts_with("geoip:")
                                || e.starts_with("ext:")
                                || e.contains('/')
                        })
                    })
                }
            };
            let dom_may_match = match rule_domain_covers_exact(rule, target.domain) {
                None => true,
                Some(true) => true,
                Some(false) => {
                    xray_string_list_items(rule_domains_field(rule)).is_some_and(|doms| {
                        doms.into_iter()
                            .any(|e| !e.starts_with("full:") && !e.starts_with("domain:"))
                    })
                }
            };
            if ip_may_match && dom_may_match {
                return false;
            }
            continue;
        }
        if rule_has_extra_matchers(rule) || !rule_explicitly_pins_dns_inbound(rule, dns_tag) {
            continue;
        }
        let ip_ok = rule_ip_covers_exact(rule, target.ip).unwrap_or(true);
        let dom_ok = rule_domain_covers_exact(rule, target.domain).unwrap_or(true);
        if !ip_ok || !dom_ok {
            continue;
        }
        if let Some(want_block) = target.expect_block_tag {
            return target_tag == Some(want_block);
        }
        if target_tag.is_some() || balancer_tag.is_some() {
            return true;
        }
    }
    false
}

/// Ensures **every** reachable remote resolver in `dns["servers"]` (including per-server custom
/// `tag`s, domain-matched `skipFallback: true` resolvers, which Xray queries before fallback
/// filtering, and the first resolver, its last resort) has explicit `inboundTag:
/// [effective_server_tag]` pin rule(s) covering its actual network/port/target transports, and the
/// resolver that other record types are forwarded to has them under [dns_tag], so
/// `fallback_action: Direct`, secondary resolver fallbacks, or partial provider DNS rules ahead of
/// `MATCH,DIRECT` cannot divert protected or preliminary lookups (Plan §2.5 F6, PR 21). Rejects
/// configurations where coverage cannot be established.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ensure_protected_dns_pin_rules<F>(
    dns: &Value,
    rules: &mut Vec<Value>,
    downstream_rules: &[Value],
    direct_outbound_tags: &BTreeSet<String>,
    direct_balancer_tags: &BTreeSet<String>,
    dns_tag: &str,
    primary_is_http: bool,
    apply_target: F,
    block_tag: &str,
) -> Result<(), CompileError>
where
    F: Fn(&mut Value),
{
    let Some(servers) = json_field_ci(dns, "servers").and_then(Value::as_array) else {
        return Ok(());
    };
    let mut pins = Vec::new();
    let make_rule =
        |server_tag: &str, network: &str, port: u16, ip: Option<&str>, domain: Option<&str>| {
            let mut rule = json!({
                "type": "field",
                "network": network,
                "port": port,
                "inboundTag": [server_tag],
            });
            if let Some(ip) = ip {
                rule["ip"] = json!([ip]);
            }
            if let Some(domain) = domain {
                rule["domain"] = json!([format!("full:{domain}")]);
            }
            rule
        };

    let need_pin = |current_pins: &[Value],
                    server_tag: &str,
                    req_net: &str,
                    req_port: u16,
                    req_ip: Option<&str>,
                    req_domain: Option<&str>,
                    block: bool| {
        let target = DnsPinTarget {
            network: req_net,
            port: req_port,
            ip: req_ip,
            domain: req_domain,
            expect_block_tag: block.then_some(block_tag),
        };
        !(dns_transport_covered_protected(
            rules,
            downstream_rules,
            direct_outbound_tags,
            direct_balancer_tags,
            server_tag,
            &target,
        ) || dns_transport_covered_protected(
            current_pins,
            &[],
            direct_outbound_tags,
            direct_balancer_tags,
            server_tag,
            &target,
        ))
    };

    let mut push_transport = |server_tag: &str,
                              want_tcp: bool,
                              want_udp: bool,
                              port: u16,
                              ip: Option<&str>,
                              domain: Option<&str>| {
        let tcp_needed = want_tcp && need_pin(&pins, server_tag, "tcp", port, ip, domain, false);
        let udp_needed = want_udp
            && !primary_is_http
            && need_pin(&pins, server_tag, "udp", port, ip, domain, false);
        let udp_block_needed = want_udp
            && primary_is_http
            && need_pin(&pins, server_tag, "udp", port, ip, domain, true);
        if tcp_needed && udp_needed {
            let mut rule = make_rule(server_tag, "tcp,udp", port, ip, domain);
            apply_target(&mut rule);
            pins.push(rule);
        } else {
            if tcp_needed {
                let mut rule = make_rule(server_tag, "tcp", port, ip, domain);
                apply_target(&mut rule);
                pins.push(rule);
            }
            if udp_needed {
                let mut rule = make_rule(server_tag, "udp", port, ip, domain);
                apply_target(&mut rule);
                pins.push(rule);
            }
        }
        if udp_block_needed {
            let mut block = make_rule(server_tag, "udp", port, ip, domain);
            block["outboundTag"] = json!(block_tag);
            pins.push(block);
        }
    };

    let dns_hosts_ips_for = |host: &str| -> Vec<&str> {
        let mut out = Vec::new();
        let Some(hosts_obj) = json_field_ci(dns, "hosts").and_then(Value::as_object) else {
            return out;
        };
        for (k, v) in hosts_obj {
            let key_host = k.strip_prefix("full:").unwrap_or(k);
            if !key_host.eq_ignore_ascii_case(host) {
                continue;
            }
            match v {
                Value::String(ip) if ip.parse::<IpAddr>().is_ok() => out.push(ip.as_str()),
                Value::Array(items) => {
                    for ip in items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|ip| ip.parse::<IpAddr>().is_ok())
                    {
                        out.push(ip);
                    }
                }
                _ => {}
            }
        }
        out
    };

    for (index, server) in servers.iter().enumerate() {
        let skip_fallback = json_field_ci(server, "skipfallback")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_domains = json_field_ci(server, "domains")
            .and_then(|v| match v {
                Value::Array(a) => Some(!a.is_empty()),
                Value::String(s) => Some(!s.is_empty()),
                _ => None,
            })
            .unwrap_or(false);
        // Xray queries domain-matched servers BEFORE skipFallback filtering, and the first server,
        // whatever its fields, when no other is left (app/dns dns.go sortClients). Only a later one
        // with skipFallback: true AND no domains is unreachable.
        if index > 0 && skip_fallback && !has_domains {
            continue;
        }
        let Some(addr) = server
            .as_str()
            .or_else(|| json_field_ci(server, "address").and_then(Value::as_str))
        else {
            return Err(CompileError::InvalidDns);
        };
        if crate::profile::uses_fake_dns(&json!({"servers": [addr]})) {
            continue;
        }
        if addr.eq_ignore_ascii_case("localhost") {
            return Err(CompileError::InvalidDns);
        }
        let server_tag = json_field_ci(server, "tag")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .unwrap_or(dns_tag);
        let explicit_port = json_field_ci(server, "port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0);

        if let Some((ip, tcp_port)) = valid_tcp_dns_server(addr) {
            let ip_s = ip.to_string();
            push_transport(
                server_tag,
                true,
                primary_is_http,
                tcp_port,
                Some(&ip_s),
                None,
            );
            if let Some(ep) = explicit_port
                && ep != tcp_port
            {
                push_transport(server_tag, true, primary_is_http, ep, Some(&ip_s), None);
            }
        } else if addr.parse::<IpAddr>().is_ok() {
            let port = explicit_port.unwrap_or(53);
            push_transport(server_tag, !primary_is_http, true, port, Some(addr), None);
        } else if let Some(url) = valid_doh_dns_server(addr).or_else(|| valid_h2c_dns_server(addr))
        {
            let scheme = url.scheme();
            let Some(raw_host) = url.host_str() else {
                return Err(CompileError::InvalidDns);
            };
            let host = raw_host.trim_matches(['[', ']']);
            let port =
                url.port_or_known_default()
                    .unwrap_or(if scheme == "https" { 443 } else { 80 });
            if host.parse::<IpAddr>().is_ok() {
                push_transport(server_tag, true, false, port, Some(host), None);
                // IP-literal DoH also serves port-53 non-A/AAAA forwarding when selected.
                push_transport(server_tag, true, true, 53, Some(host), None);
            } else {
                push_transport(server_tag, true, false, port, None, Some(host));
                for ip in dns_hosts_ips_for(host) {
                    push_transport(server_tag, true, false, port, Some(ip), None);
                }
            }
        } else {
            return Err(CompileError::PolicyDnsConflict(
                "DNS resolver cannot be pinned to a protected route",
            ));
        }
    }
    // The forward loopback enters under the tag of the whole DNS block, not the server's own.
    if let Some((ip, port, network)) = servers.iter().find_map(dns_forward_target) {
        push_transport(dns_tag, true, network.is_empty(), port, Some(&ip), None);
    }
    if pins.is_empty() {
        return Ok(());
    }
    let insert_at = rules
        .iter()
        .position(|rule| {
            !rule["outboundTag"]
                .as_str()
                .is_some_and(|tag| tag.ends_with("dns"))
        })
        .unwrap_or(rules.len());
    rules.splice(insert_at..insert_at, pins);
    Ok(())
}

pub(crate) fn has_mixed_policy_preferred_ip(
    routes_v2: &RouteModelV2,
    policy_routing: Option<&PolicyRoutingRuntime>,
    tunnel_preferred_ip: PreferredIp,
) -> bool {
    let Some(pr) = policy_routing else {
        return false;
    };
    let (reachable_servers, _) = reachable_policy_slots(routes_v2, Some(pr));
    pr.servers
        .iter()
        .filter(|target| reachable_servers.contains(&target.slot))
        .any(|target| {
            target
                .preferred_ip
                .is_some_and(|p| p != tunnel_preferred_ip)
        })
}

fn outbound_has_explicit_ip_strategy(outbound: &Value) -> bool {
    if outbound
        .pointer("/streamSettings/sockopt/domainStrategy")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return true;
    }
    if outbound
        .pointer("/settings/domainStrategy")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return true;
    }
    false
}

/// Ensures dual-stack policy configs with FakeDNS carry both IPv4 (`198.18.0.0/15`) and IPv6
/// (`fc00::/18`) mappings in their single shared `fakeDns` pool (Plan §2.5 F6, PR 21).
pub(crate) fn ensure_dual_stack_fakedns(config: &mut Value) {
    if config["dns"]["queryStrategy"].as_str() == Some("UseIPv4") {
        return;
    }
    let Some(raw) = config.get_mut("fakeDns") else {
        return;
    };
    if raw.is_object() {
        let single = raw.take();
        *raw = Value::Array(vec![single]);
    }
    let Some(pools) = raw.as_array_mut() else {
        return;
    };
    let has_v4 = pools.iter().any(|entry| {
        json_field_ci(entry, "ippool")
            .and_then(Value::as_str)
            .is_some_and(|pool| !pool.contains(':'))
    });
    let has_v6 = pools.iter().any(|entry| {
        json_field_ci(entry, "ippool")
            .and_then(Value::as_str)
            .is_some_and(|pool| pool.contains(':'))
    });
    if !has_v4 {
        pools.push(json!({"ipPool": "198.18.0.0/15", "poolSize": 65535}));
    }
    if !has_v6 {
        pools.push(json!({"ipPool": "fc00::/18", "poolSize": 65535}));
    }
}

/// Adjusts tunnel-level DNS `queryStrategy`, `checkIPv6`, dual-stack `fakeDns` pool, and primary
/// outbound `domainStrategy` when a reachable policy target overrides `preferred_ip` (Plan §2.5,
/// PR 21).
pub(crate) fn apply_policy_preferred_ip_dns(
    config: &mut Value,
    routes_v2: &RouteModelV2,
    policy_routing: Option<&PolicyRoutingRuntime>,
    tunnel_preferred_ip: PreferredIp,
    dns_outbound_tag: &str,
) -> Result<(), CompileError> {
    if let Some(pr) = policy_routing {
        let (reachable_servers, _) = reachable_policy_slots(routes_v2, Some(pr));
        let mut any_ipv6 = false;
        let mut any_automatic = false;
        for target in pr
            .servers
            .iter()
            .filter(|target| reachable_servers.contains(&target.slot))
        {
            match target.preferred_ip {
                Some(PreferredIp::Ipv6) => any_ipv6 = true,
                Some(PreferredIp::Automatic) => any_automatic = true,
                _ => {}
            }
        }
        let needs_dual_stack =
            tunnel_preferred_ip == PreferredIp::Ipv4 && (any_ipv6 || any_automatic);
        let needs_check_ipv6 = tunnel_preferred_ip != PreferredIp::Automatic && any_automatic;
        if needs_dual_stack || needs_check_ipv6 {
            if needs_dual_stack && config["dns"]["queryStrategy"].as_str() == Some("UseIPv4") {
                config["dns"]["queryStrategy"] = json!("UseIP");
            }
            if needs_check_ipv6
                && let Some(outbounds) = config["outbounds"].as_array_mut()
                && let Some(dns_ob) = outbounds
                    .iter_mut()
                    .find(|ob| ob["tag"].as_str() == Some(dns_outbound_tag))
                && let Some(settings) = dns_ob.get_mut("settings").and_then(Value::as_object_mut)
            {
                settings.insert("checkIPv6".to_owned(), json!(true));
            }
            if matches!(tunnel_preferred_ip, PreferredIp::Ipv4 | PreferredIp::Ipv6) {
                let mut primary_strategy_override: Option<(String, &'static str)> = None;
                if let Some(primary) = config["outbounds"].get_mut(0)
                    && primary["protocol"].as_str().is_some_and(is_client_protocol)
                    && !outbound_has_explicit_ip_strategy(primary)
                    && let Some(strategy) =
                        apply_target_preferred_ip(primary, Some(tunnel_preferred_ip))?
                    && let Some(tag) = primary["tag"].as_str()
                {
                    primary_strategy_override = Some((tag.to_owned(), strategy));
                }
                if let Some((tag, strategy)) = primary_strategy_override {
                    let map = config
                        .as_object_mut()
                        .ok_or(CompileError::InvalidOutbound)?
                        .entry(crate::profile::POLICY_STRATEGIES_KEY)
                        .or_insert_with(|| json!({}));
                    if let Some(obj) = map.as_object_mut() {
                        obj.entry(tag).or_insert_with(|| json!(strategy));
                    }
                }
            }
        }
    }
    ensure_dual_stack_fakedns(config);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsServerTransport {
    FakeDns,
    TcpCapable,
    UdpOnly,
}

struct ClassifiedDnsServer {
    transport: DnsServerTransport,
    skip_fallback: bool,
    final_query: bool,
    domains: Vec<DomainPattern>,
}

fn policy_target_is_http(server: &Value) -> bool {
    if let Some(outbounds) = server.get("outbounds").and_then(Value::as_array) {
        return outbounds
            .iter()
            .find(|ob| ob["protocol"].as_str().is_some_and(is_client_protocol))
            .is_some_and(|ob| ob["protocol"].as_str() == Some("http"));
    }
    server.get("protocol").and_then(Value::as_str) == Some("http")
}

pub(crate) struct PolicyHttpTargets {
    pub(crate) default_is_http: bool,
    pub(crate) http_server_slots: BTreeSet<u32>,
    pub(crate) http_group_slots: BTreeSet<u32>,
}

/// Validates resolver syntax and F6 DNS transport compatibility for EVERY selectable target and
/// member (primary proxy, provider balancer including `fallbackTag`, admitted Recovery members,
/// fixed policy servers, and every member of every reachable `select` / `fallback` / `url-test`
/// policy group), including resolver fallback paths (Plan §2.5 F6, PR 21).
pub(crate) fn validate_policy_dns_compatibility(
    dns: &Value,
    routes_v2: &RouteModelV2,
    policy_routing: Option<&PolicyRoutingRuntime>,
    default_http_tags: &[&str],
    allow_provider_schemes: bool,
) -> Result<(), CompileError> {
    let mut http_server_slots = BTreeSet::new();
    let mut http_group_slots = BTreeSet::new();
    if let Some(pr) = policy_routing {
        http_server_slots = pr
            .servers
            .iter()
            .filter(|target| policy_target_is_http(&target.server))
            .map(|target| target.slot)
            .collect();
        http_group_slots = pr
            .groups
            .iter()
            .filter(|group| {
                group
                    .members
                    .iter()
                    .any(|slot| http_server_slots.contains(slot))
            })
            .map(|group| group.slot)
            .collect();
    }
    let http_targets = PolicyHttpTargets {
        default_is_http: !default_http_tags.is_empty(),
        http_server_slots,
        http_group_slots,
    };
    validate_policy_dns_compatibility_with_http_targets(
        dns,
        routes_v2,
        &http_targets,
        allow_provider_schemes,
    )
}

pub(crate) fn validate_policy_dns_compatibility_with_http_targets(
    dns: &Value,
    routes_v2: &RouteModelV2,
    http_targets: &PolicyHttpTargets,
    allow_provider_schemes: bool,
) -> Result<(), CompileError> {
    let servers_arr = dns
        .get("servers")
        .and_then(Value::as_array)
        .ok_or(CompileError::InvalidDns)?;

    let mut classified = Vec::with_capacity(servers_arr.len());
    for server in servers_arr {
        let transport = validate_dns_server_entry(server, allow_provider_schemes)?;
        if transport == DnsServerTransport::FakeDns {
            continue;
        }
        let skip_fallback = server
            .get("skipFallback")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let final_query = server
            .get("finalQuery")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let domains = server
            .get("domains")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(parse_domain_pattern)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        classified.push(ClassifiedDnsServer {
            transport,
            skip_fallback,
            final_query,
            domains,
        });
    }

    let mut general_http = http_targets.default_is_http;
    let mut scoped_http_patterns: Vec<DomainPattern> = Vec::new();
    let mut direct_before_any_http: Vec<DomainPattern> = Vec::new();
    let mut seen_http_rule = false;

    for rule in &routes_v2.rules {
        let rule_uses_http = match rule.target {
            EffectiveTarget::Server { slot } => http_targets.http_server_slots.contains(&slot),
            EffectiveTarget::Group { slot } => http_targets.http_group_slots.contains(&slot),
            EffectiveTarget::Proxy => http_targets.default_is_http,
            EffectiveTarget::Direct
            | EffectiveTarget::Block
            | EffectiveTarget::Unavailable { .. } => false,
        };
        if rule_uses_http {
            seen_http_rule = true;
            if !general_http {
                if !rule.ips.is_empty() {
                    general_http = true;
                }
                for domain in &rule.domains {
                    let pattern = parse_domain_pattern(domain);
                    if matches!(pattern, DomainPattern::Opaque) {
                        general_http = true;
                    } else {
                        scoped_http_patterns.push(pattern);
                    }
                }
            }
        } else if rule.target == EffectiveTarget::Direct && !seen_http_rule {
            for domain in &rule.domains {
                let pattern = parse_domain_pattern(domain);
                if !matches!(pattern, DomainPattern::Opaque) {
                    direct_before_any_http.push(pattern);
                }
            }
        }
    }

    if !general_http && scoped_http_patterns.is_empty() {
        return Ok(());
    }

    let disable_fallback = dns
        .get("disableFallback")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let disable_fallback_if_match = dns
        .get("disableFallbackIfMatch")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let general_resolvers: Vec<&ClassifiedDnsServer> = classified
        .iter()
        .filter(|server| !server.skip_fallback)
        .collect();
    let general_resolvers_ok = !disable_fallback
        && !general_resolvers.is_empty()
        && general_resolvers
            .iter()
            .all(|server| server.transport == DnsServerTransport::TcpCapable);

    if general_http {
        if !general_resolvers_ok {
            return Err(CompileError::PolicyDnsConflict(
                "TCP-only target requires configured TCP or DoH DNS resolvers across primary and fallback paths",
            ));
        }
        // Any scoped non-TCP resolver that is not provably restricted to Direct-only domains
        // ahead of HTTP rules can be selected for a protected name under this TCP-only target.
        for server in classified
            .iter()
            .filter(|s| !s.domains.is_empty() && s.transport != DnsServerTransport::TcpCapable)
        {
            let restricted_to_direct = server.domains.iter().all(|dom| {
                !matches!(dom, DomainPattern::Opaque)
                    && direct_before_any_http
                        .iter()
                        .any(|direct| matcher_covered_by(dom, direct))
            });
            if !restricted_to_direct {
                return Err(CompileError::PolicyDnsConflict(
                    "scoped non-TCP DNS resolver conflicts with TCP-only target",
                ));
            }
        }
        return Ok(());
    }

    for http_pattern in &scoped_http_patterns {
        for server in classified
            .iter()
            .filter(|s| !s.domains.is_empty() && s.transport != DnsServerTransport::TcpCapable)
        {
            if server
                .domains
                .iter()
                .any(|res_pat| matchers_may_overlap(http_pattern, res_pat))
            {
                return Err(CompileError::PolicyDnsConflict(
                    "scoped non-TCP DNS resolver overlaps TCP-only policy rule",
                ));
            }
        }
        let covered_by_tcp_scoped = classified.iter().any(|server| {
            server.transport == DnsServerTransport::TcpCapable
                && !server.domains.is_empty()
                && (disable_fallback_if_match || disable_fallback || server.final_query)
                && server
                    .domains
                    .iter()
                    .any(|res_pat| matcher_covered_by(http_pattern, res_pat))
        });
        if !covered_by_tcp_scoped && !general_resolvers_ok {
            return Err(CompileError::PolicyDnsConflict(
                "TCP-only policy target requires configured TCP or DoH DNS resolver path",
            ));
        }
    }
    Ok(())
}

fn validate_dns_resolver_with_bootstrap(
    address: &str,
    bootstrap_ips: &[String],
) -> Result<(), crate::policy::PolicyError> {
    use crate::policy::PolicyError;
    validate_dns_resolver_address(address, false)
        .map_err(|_| PolicyError::InvalidField("dnsPolicy"))?;
    if valid_tcp_dns_server(address).is_some() && !bootstrap_ips.is_empty() {
        return Err(PolicyError::InvalidField("dnsPolicy"));
    }
    if !bootstrap_ips.is_empty()
        && (valid_doh_dns_server(address).is_none()
            || bootstrap_ips.len() != 1
            || bootstrap_ips.iter().any(|ip| ip.parse::<IpAddr>().is_err()))
    {
        return Err(PolicyError::InvalidField("dnsPolicy"));
    }
    Ok(())
}

/// Shared strict DNS syntax validator for [`RouteModelV2`] used by both save/compilation
/// validation and versioned routing explanations (rejecting credentials, malformed resolvers,
/// invalid bootstrap IPs, invalid lookup domains, invalid `systemDomains` syntax, and invalid
/// `staticHosts` identically to compilation).
pub(crate) fn validate_policy_model_dns_syntax(
    routes_v2: &RouteModelV2,
) -> Result<(), crate::policy::PolicyError> {
    use crate::policy::PolicyError;
    if routes_v2.dns_servers.len() > crate::routing::MAX_DNS_LOOKUPS {
        return Err(PolicyError::InvalidField("dnsServers"));
    }
    for server in &routes_v2.dns_servers {
        validate_dns_resolver_address(server, false)
            .map_err(|_| PolicyError::InvalidField("dnsServers"))?;
    }
    if routes_v2.static_hosts.len() > crate::routing::MAX_DNS_HOSTS {
        return Err(PolicyError::InvalidField("staticHosts"));
    }
    for (domain, addresses) in &routes_v2.static_hosts {
        if domain.is_empty()
            || domain.len() > 253
            || !domain.is_ascii()
            || addresses.is_empty()
            || addresses.len() > 4
            || addresses.iter().any(|ip| ip.parse::<IpAddr>().is_err())
        {
            return Err(PolicyError::InvalidField("staticHosts"));
        }
    }
    if let Some(policy) = &routes_v2.dns_policy {
        validate_dns_resolver_with_bootstrap(&policy.remote.address, &policy.remote.bootstrap_ips)?;
        validate_dns_resolver_with_bootstrap(
            &policy.domestic.address,
            &policy.domestic.bootstrap_ips,
        )?;
        if policy.system_domains.len() > crate::routing::MAX_SYSTEM_DNS_NAMES
            || policy.system_domains.iter().any(|name| {
                crate::dns_names::parse_dns_name(name).is_none_or(|parsed| &parsed.key() != name)
            })
        {
            return Err(PolicyError::InvalidField("dnsPolicy"));
        }
        let lookups = policy.ordered();
        if lookups.is_empty()
            || lookups.len() > crate::routing::MAX_DNS_LOOKUPS
            || !lookups.iter().any(|l| l.domains.is_none())
        {
            return Err(PolicyError::InvalidField("dnsPolicy"));
        }
        for lookup in &lookups {
            validate_dns_resolver_with_bootstrap(&lookup.address, &lookup.bootstrap_ips)?;
            if let Some(domains) = &lookup.domains
                && (domains.len() > crate::routing::MAX_ROUTING_TARGETS
                    || domains.iter().any(|domain| {
                        domain.is_empty()
                            || domain.len() > 512
                            || unreadable_geodata(domain)
                            || invalid_regexp(domain)
                            || domain.chars().any(char::is_whitespace)
                            || domain.parse::<IpAddr>().is_ok()
                            || domain.contains('/')
                    }))
            {
                return Err(PolicyError::InvalidField("dnsPolicy"));
            }
        }
    }
    Ok(())
}

/// Builds the compiler-equivalent DNS JSON view of a [`RouteModelV2`] (including its default
/// scaffold resolver when `dnsPolicy` is absent and `dnsServers` is empty).
pub(crate) fn policy_model_dns_json(routes_v2: &RouteModelV2) -> Value {
    if let Some(policy) = &routes_v2.dns_policy {
        let lookups = policy.ordered();
        let mut servers = Vec::with_capacity(lookups.len());
        let mut has_scoped = false;
        for lookup in lookups {
            let mut obj = json!({"address": lookup.address});
            if let Some(domains) = &lookup.domains {
                has_scoped = true;
                obj["domains"] = json!(domains);
                obj["skipFallback"] = json!(true);
            }
            servers.push(obj);
        }
        json!({
            "servers": servers,
            "disableFallbackIfMatch": has_scoped,
        })
    } else {
        json!({
            "servers": routes_v2.dns_scaffold().dns_servers,
            "disableFallbackIfMatch": false,
        })
    }
}
