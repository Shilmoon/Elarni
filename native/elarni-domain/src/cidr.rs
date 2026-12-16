//! Pure CIDR prefix algebra and platform route planning (`routePlan` v1).
//!
//! Canonicalizes IPv4/IPv6 CIDR inputs (rejecting IPv4-mapped IPv6, invalid bit
//! widths, non-numeric or leading-zero prefix lengths, and whitespace/garbage),
//! performs exact binary prefix subtraction, computes effective route and IPv6
//! coverage, protects required tunnel DNS / FakeDNS ranges from user exclusions,
//! and emits both preview routes (`included`, `excluded`, `includeAll`) and
//! subtracted installed routes per platform.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Maximum user-supplied entries in `includedRoutes` or `excludedRoutes`.
pub(crate) const MAX_ROUTE_ENTRIES: usize = 64;
/// Maximum subtracted prefix count on Android (`Settings.Cidr.routes`).
pub(crate) const MAX_EXPANDED_ANDROID: usize = 4096;
/// Maximum subtracted prefix count on desktop/Apple (`WindowsRoutes`).
pub(crate) const MAX_EXPANDED_DESKTOP: usize = 8192;

const DISCOVERY_CIDRS: &[&str] = &["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"];
const HIDE_VPN_ICON_CIDRS: &[&str] = &["0.0.0.0/8", "::/128"];
const ANDROID_LOOPBACK_CIDRS: &[&str] = &["127.0.0.0/8", "::1/128"];

const DESKTOP_REQUIRED_V4: &[&str] = &["198.18.0.0/15", "198.51.100.252/30"];
const DESKTOP_REQUIRED_V6: &[&str] = &["fc00::/18", "fd76:6f75:7465::/126"];
const APPLE_REQUIRED_V4: &[&str] = &["198.18.0.0/15"];
const APPLE_REQUIRED_V6: &[&str] = &["fc00::/18", "2001:2::1/128"];
const ANDROID_REQUIRED_V4: &[&str] = &["198.51.100.252/30", "198.18.0.0/15"];
const ANDROID_REQUIRED_V6: &[&str] = &["fdfe:dcba:9876::/126", "fc00::/18"];

/// Canonical IPv4 or IPv6 CIDR prefix with host bits zeroed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CidrPrefix {
    V4 { addr: u32, bits: u8 },
    V6 { addr: u128, bits: u8 },
}

const fn mask_v4(addr: u32, bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        addr & (u32::MAX << (32 - bits))
    }
}

const fn mask_v6(addr: u128, bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        addr & (u128::MAX << (128 - bits))
    }
}

impl CidrPrefix {
    /// Parses a strict IPv4/IPv6 CIDR string, zeroing host bits.
    /// Rejects whitespace, IPv4-mapped IPv6, zone IDs, signs, leading-zero prefix
    /// lengths, missing/extra slashes, and out-of-range prefix lengths.
    pub fn parse(text: &str) -> Option<Self> {
        let (host, bits_str) = text.split_once('/')?;
        if bits_str.is_empty()
            || !bits_str.bytes().all(|b| b.is_ascii_digit())
            || (bits_str.len() > 1 && bits_str.starts_with('0'))
        {
            return None;
        }
        let bits: u8 = bits_str.parse().ok()?;
        match host.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) if bits <= 32 => Some(Self::V4 {
                addr: mask_v4(u32::from(v4), bits),
                bits,
            }),
            IpAddr::V6(v6) if bits <= 128 && v6.to_ipv4_mapped().is_none() => Some(Self::V6 {
                addr: mask_v6(u128::from(v6), bits),
                bits,
            }),
            _ => None,
        }
    }

    /// Parses a strict numeric IPv4 or IPv6 host address into a `/32` or `/128` prefix.
    /// Rejects CIDR slashes, whitespace, IPv4-mapped IPv6, zone IDs, and non-IP hostnames.
    pub fn parse_host(text: &str) -> Option<Self> {
        match text.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(Self::V4 {
                addr: u32::from(v4),
                bits: 32,
            }),
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => Some(Self::V6 {
                addr: u128::from(v6),
                bits: 128,
            }),
            IpAddr::V6(_) => None,
        }
    }

    fn must_parse(text: &str) -> Self {
        Self::parse(text).expect("hardcoded CIDR constant must be valid")
    }

    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    pub const fn bits(self) -> u8 {
        match self {
            Self::V4 { bits, .. } | Self::V6 { bits, .. } => bits,
        }
    }

    pub fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4 { addr: a, bits: ab }, Self::V4 { addr: b, bits: bb }) => {
                let shared = ab.min(bb);
                mask_v4(a, shared) == mask_v4(b, shared)
            }
            (Self::V6 { addr: a, bits: ab }, Self::V6 { addr: b, bits: bb }) => {
                let shared = ab.min(bb);
                mask_v6(a, shared) == mask_v6(b, shared)
            }
            _ => false,
        }
    }

    pub fn covers(self, other: Self) -> bool {
        self.is_ipv6() == other.is_ipv6() && self.bits() <= other.bits() && self.overlaps(other)
    }

    /// Exact binary prefix difference `self \ removed`.
    pub fn subtract(self, removed: Self) -> Vec<Self> {
        if !self.overlaps(removed) {
            return vec![self];
        }
        if removed.covers(self) {
            return Vec::new();
        }
        match (self, removed) {
            (Self::V4 { bits: sb, .. }, Self::V4 { addr: ra, bits: rb }) => {
                let mut out = Vec::with_capacity((rb - sb) as usize);
                for bit in sb..rb {
                    let shift = 31 - bit;
                    let prefix_mask = mask_v4(u32::MAX, bit);
                    let flip = 1u32 << shift;
                    let sibling = (ra & prefix_mask) | ((ra ^ flip) & flip);
                    out.push(Self::V4 {
                        addr: sibling,
                        bits: bit + 1,
                    });
                }
                out
            }
            (Self::V6 { bits: sb, .. }, Self::V6 { addr: ra, bits: rb }) => {
                let mut out = Vec::with_capacity((rb - sb) as usize);
                for bit in sb..rb {
                    let shift = 127 - bit;
                    let prefix_mask = mask_v6(u128::MAX, bit);
                    let flip = 1u128 << shift;
                    let sibling = (ra & prefix_mask) | ((ra ^ flip) & flip);
                    out.push(Self::V6 {
                        addr: sibling,
                        bits: bit + 1,
                    });
                }
                out
            }
            _ => unreachable!("overlaps guarantees matching address families"),
        }
    }

    /// Whether Android `VpnService.Builder.addRoute` rejects this prefix's network address
    /// (loopback `127.0.0.0/8` / `::1/128`, or IPv4-mapped IPv6 `::ffff:0:0/96`).
    fn is_android_filtered(self) -> bool {
        match self {
            Self::V4 { addr, .. } => Ipv4Addr::from(addr).is_loopback(),
            Self::V6 { addr, .. } => {
                let ip = Ipv6Addr::from(addr);
                ip.is_loopback() || ip.to_ipv4_mapped().is_some()
            }
        }
    }
}

impl fmt::Display for CidrPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { addr, bits } => write!(f, "{}/{bits}", Ipv4Addr::from(addr)),
            Self::V6 { addr, bits } => write!(f, "{}/{bits}", Ipv6Addr::from(addr)),
        }
    }
}

/// Exact prefix subtraction `included \ excluded`, deduplicated in order.
pub fn subtract_cidrs(included: &[CidrPrefix], excluded: &[CidrPrefix]) -> Vec<CidrPrefix> {
    subtract_cidrs_capped(included, excluded, usize::MAX).expect("unbounded subtraction")
}

/// Exact prefix subtraction `included \ excluded` with a prefix-count ceiling checked
/// after every exclusion step. Returns `None` when the cap is exceeded.
pub fn subtract_cidrs_capped(
    included: &[CidrPrefix],
    excluded: &[CidrPrefix],
    max_prefixes: usize,
) -> Option<Vec<CidrPrefix>> {
    let mut remaining = dedup_prefixes(included.iter().copied());
    if remaining.len() > max_prefixes {
        return None;
    }
    for &removed in excluded {
        if remaining.is_empty() {
            break;
        }
        let mut next = Vec::with_capacity(remaining.len());
        let mut seen = HashSet::with_capacity(remaining.len());
        for prefix in remaining {
            for piece in prefix.subtract(removed) {
                if seen.insert(piece) {
                    next.push(piece);
                    if next.len() > max_prefixes {
                        return None;
                    }
                }
            }
        }
        remaining = next;
    }
    Some(remaining)
}

/// Exact prefix subtraction preserving intermediate multiplicity until each step has passed
/// `max_prefixes`, then deduplicating the result — matching Android `Settings.Cidr.routes`.
fn subtract_cidrs_capped_preserving_duplicates(
    included: &[CidrPrefix],
    excluded: &[CidrPrefix],
    max_prefixes: usize,
) -> Option<Vec<CidrPrefix>> {
    let mut remaining = included.to_vec();
    if remaining.len() > max_prefixes {
        return None;
    }
    for &removed in excluded {
        if remaining.is_empty() {
            break;
        }
        let mut next = Vec::with_capacity(remaining.len());
        for prefix in remaining {
            for piece in prefix.subtract(removed) {
                next.push(piece);
                if next.len() > max_prefixes {
                    return None;
                }
            }
        }
        remaining = next;
    }
    Some(remaining)
}

/// Whether at least one address in `included` survives subtracting `excluded`.
pub fn has_uncovered_cidr(included: &[CidrPrefix], excluded: &[CidrPrefix]) -> bool {
    fn has_remainder(prefix: CidrPrefix, excluded: &[CidrPrefix], start: usize) -> bool {
        for (offset, &removed) in excluded[start..].iter().enumerate() {
            if !prefix.overlaps(removed) {
                continue;
            }
            if removed.covers(prefix) {
                return false;
            }
            return prefix
                .subtract(removed)
                .into_iter()
                .any(|piece| has_remainder(piece, excluded, start + offset + 1));
        }
        true
    }
    included
        .iter()
        .any(|&prefix| has_remainder(prefix, excluded, 0))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutePlatform {
    Windows,
    Linux,
    Macos,
    Ios,
    Android,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutePlanRequest {
    pub platform: RoutePlatform,
    pub included_routes: Vec<String>,
    #[serde(default)]
    pub excluded_routes: Vec<String>,
    #[serde(default)]
    pub include_all_networks: bool,
    #[serde(default)]
    pub block_without_vpn: bool,
    #[serde(default)]
    pub hide_vpn_icon: bool,
    #[serde(default)]
    pub keep_discovery: bool,
    #[serde(default)]
    pub enforce_routes: bool,
    #[serde(default)]
    pub extra_protected_dns: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RoutePlanError {
    InvalidCidr,
    EmptyIncludedRoutes,
    TooManyRoutes,
    InvalidRouteEnforcement,
    NoEffectiveRoutes,
    TooManyExpandedRoutes,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutePreview {
    pub included: Vec<String>,
    pub excluded: Vec<String>,
    pub include_all: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutePlanResponse {
    pub schema_version: u32,
    pub ok: bool,
    pub error: Option<RoutePlanError>,
    pub canonical_included: Vec<String>,
    pub canonical_excluded: Vec<String>,
    pub has_effective_routes: bool,
    pub routes_ipv6: bool,
    pub required_routes: Vec<String>,
    pub preview: Option<RoutePreview>,
    pub installed: Vec<String>,
}

impl RoutePlanResponse {
    fn failure(
        error: RoutePlanError,
        canonical_included: Vec<String>,
        canonical_excluded: Vec<String>,
    ) -> Self {
        Self {
            schema_version: 1,
            ok: false,
            error: Some(error),
            canonical_included,
            canonical_excluded,
            has_effective_routes: false,
            routes_ipv6: false,
            required_routes: Vec::new(),
            preview: None,
            installed: Vec::new(),
        }
    }
}

fn dedup_prefixes(iter: impl IntoIterator<Item = CidrPrefix>) -> Vec<CidrPrefix> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in iter {
        if seen.insert(item) {
            out.push(item);
        }
    }
    out
}

fn parse_canonical_list(raw: &[String]) -> Option<Vec<CidrPrefix>> {
    let mut seen = HashSet::with_capacity(raw.len());
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let prefix = CidrPrefix::parse(entry)?;
        if seen.insert(prefix) {
            out.push(prefix);
        }
    }
    Some(out)
}

fn parse_host_list(raw: &[String]) -> Option<Vec<CidrPrefix>> {
    let mut seen = HashSet::with_capacity(raw.len());
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let prefix = CidrPrefix::parse_host(entry)?;
        if seen.insert(prefix) {
            out.push(prefix);
        }
    }
    Some(out)
}

fn parse_constants(values: &[&str]) -> Vec<CidrPrefix> {
    values.iter().map(|s| CidrPrefix::must_parse(s)).collect()
}

fn dual_stack_defaults() -> Vec<CidrPrefix> {
    vec![
        CidrPrefix::V4 { addr: 0, bits: 0 },
        CidrPrefix::V6 { addr: 0, bits: 0 },
    ]
}

fn contains_both_defaults(prefixes: &[CidrPrefix]) -> bool {
    let has_v4 = prefixes.contains(&CidrPrefix::V4 { addr: 0, bits: 0 });
    let has_v6 = prefixes.contains(&CidrPrefix::V6 { addr: 0, bits: 0 });
    has_v4 && has_v6
}

/// Computes the canonicalized inputs, preview routes, and subtracted installed routes
/// for a `routePlan` v1 request.
pub fn plan_routes(req: &RoutePlanRequest) -> RoutePlanResponse {
    if req.included_routes.len() > MAX_ROUTE_ENTRIES
        || req.excluded_routes.len() > MAX_ROUTE_ENTRIES
        || req.extra_protected_dns.len() > MAX_ROUTE_ENTRIES
    {
        return RoutePlanResponse::failure(RoutePlanError::TooManyRoutes, Vec::new(), Vec::new());
    }

    let capture_all = match req.platform {
        RoutePlatform::Windows | RoutePlatform::Linux => {
            req.include_all_networks || req.block_without_vpn
        }
        RoutePlatform::Macos | RoutePlatform::Ios | RoutePlatform::Android => {
            req.include_all_networks
        }
    };

    if req.included_routes.is_empty() && !capture_all {
        return RoutePlanResponse::failure(
            RoutePlanError::EmptyIncludedRoutes,
            Vec::new(),
            Vec::new(),
        );
    }

    let (Some(included_prefixes), Some(excluded_prefixes), Some(extra_dns_prefixes)) = (
        parse_canonical_list(&req.included_routes),
        parse_canonical_list(&req.excluded_routes),
        parse_host_list(&req.extra_protected_dns),
    ) else {
        return RoutePlanResponse::failure(RoutePlanError::InvalidCidr, Vec::new(), Vec::new());
    };

    let canonical_included: Vec<String> =
        included_prefixes.iter().map(ToString::to_string).collect();
    let canonical_excluded: Vec<String> =
        excluded_prefixes.iter().map(ToString::to_string).collect();

    if req.enforce_routes
        && (req.include_all_networks
            || req.block_without_vpn
            || included_prefixes.iter().any(|p| p.bits() == 0))
    {
        return RoutePlanResponse::failure(
            RoutePlanError::InvalidRouteEnforcement,
            canonical_included,
            canonical_excluded,
        );
    }

    let keep_discovery_effective = match req.platform {
        RoutePlatform::Windows | RoutePlatform::Linux => {
            req.block_without_vpn || req.keep_discovery
        }
        RoutePlatform::Macos | RoutePlatform::Ios => req.include_all_networks || req.keep_discovery,
        RoutePlatform::Android => req.keep_discovery,
    };

    let hide_vpn_icon_effective = match req.platform {
        RoutePlatform::Windows | RoutePlatform::Macos | RoutePlatform::Ios => req.hide_vpn_icon,
        RoutePlatform::Linux | RoutePlatform::Android => false,
    };

    let base_included = if capture_all {
        dual_stack_defaults()
    } else {
        included_prefixes.clone()
    };

    let mut effective_excluded = excluded_prefixes.clone();
    if !keep_discovery_effective {
        effective_excluded.extend(parse_constants(DISCOVERY_CIDRS));
    }
    if hide_vpn_icon_effective {
        effective_excluded.extend(parse_constants(HIDE_VPN_ICON_CIDRS));
    }
    let effective_excluded = dedup_prefixes(effective_excluded);

    let max_expanded = match req.platform {
        RoutePlatform::Android => MAX_EXPANDED_ANDROID,
        _ => MAX_EXPANDED_DESKTOP,
    };

    let Some(mut remaining) = (if req.platform == RoutePlatform::Android {
        subtract_cidrs_capped_preserving_duplicates(
            &base_included,
            &effective_excluded,
            max_expanded,
        )
        .and_then(|deduped| {
            subtract_cidrs_capped(
                &deduped,
                &parse_constants(ANDROID_LOOPBACK_CIDRS),
                max_expanded,
            )
        })
    } else {
        subtract_cidrs_capped(&base_included, &effective_excluded, max_expanded)
    }) else {
        return RoutePlanResponse::failure(
            RoutePlanError::TooManyExpandedRoutes,
            canonical_included,
            canonical_excluded,
        );
    };

    if req.platform == RoutePlatform::Android {
        remaining.retain(|prefix| !prefix.is_android_filtered());
    }

    if remaining.is_empty() {
        return RoutePlanResponse::failure(
            RoutePlanError::NoEffectiveRoutes,
            canonical_included,
            canonical_excluded,
        );
    }

    let routes_ipv6 = remaining.iter().any(|p| p.is_ipv6());

    let (req_v4, req_v6) = match req.platform {
        RoutePlatform::Windows | RoutePlatform::Linux => (DESKTOP_REQUIRED_V4, DESKTOP_REQUIRED_V6),
        RoutePlatform::Macos | RoutePlatform::Ios => (APPLE_REQUIRED_V4, APPLE_REQUIRED_V6),
        RoutePlatform::Android => (ANDROID_REQUIRED_V4, ANDROID_REQUIRED_V6),
    };
    let mut required_prefixes = parse_constants(req_v4);
    if routes_ipv6 {
        required_prefixes.extend(parse_constants(req_v6));
    }
    let required_routes: Vec<String> = required_prefixes.iter().map(ToString::to_string).collect();

    // Installed routes: remaining + uncovered pieces of required ranges, deduplicated in order.
    let mut installed_prefixes = remaining.clone();
    let mut installed_seen: HashSet<CidrPrefix> = installed_prefixes.iter().copied().collect();
    for &needed in &required_prefixes {
        for piece in subtract_cidrs(&[needed], &remaining) {
            if installed_seen.insert(piece) {
                installed_prefixes.push(piece);
            }
        }
    }
    if req.platform != RoutePlatform::Android && installed_prefixes.len() > max_expanded {
        return RoutePlanResponse::failure(
            RoutePlanError::TooManyExpandedRoutes,
            canonical_included,
            canonical_excluded,
        );
    }

    // Preview routes: included, protected excluded, includeAll.
    let preview_include_all = match req.platform {
        RoutePlatform::Windows | RoutePlatform::Linux => {
            capture_all || contains_both_defaults(&included_prefixes)
        }
        RoutePlatform::Macos | RoutePlatform::Ios => {
            req.include_all_networks || contains_both_defaults(&included_prefixes)
        }
        RoutePlatform::Android => req.include_all_networks,
    };

    let preview_included = if preview_include_all {
        vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]
    } else if matches!(req.platform, RoutePlatform::Macos | RoutePlatform::Ios) {
        dedup_prefixes(
            included_prefixes.iter().copied().chain(
                required_prefixes
                    .iter()
                    .copied()
                    .filter(|needed| !included_prefixes.iter().any(|inc| inc.covers(*needed))),
            ),
        )
        .into_iter()
        .map(|p| p.to_string())
        .collect()
    } else {
        dedup_prefixes(
            included_prefixes
                .iter()
                .copied()
                .chain(required_prefixes.iter().copied()),
        )
        .into_iter()
        .map(|p| p.to_string())
        .collect()
    };

    let mut protected_prefixes = required_prefixes;
    for host in extra_dns_prefixes {
        if (!host.is_ipv6() || routes_ipv6) && !protected_prefixes.iter().any(|p| p.covers(host)) {
            protected_prefixes.push(host);
        }
    }

    let mut raw_preview_excluded = excluded_prefixes;
    if req.platform == RoutePlatform::Android {
        raw_preview_excluded.extend(parse_constants(ANDROID_LOOPBACK_CIDRS));
    }
    if !keep_discovery_effective {
        raw_preview_excluded.extend(parse_constants(DISCOVERY_CIDRS));
    }
    if hide_vpn_icon_effective {
        raw_preview_excluded.extend(parse_constants(HIDE_VPN_ICON_CIDRS));
    }
    let raw_preview_excluded = dedup_prefixes(raw_preview_excluded);

    let mut preview_excluded = Vec::new();
    let mut seen_preview_excluded = HashSet::new();
    for entry in raw_preview_excluded {
        if !protected_prefixes.iter().any(|r| entry.overlaps(*r)) {
            if seen_preview_excluded.insert(entry) {
                preview_excluded.push(entry.to_string());
            }
            continue;
        }
        for kept in subtract_cidrs(&[entry], &protected_prefixes) {
            if seen_preview_excluded.insert(kept) {
                preview_excluded.push(kept.to_string());
            }
        }
    }

    RoutePlanResponse {
        schema_version: 1,
        ok: true,
        error: None,
        canonical_included,
        canonical_excluded,
        has_effective_routes: true,
        routes_ipv6,
        required_routes,
        preview: Some(RoutePreview {
            included: preview_included,
            excluded: preview_excluded,
            include_all: preview_include_all,
        }),
        installed: installed_prefixes
            .into_iter()
            .map(|p| p.to_string())
            .collect(),
    }
}
