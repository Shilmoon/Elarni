//! Strict command-link classification (`elarni://`, `incy://`, `happ://`) shared by all hosts.

use serde::{Deserialize, Serialize};

/// Longest valid ASCII command link (`"elarni://disconnect/"`).
const MAX_COMMAND_LINK_BYTES: usize = "elarni://disconnect/".len();

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifyLinkActionRequest {
    pub link: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LinkActionKind {
    Action,
    NonCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkAction {
    Connect,
    Disconnect,
    Toggle,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassifyLinkActionResponse {
    pub schema_version: u32,
    pub kind: LinkActionKind,
    pub action: Option<LinkAction>,
}

/// Classifies a deep link into a bounded connection action or `nonCommand`.
///
/// Only `<scheme>://<host>` and `<scheme>://<host>/` are accepted, where ASCII-lowercased
/// `scheme` is `elarni`, `incy`, or `happ` and ASCII-lowercased `host` is `connect`, `open`,
/// `disconnect`, `close`, `toggle`, or `status`. Any leading/trailing whitespace, userinfo,
/// port, query, fragment, or extra path is rejected as `nonCommand`.
pub fn classify_link_action(link: &str) -> ClassifyLinkActionResponse {
    let action = classify(link);
    ClassifyLinkActionResponse {
        schema_version: 1,
        kind: if action.is_some() {
            LinkActionKind::Action
        } else {
            LinkActionKind::NonCommand
        },
        action,
    }
}

fn classify(link: &str) -> Option<LinkAction> {
    if link.len() > MAX_COMMAND_LINK_BYTES || link != link.trim() {
        return None;
    }
    let (scheme, rest) = link.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("elarni")
        || scheme.eq_ignore_ascii_case("incy")
        || scheme.eq_ignore_ascii_case("happ"))
    {
        return None;
    }
    // Every accepted host is strictly ASCII letters with no `@`, `:`, `?`, `#`, or `/`,
    // so stripping at most one trailing `/` rejects userinfo, ports, queries, fragments,
    // double slashes, and extra path segments alike.
    let host = rest.strip_suffix('/').unwrap_or(rest);
    if host.eq_ignore_ascii_case("connect") || host.eq_ignore_ascii_case("open") {
        Some(LinkAction::Connect)
    } else if host.eq_ignore_ascii_case("disconnect") || host.eq_ignore_ascii_case("close") {
        Some(LinkAction::Disconnect)
    } else if host.eq_ignore_ascii_case("toggle") {
        Some(LinkAction::Toggle)
    } else if host.eq_ignore_ascii_case("status") {
        Some(LinkAction::Status)
    } else {
        None
    }
}
