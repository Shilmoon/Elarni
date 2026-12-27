//! The rules and DNS lists that many servers share, for `compileDigests` (ffi.rs): checked and
//! compiled once, while each server is compiled with a stand-in of one entry for each list.
//!
//! A v1 rule names an action, never a server, so every server takes the shared rules alike: what a
//! compile changes in them (listener tags, the prefix of Elarni's tags) shows in the stand-ins. Each
//! stand-in is named after the content it stands for, so a config with stand-ins changes exactly
//! when the real one does, also for a server that leaves a DNS list out.

use serde_json::json;

use crate::catalog::sha256_hex;
use crate::compiler::{compile_owned_config, compile_routes};
use crate::model::{PacketBackend, RouteModel, RuntimeOptions};
use crate::policy_budget::serialized_json_len;

/// More than a compile adds to one shared rule: its listeners and the prefix of its tags.
const RULE_ROOM: u64 = 1024;

/// [routes] with a stand-in for each list, and the most bytes that the lists take in a reply. None
/// when a server may be refused for the lists: then each has to be compiled with them.
pub(crate) fn stand_in(
    routes: &RouteModel,
    runtime: &RuntimeOptions,
) -> (RouteModel, Option<usize>) {
    let mut small = routes.clone();
    let mut room = Some(0u64);
    let mut replace = |list: &serde_json::Value| {
        let text = list.to_string();
        // The config is a text in the reply.
        room = room.and_then(|room| room.checked_add(serialized_json_len(&text).ok()?));
        sha256_hex(text.as_bytes())
    };

    // As compiled: rules that compile alike are the same rules.
    let mut rules = compile_routes(&routes.rules, None).unwrap_or_default();
    rules.pop();
    let name = format!("full:{}.rules.invalid", replace(&json!(rules)));
    let mut actions = Vec::new();
    small.rules.retain_mut(|rule| {
        let first = !actions.contains(&rule.action);
        if first {
            actions.push(rule.action);
            rule.domains = vec![name.clone()];
            rule.ips.clear();
        }
        first
    });
    if let Some(policy) = &mut small.dns_policy {
        let lookups = policy.lookups.iter_mut().map(|lookup| &mut lookup.domains);
        for domains in lookups.chain([&mut policy.domestic_domains]).flatten() {
            if !domains.is_empty() {
                *domains = vec![format!("full:{}.names.invalid", replace(&json!(domains)))];
            }
        }
    }
    let room = room.and_then(|room| room.checked_add(RULE_ROOM * rules.len() as u64));
    let checked = lists_compile(routes, runtime);
    (
        small,
        room.filter(|_| checked)
            .and_then(|room| usize::try_from(room).ok()),
    )
}

/// Whether [routes] compile with the DNS that [runtime] chooses, their own DNS included, so that no
/// server is refused for what is in them.
fn lists_compile(routes: &RouteModel, runtime: &RuntimeOptions) -> bool {
    let runtime = RuntimeOptions {
        profile_dns_mode: runtime.profile_dns_mode,
        custom_dns: runtime.custom_dns.clone(),
        ..RuntimeOptions::default()
    };
    compile_owned_config(
        json!({"protocol": "blackhole", "settings": {}}),
        routes,
        1080,
        PacketBackend::NativeTun2Proxy,
        1500,
        &runtime,
    )
    .is_ok()
}
