//! The rules and DNS lists that many servers share, for `compileDigests` (ffi.rs): checked and
//! compiled once, while each server is compiled with a stand-in of one entry for each list.
//!
//! A v1 rule names an action, never a server, so every server takes the shared rules alike: what a
//! compile changes in them (listener tags, the prefix of Elarni's tags) shows in the stand-ins. Each
//! stand-in is named after the content it stands for, so a config with stand-ins changes exactly
//! when the real one does, also for a server that leaves a DNS list out. Custom DNS that is in force
//! gets the names a profile's DNS would: the same lists compile alike from either.

use serde_json::{Value, json};

use crate::catalog::sha256_hex;
use crate::compiler::{compile_owned_config, compile_routes, custom_dns_routes};
use crate::model::{PacketBackend, RouteModel, RuntimeOptions};
use crate::policy_budget::serialized_json_len;

/// More than a compile adds to one shared rule: its listeners and the prefix of its tags.
const RULE_ROOM: u64 = 1024;

/// What the servers share, with a stand-in for each list.
pub(crate) struct StandIn {
    pub(crate) routes: Option<RouteModel>,
    pub(crate) custom_dns: Option<Value>,
    /// The most bytes that the lists take in a reply. None when a server may be refused for the
    /// lists: then each has to be compiled with them.
    pub(crate) room: Option<usize>,
}

/// Names the lists by their content and counts their bytes.
struct Lists {
    room: Option<u64>,
}

impl Lists {
    fn name(&mut self, list: &Value) -> String {
        let text = list.to_string();
        // The config is a text in the reply.
        self.room = (self.room).and_then(|room| room.checked_add(serialized_json_len(&text).ok()?));
        sha256_hex(text.as_bytes())
    }

    fn replace_names(&mut self, domains: &mut Vec<String>) {
        if !domains.is_empty() {
            *domains = vec![format!("full:{}.names.invalid", self.name(&json!(domains)))];
        }
    }
}

/// The lists of [routes] and of the Custom DNS in [runtime] replaced, both checked in full.
pub(crate) fn stand_in(routes: Option<&RouteModel>, runtime: &RuntimeOptions) -> StandIn {
    let mut lists = Lists { room: Some(0) };
    let mut small = routes.cloned();
    if let Some(small) = &mut small {
        // As compiled: rules that compile alike are the same rules.
        let mut rules = compile_routes(&small.rules, None).unwrap_or_default();
        rules.pop();
        let name = format!("full:{}.rules.invalid", lists.name(&json!(rules)));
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
                lists.replace_names(domains);
            }
        }
        lists.room = (lists.room).and_then(|room| room.checked_add(RULE_ROOM * rules.len() as u64));
    }

    let mut custom_dns = runtime.custom_dns.clone();
    let checked = match custom_dns_routes(runtime) {
        Ok(custom) => {
            if let (Some(fields), Some(model)) = (&mut custom_dns, &custom) {
                replace_custom_names(fields, model, &mut lists);
            }
            // Without a profile Custom DNS is checked with its own model, as when it is saved.
            (routes.or(custom.as_ref())).is_none_or(|routes| lists_compile(routes, runtime))
        }
        Err(_) => false,
    };
    StandIn {
        routes: small,
        custom_dns,
        room: (lists.room.filter(|_| checked)).and_then(|room| usize::try_from(room).ok()),
    }
}

/// Puts the stand-ins of [model]'s lists into [fields], the Custom DNS that it was read from.
fn replace_custom_names(fields: &mut Value, model: &RouteModel, lists: &mut Lists) {
    let Some(policy) = &model.dns_policy else {
        return;
    };
    let mut small = |domains: &Option<Vec<String>>| {
        let mut domains = domains.clone();
        if let Some(names) = &mut domains {
            lists.replace_names(names);
        }
        json!(domains)
    };
    // Null reads as an unset field. With ordered resolvers these names are not used.
    if fields.get("DomesticDNSDomains").is_some() {
        fields["DomesticDNSDomains"] = small(&policy.domestic_domains);
    }
    // The model holds the resolvers in their order. One written as an array keeps its names.
    let resolvers = fields.pointer_mut("/DnsLookups/Resolvers");
    let resolvers = resolvers
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten();
    for (resolver, lookup) in resolvers.zip(&policy.lookups) {
        if let Some(resolver) = resolver.as_object_mut() {
            resolver.insert("Domains".to_owned(), small(&lookup.domains));
        }
    }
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
