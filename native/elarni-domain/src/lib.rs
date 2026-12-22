pub mod catalog;
pub mod cidr;
pub mod client_input;
pub mod compiler;
mod direct_sources;
pub mod dns_editor;
pub mod dns_names;
pub mod ffi;
pub mod geodata;
pub mod link_action;
pub mod model;
pub mod outbound_registry;
pub mod parser;
mod per_app;
pub mod policy;
pub mod policy_budget;
pub mod policy_edit;
mod policy_live;
pub mod policy_manifest;
mod policy_plan;
pub mod policy_references;
pub mod profile;
pub mod recovery;
pub mod routing;
pub mod routing_draft;
pub mod routing_explain;
pub mod routing_export;
mod rule_sets;
pub mod server_location;
pub mod settings;
mod strict_json;
pub mod subscription;
mod xdns_policy;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vless_tests;

#[cfg(test)]
mod profile_tests;

#[cfg(test)]
mod router_fixtures;

#[cfg(test)]
mod rule_sets_tests;

#[cfg(test)]
mod fuzz_tests;

#[cfg(test)]
mod geodata_tests;

#[cfg(test)]
mod routing_explain_tests;

#[cfg(test)]
mod subscription_tests;

#[cfg(test)]
mod cidr_tests;

#[cfg(test)]
mod client_input_tests;

#[cfg(test)]
mod direct_sources_tests;

#[cfg(test)]
mod dns_legacy_tests;

#[cfg(test)]
mod dns_lookups_tests;

#[cfg(test)]
mod xdns_policy_tests;

#[cfg(test)]
mod xdns_endpoints_tests;

#[cfg(test)]
mod recovery_tests;

#[cfg(test)]
mod per_app_target_eligibility_tests;

#[cfg(test)]
mod per_app_tests;

#[cfg(test)]
mod settings_tests;

#[cfg(test)]
mod link_action_tests;

#[cfg(test)]
mod dns_editor_tests;

#[cfg(test)]
mod routing_draft_tests;

#[cfg(test)]
mod policy_edit_tests;

#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod outbound_registry_tests;
