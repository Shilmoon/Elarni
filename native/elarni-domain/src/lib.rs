pub mod catalog;
pub mod client_input;
pub mod compiler;
mod direct_sources;
pub mod dns_names;
pub mod ffi;
pub mod geodata;
pub mod model;
pub mod outbound_registry;
pub mod parser;
pub mod policy;
pub mod policy_budget;
pub mod policy_manifest;
pub mod policy_references;
pub mod profile;
pub mod routing;
pub mod routing_explain;
pub mod routing_export;
mod rule_sets;
pub mod server_location;
pub mod subscription;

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
mod client_input_tests;

#[cfg(test)]
mod direct_sources_tests;

#[cfg(test)]
mod dns_legacy_tests;

#[cfg(test)]
mod dns_lookups_tests;

#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod outbound_registry_tests;
