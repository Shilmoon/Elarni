mod catalog;
mod cidr;
mod client_input;
mod closed;
mod compiler;
mod direct_sources;
mod dns_editor;
mod dns_names;
mod failover;
mod ffi;
mod geodata;
mod import_question;
mod link_action;
mod model;
mod outbound_registry;
mod per_app;
mod policy;
mod policy_budget;
mod policy_edit;
mod policy_live;
mod policy_manifest;
mod policy_plan;
mod policy_references;
mod profile;
mod recovery;
mod routing;
mod routing_draft;
mod routing_explain;
mod routing_export;
mod rule_sets;
mod server_location;
mod server_use;
mod settings;
mod shared_routes;
mod shown_host;
mod strict_json;
mod subscription;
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
mod import_question_tests;

#[cfg(test)]
mod direct_sources_tests;

#[cfg(test)]
mod server_use_tests;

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
mod shared_routes_tests;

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
