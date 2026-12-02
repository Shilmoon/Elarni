pub mod catalog;
pub mod compiler;
pub mod ffi;
pub mod model;
pub mod parser;
pub mod profile;
pub mod routing;
mod rule_sets;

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
