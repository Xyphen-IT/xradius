//! Server engine: listeners, client table, workers and the policy interface.

pub mod client;
pub mod config;
pub mod dedup;
pub mod dictionary;
pub mod request;
pub mod server;
pub mod static_policy;
pub mod stats;
mod worker;

pub use client::{Client, ClientTable};
pub use config::Config;
pub use request::{FnPolicy, Outcome, Policy, PolicyFactory, Request};
pub use server::{ServerHandle, StartError, start};
pub use stats::StatsSnapshot;
