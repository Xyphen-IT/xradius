//! Server engine: listeners, client table, workers and the policy interface.

pub mod client;
pub mod coa;
pub mod config;
pub mod dedup;
pub mod dictionary;
pub mod metrics;
pub mod proxy;
mod radsec;
pub mod request;
pub mod server;
pub mod sessions;
pub mod static_policy;
pub mod stats;
#[cfg(feature = "testing")]
pub mod testing;
mod tls;
mod worker;

pub use client::{Client, ClientTable, LiveClients};
pub use config::Config;
pub use request::{
    FnPolicy, LocalBoxFuture, Outcome, Policy, PolicyFactory, PolicyRouter, Request,
};
pub use server::{ServerHandle, StartError, start};
pub use stats::StatsSnapshot;
