pub mod audit;
pub mod auth;
pub mod catalog;
pub mod cli;
pub mod config;
pub mod oidc;
pub mod query;
pub mod storage;
pub mod trust;
pub mod web;

mod bson_envelope;

pub mod gcs;
pub mod remote;

pub mod monitoring;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
