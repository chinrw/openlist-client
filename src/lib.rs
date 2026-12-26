//! OpenList (formerly AList) HTTP API client with per-class rate limits,
//! in-memory caches, and guarded file transfers.
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use openlist_client::{Client, Config};
//! let c = Client::new(Config::new("http://openlist.lan:5244".parse()?, "reader", "secret"))?;
//! let w = c.list("/media/works/RJ000001").await?;
//! for f in c.walk_from(w).await? { println!("{} {}", f.path, f.entry.size); }
//! # Ok(()) }
//! ```
mod admission;
mod cache;
mod client;
mod config;
mod error;
pub mod path;
mod transfer;
mod types;

pub use admission::Limits;
pub use client::Client;
pub use config::{Auth, Config, ConfigError};
pub use error::{Error, ErrorKind};
pub use transfer::Transfer;
pub use types::{
    Entry, FileInfo, Link, Listing, ListingDigest, MoveOutcome, PartialWalk, WalkEntry,
};
