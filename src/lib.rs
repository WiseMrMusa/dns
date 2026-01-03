//! DNS Resolver Library
//!
//! A recursive DNS resolver written in Rust.
//!
//! ## Features
//!
//! - Full recursive DNS resolution from root servers
//! - DNS protocol implementation (RFC 1035)
//! - TTL-aware caching with concurrent access
//! - Support for common record types (A, AAAA, NS, CNAME, MX, TXT)
//! - Async I/O using Tokio
//!
//! ## Example
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use dns_resolver::{
//!     cache::DnsCache,
//!     resolver::RecursiveResolver,
//!     protocol::{Name, Question, RecordType, RecordClass},
//! };
//!
//! #[tokio::main]
//! async fn main() {
//!     let cache = Arc::new(DnsCache::new());
//!     let resolver = RecursiveResolver::new(cache);
//!
//!     let question = Question {
//!         name: Name::from_str("example.com").unwrap(),
//!         qtype: RecordType::A,
//!         qclass: RecordClass::IN,
//!     };
//!
//!     match resolver.resolve(&question).await {
//!         Ok(response) => {
//!             for addr in response.get_a_records() {
//!                 println!("Address: {}", addr);
//!             }
//!         }
//!         Err(e) => eprintln!("Resolution failed: {}", e),
//!     }
//! }
//! ```

pub mod protocol;
pub mod resolver;
pub mod cache;
pub mod server;

pub use protocol::*;
pub use resolver::RecursiveResolver;
pub use cache::DnsCache;
pub use server::DnsServer;

