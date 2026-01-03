//! DNS Resolver Server
//!
//! A recursive DNS resolver that listens on port 53 (or a custom port)
//! and resolves DNS queries by walking the DNS hierarchy from root servers.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

use dns_resolver::{DnsCache, DnsServer};

/// Default port (use 53 for production, requires root/sudo)
const DEFAULT_PORT: u16 = 5353;

/// Default bind address
const DEFAULT_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging
    FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .with_target(false)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .compact()
        .init();

    // Parse command line arguments for port
    let port = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);

    let bind_addr = SocketAddr::new(DEFAULT_ADDR, port);

    // Create shared cache
    let cache = Arc::new(DnsCache::new());

    // Create and run the server
    let server = DnsServer::with_cache(bind_addr, cache.clone());

    info!("Starting DNS resolver server...");
    info!("Listening on {}", bind_addr);
    info!("Test with: dig @127.0.0.1 -p {} example.com", port);

    // Spawn a background task to periodically clean expired cache entries
    let cache_clone = cache.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            cache_clone.evict_expired();
            let stats = cache_clone.stats();
            if stats.total_entries > 0 {
                info!("Cache stats: {} entries ({} active)", 
                    stats.total_entries, stats.active_entries);
            }
        }
    });

    // Run the server (this will block)
    server.run().await?;

    Ok(())
}

