//! UDP DNS Server implementation
//!
//! This module implements a UDP DNS server that listens on port 53
//! and handles incoming DNS queries using the recursive resolver.

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{debug, error, info, warn};

use crate::cache::DnsCache;
use crate::protocol::{Message, ResponseCode, MAX_UDP_SIZE};
use crate::resolver::RecursiveResolver;

/// DNS UDP Server
pub struct DnsServer {
    /// Socket address to bind to
    bind_addr: SocketAddr,
    /// The DNS cache
    cache: Arc<DnsCache>,
}

impl DnsServer {
    /// Create a new DNS server
    pub fn new(bind_addr: SocketAddr) -> Self {
        DnsServer {
            bind_addr,
            cache: Arc::new(DnsCache::new()),
        }
    }

    /// Create a new DNS server with a custom cache
    pub fn with_cache(bind_addr: SocketAddr, cache: Arc<DnsCache>) -> Self {
        DnsServer { bind_addr, cache }
    }

    /// Run the DNS server
    pub async fn run(&self) -> Result<(), std::io::Error> {
        let socket = Arc::new(UdpSocket::bind(self.bind_addr).await?);
        info!("DNS server listening on {}", self.bind_addr);

        let resolver = Arc::new(RecursiveResolver::new(self.cache.clone()));

        let mut buf = vec![0u8; MAX_UDP_SIZE];

        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, src)) => {
                    debug!("Received {} bytes from {}", len, src);
                    
                    let data = buf[..len].to_vec();
                    let socket_clone = socket.clone();
                    let resolver_clone = resolver.clone();
                    
                    // Handle the query in a separate task
                    tokio::spawn(async move {
                        handle_query(&socket_clone, src, &data, &resolver_clone).await;
                    });
                }
                Err(e) => {
                    error!("Error receiving packet: {}", e);
                }
            }
        }
    }

    /// Get the cache for external access
    pub fn cache(&self) -> Arc<DnsCache> {
        self.cache.clone()
    }
}

/// Handle a single DNS query
async fn handle_query(
    socket: &UdpSocket,
    src: SocketAddr,
    data: &[u8],
    resolver: &RecursiveResolver,
) {
    // Parse the incoming query
    let query = match Message::parse(data) {
        Ok(q) => q,
        Err(e) => {
            warn!("Failed to parse query from {}: {}", src, e);
            return;
        }
    };

    // Validate it's a query
    if query.is_response() {
        warn!("Received response instead of query from {}", src);
        return;
    }

    // Get the question
    let question = match query.question() {
        Some(q) => q,
        None => {
            warn!("Query from {} has no questions", src);
            send_error_response(socket, src, &query, ResponseCode::FormErr).await;
            return;
        }
    };

    info!("Query from {} for {} {}", src, question.name, question.qtype);

    // Resolve the query
    let response = match resolver.resolve(question).await {
        Ok(mut resp) => {
            // Copy the original query ID and set response flags
            resp.header.id = query.header.id;
            resp.header.qr = true;
            resp.header.rd = query.header.rd;
            resp.header.ra = true;
            resp
        }
        Err(e) => {
            warn!("Resolution failed for {} {}: {}", question.name, question.qtype, e);
            
            let rcode = match e {
                crate::resolver::ResolverError::NXDomain => ResponseCode::NXDomain,
                crate::resolver::ResolverError::ServerError(code) => code,
                _ => ResponseCode::ServFail,
            };
            
            let mut resp = Message::new_error_response(&query, rcode);
            resp.header.ra = true;
            resp
        }
    };

    // Send the response
    match response.to_bytes() {
        Ok(bytes) => {
            if let Err(e) = socket.send_to(&bytes, src).await {
                error!("Failed to send response to {}: {}", src, e);
            } else {
                debug!("Sent {} byte response to {}", bytes.len(), src);
            }
        }
        Err(e) => {
            error!("Failed to serialize response: {}", e);
            send_error_response(socket, src, &query, ResponseCode::ServFail).await;
        }
    }
}

/// Send an error response
async fn send_error_response(
    socket: &UdpSocket,
    src: SocketAddr,
    query: &Message,
    rcode: ResponseCode,
) {
    let response = Message::new_error_response(query, rcode);
    if let Ok(bytes) = response.to_bytes() {
        let _ = socket.send_to(&bytes, src).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_server_creation() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 5353);
        let server = DnsServer::new(addr);
        assert_eq!(server.bind_addr, addr);
    }
}
