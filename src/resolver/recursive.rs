//! Recursive DNS resolver implementation
//!
//! This module implements the recursive resolution algorithm:
//! 1. Start at root servers
//! 2. Follow referrals through TLD and authoritative servers
//! 3. Return the final answer

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use thiserror::Error;
use tracing::{debug, info, warn};

use crate::cache::DnsCache;
use crate::protocol::{
    Message, Name, Question, RecordClass, RecordData, RecordType, 
    ResponseCode, MAX_UDP_SIZE,
};
use super::root_servers::random_root_server;

/// Maximum number of referrals to follow
const MAX_REFERRALS: usize = 10;

/// Query timeout in milliseconds
const QUERY_TIMEOUT_MS: u64 = 2000;

/// Maximum CNAME chain length
const MAX_CNAME_CHAIN: usize = 8;

#[derive(Error, Debug)]
pub enum ResolverError {
    #[error("Network error: {0}")]
    Network(#[from] std::io::Error),
    #[error("Protocol error: {0}")]
    Protocol(#[from] crate::protocol::MessageError),
    #[error("Query timeout")]
    Timeout,
    #[error("Too many referrals")]
    TooManyReferrals,
    #[error("No nameservers found")]
    NoNameservers,
    #[error("Server returned error: {0}")]
    ServerError(ResponseCode),
    #[error("CNAME chain too long")]
    CnameChainTooLong,
    #[error("Domain does not exist")]
    NXDomain,
}

/// Recursive DNS resolver
pub struct RecursiveResolver {
    /// DNS cache
    cache: Arc<DnsCache>,
}

impl RecursiveResolver {
    /// Create a new recursive resolver with the given cache
    pub fn new(cache: Arc<DnsCache>) -> Self {
        RecursiveResolver { cache }
    }

    /// Resolve a DNS query
    pub async fn resolve(&self, question: &Question) -> Result<Message, ResolverError> {
        // Check cache first
        if let Some(cached) = self.cache.get(&question.name, question.qtype) {
            debug!("Cache hit for {} {}", question.name, question.qtype);
            return Ok(cached);
        }

        debug!("Cache miss for {} {}, starting recursive resolution", 
            question.name, question.qtype);

        // Start recursive resolution
        let result = self.resolve_recursive(question, 0).await?;

        // Cache the result
        self.cache.insert(&question.name, question.qtype, &result);

        Ok(result)
    }

    /// Perform recursive resolution
    /// Uses Box::pin for async recursion
    fn resolve_recursive<'a>(
        &'a self,
        question: &'a Question,
        cname_depth: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Message, ResolverError>> + Send + 'a>> {
        Box::pin(async move {
            if cname_depth > MAX_CNAME_CHAIN {
                return Err(ResolverError::CnameChainTooLong);
            }

            // Start with root servers
            let mut nameservers: Vec<IpAddr> = vec![random_root_server()];
            let mut referral_count = 0;

            loop {
                if referral_count >= MAX_REFERRALS {
                    return Err(ResolverError::TooManyReferrals);
                }

                // Try each nameserver
                let mut last_error = None;
                let mut response = None;

                for ns in &nameservers {
                    match self.query_server(*ns, question).await {
                        Ok(resp) => {
                            response = Some(resp);
                            break;
                        }
                        Err(e) => {
                            warn!("Query to {} failed: {}", ns, e);
                            last_error = Some(e);
                        }
                    }
                }

                let resp = match response {
                    Some(r) => r,
                    None => return Err(last_error.unwrap_or(ResolverError::NoNameservers)),
                };

                // Check response code
                match resp.header.rcode {
                    ResponseCode::NoError => {}
                    ResponseCode::NXDomain => return Err(ResolverError::NXDomain),
                    other => return Err(ResolverError::ServerError(other)),
                }

                // Check if we got an answer
                if !resp.answers.is_empty() {
                    // Check for CNAME
                    if question.qtype != RecordType::CNAME {
                        for answer in &resp.answers {
                            if let RecordData::CNAME(target) = &answer.rdata {
                                debug!("Following CNAME {} -> {}", question.name, target);
                                let cname_question = Question {
                                    name: target.clone(),
                                    qtype: question.qtype,
                                    qclass: question.qclass,
                                };
                                return self.resolve_recursive(&cname_question, cname_depth + 1).await;
                            }
                        }
                    }
                    
                    info!("Got answer for {} {}", question.name, question.qtype);
                    return Ok(resp);
                }

                // Check for referral (NS records in authority section)
                if !resp.authorities.is_empty() {
                    let ns_records: Vec<&Name> = resp.get_ns_records();
                    
                    if ns_records.is_empty() {
                        // No NS records, might be SOA (negative response)
                        return Ok(resp);
                    }

                    debug!("Got referral to {} nameservers", ns_records.len());

                    // Get glue records or resolve NS names
                    let mut new_nameservers = Vec::new();
                    
                    for ns_name in ns_records {
                        // Check additional section for glue records
                        let glue = resp.get_glue_records(ns_name);
                        if !glue.is_empty() {
                            new_nameservers.extend(glue);
                        } else {
                            // Need to resolve the NS name
                            debug!("Resolving NS name: {}", ns_name);
                            let ns_question = Question {
                                name: ns_name.clone(),
                                qtype: RecordType::A,
                                qclass: RecordClass::IN,
                            };
                            
                            // Try to resolve the NS - if it fails, skip this NS
                            if let Ok(ns_response) = self.resolve(&ns_question).await {
                                for addr in ns_response.get_a_records() {
                                    new_nameservers.push(IpAddr::V4(addr));
                                }
                            }
                        }
                    }

                    if new_nameservers.is_empty() {
                        return Err(ResolverError::NoNameservers);
                    }

                    nameservers = new_nameservers;
                    referral_count += 1;
                } else {
                    // No answers and no referrals - empty response
                    return Ok(resp);
                }
            }
        })
    }

    /// Send a query to a specific nameserver
    async fn query_server(
        &self,
        server: IpAddr,
        question: &Question,
    ) -> Result<Message, ResolverError> {
        debug!("Querying {} for {} {}", server, question.name, question.qtype);

        // Create a UDP socket
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let server_addr = SocketAddr::new(server, 53);

        // Generate a random query ID
        let id = rand_id();

        // Build the query
        let query = Message::new_query(id, question.name.clone(), question.qtype);
        let query_bytes = query.to_bytes()?;

        // Send the query
        socket.send_to(&query_bytes, server_addr).await?;

        // Wait for response with timeout
        let mut buf = vec![0u8; MAX_UDP_SIZE];
        let (len, _) = timeout(
            Duration::from_millis(QUERY_TIMEOUT_MS),
            socket.recv_from(&mut buf),
        )
        .await
        .map_err(|_| ResolverError::Timeout)??;

        // Parse the response
        let response = Message::parse(&buf[..len])?;

        // Verify the response ID matches
        if response.header.id != id {
            warn!("Response ID mismatch: expected {}, got {}", id, response.header.id);
            return Err(ResolverError::Timeout); // Treat as spurious response
        }

        Ok(response)
    }
}

/// Generate a random query ID
fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    (nanos ^ (nanos >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_resolver_creation() {
        let cache = Arc::new(DnsCache::new());
        let _resolver = RecursiveResolver::new(cache);
    }
}

