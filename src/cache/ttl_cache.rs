//! TTL-aware DNS cache with concurrent access
//!
//! This cache stores DNS records with their TTL and automatically
//! expires entries when their TTL reaches zero.

use std::time::{Duration, Instant};
use dashmap::DashMap;
use tracing::debug;

use crate::protocol::{Message, Name, RecordType};

/// Cache key for DNS records
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    rtype: u16,
}

impl CacheKey {
    fn new(name: &Name, rtype: RecordType) -> Self {
        CacheKey {
            name: name.to_string().to_lowercase(),
            rtype: rtype.to_u16(),
        }
    }
}

/// Cached DNS entry
#[derive(Debug, Clone)]
struct CacheEntry {
    /// The cached message
    message: Message,
    /// When this entry was inserted
    inserted_at: Instant,
    /// Original TTL in seconds
    ttl: u32,
}

impl CacheEntry {
    fn new(message: Message, ttl: u32) -> Self {
        CacheEntry {
            message,
            inserted_at: Instant::now(),
            ttl,
        }
    }

    /// Check if this entry has expired
    fn is_expired(&self) -> bool {
        self.inserted_at.elapsed() > Duration::from_secs(self.ttl as u64)
    }

    /// Get the remaining TTL in seconds
    fn remaining_ttl(&self) -> u32 {
        let elapsed = self.inserted_at.elapsed().as_secs() as u32;
        self.ttl.saturating_sub(elapsed)
    }

    /// Get the cached message with updated TTLs
    fn get_message(&self) -> Message {
        let remaining = self.remaining_ttl();
        let mut message = self.message.clone();
        
        // Update TTLs in all records
        for record in &mut message.answers {
            record.ttl = remaining;
        }
        for record in &mut message.authorities {
            record.ttl = remaining;
        }
        for record in &mut message.additional {
            record.ttl = remaining;
        }
        
        message
    }
}

/// DNS Cache with TTL support and concurrent access
pub struct DnsCache {
    /// The cache storage using DashMap for concurrent access
    cache: DashMap<CacheKey, CacheEntry>,
    /// Maximum number of entries
    max_entries: usize,
    /// Minimum TTL to enforce (prevents very short TTLs)
    min_ttl: u32,
    /// Maximum TTL to enforce (prevents very long TTLs)
    max_ttl: u32,
}

impl DnsCache {
    /// Create a new DNS cache with default settings
    pub fn new() -> Self {
        DnsCache {
            cache: DashMap::new(),
            max_entries: 10000,
            min_ttl: 30,
            max_ttl: 86400, // 1 day
        }
    }

    /// Create a new DNS cache with custom settings
    pub fn with_config(max_entries: usize, min_ttl: u32, max_ttl: u32) -> Self {
        DnsCache {
            cache: DashMap::new(),
            max_entries,
            min_ttl,
            max_ttl,
        }
    }

    /// Get an entry from the cache
    pub fn get(&self, name: &Name, rtype: RecordType) -> Option<Message> {
        let key = CacheKey::new(name, rtype);
        
        if let Some(entry) = self.cache.get(&key) {
            if entry.is_expired() {
                drop(entry); // Release the lock before removing
                self.cache.remove(&key);
                debug!("Cache entry expired for {} {}", name, rtype);
                return None;
            }
            
            debug!("Cache hit for {} {} (TTL: {}s)", name, rtype, entry.remaining_ttl());
            return Some(entry.get_message());
        }
        
        None
    }

    /// Insert an entry into the cache
    pub fn insert(&self, name: &Name, rtype: RecordType, message: &Message) {
        // Calculate TTL from the answer records
        let ttl = self.calculate_ttl(message);
        
        if ttl == 0 {
            debug!("Not caching {} {} (TTL is 0)", name, rtype);
            return;
        }

        // Enforce TTL limits
        let ttl = ttl.max(self.min_ttl).min(self.max_ttl);

        // Check if we need to evict entries
        if self.cache.len() >= self.max_entries {
            self.evict_expired();
        }

        let key = CacheKey::new(name, rtype);
        let entry = CacheEntry::new(message.clone(), ttl);
        
        debug!("Caching {} {} for {}s", name, rtype, ttl);
        self.cache.insert(key, entry);
    }

    /// Insert a negative cache entry (NXDOMAIN or empty response)
    pub fn insert_negative(&self, name: &Name, rtype: RecordType, message: &Message, ttl: u32) {
        let ttl = ttl.max(self.min_ttl).min(self.max_ttl);
        let key = CacheKey::new(name, rtype);
        let entry = CacheEntry::new(message.clone(), ttl);
        
        debug!("Negative caching {} {} for {}s", name, rtype, ttl);
        self.cache.insert(key, entry);
    }

    /// Calculate the TTL for caching based on the message
    fn calculate_ttl(&self, message: &Message) -> u32 {
        // Use the minimum TTL from all answer records
        let mut min_ttl = u32::MAX;
        
        for record in &message.answers {
            min_ttl = min_ttl.min(record.ttl);
        }

        // If no answers, check authority section (for negative caching)
        if min_ttl == u32::MAX {
            for record in &message.authorities {
                min_ttl = min_ttl.min(record.ttl);
            }
        }

        if min_ttl == u32::MAX {
            0
        } else {
            min_ttl
        }
    }

    /// Evict expired entries
    pub fn evict_expired(&self) {
        let before = self.cache.len();
        self.cache.retain(|_, entry| !entry.is_expired());
        let removed = before - self.cache.len();
        if removed > 0 {
            debug!("Evicted {} expired cache entries", removed);
        }
    }

    /// Clear the entire cache
    pub fn clear(&self) {
        self.cache.clear();
        debug!("Cache cleared");
    }

    /// Get the current number of entries in the cache
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Check if the cache is empty
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Get cache statistics
    pub fn stats(&self) -> CacheStats {
        let mut total_entries = 0;
        let mut expired_entries = 0;
        
        for entry in self.cache.iter() {
            total_entries += 1;
            if entry.is_expired() {
                expired_entries += 1;
            }
        }

        CacheStats {
            total_entries,
            expired_entries,
            active_entries: total_entries - expired_entries,
        }
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Cache statistics
#[derive(Debug, Clone)]
pub struct CacheStats {
    /// Total entries in cache
    pub total_entries: usize,
    /// Expired entries (not yet evicted)
    pub expired_entries: usize,
    /// Active (non-expired) entries
    pub active_entries: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Name, RecordClass, RecordData, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;

    fn make_test_message(name: &Name, ttl: u32, addr: Ipv4Addr) -> Message {
        let mut msg = Message::new_query(1234, name.clone(), RecordType::A);
        msg.header.qr = true;
        msg.answers.push(ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RecordData::A(addr),
        });
        msg.header.ancount = 1;
        msg
    }

    #[test]
    fn test_cache_insert_and_get() {
        let cache = DnsCache::new();
        let name = Name::from_str("example.com").unwrap();
        let msg = make_test_message(&name, 300, Ipv4Addr::new(1, 2, 3, 4));
        
        cache.insert(&name, RecordType::A, &msg);
        
        let cached = cache.get(&name, RecordType::A);
        assert!(cached.is_some());
        
        let cached = cached.unwrap();
        assert_eq!(cached.answers.len(), 1);
    }

    #[test]
    fn test_cache_miss() {
        let cache = DnsCache::new();
        let name = Name::from_str("example.com").unwrap();
        
        let cached = cache.get(&name, RecordType::A);
        assert!(cached.is_none());
    }

    #[test]
    fn test_cache_different_types() {
        let cache = DnsCache::new();
        let name = Name::from_str("example.com").unwrap();
        let msg = make_test_message(&name, 300, Ipv4Addr::new(1, 2, 3, 4));
        
        cache.insert(&name, RecordType::A, &msg);
        
        // Should not find AAAA record
        let cached = cache.get(&name, RecordType::AAAA);
        assert!(cached.is_none());
        
        // Should find A record
        let cached = cache.get(&name, RecordType::A);
        assert!(cached.is_some());
    }

    #[test]
    fn test_cache_stats() {
        let cache = DnsCache::new();
        let name = Name::from_str("example.com").unwrap();
        let msg = make_test_message(&name, 300, Ipv4Addr::new(1, 2, 3, 4));
        
        cache.insert(&name, RecordType::A, &msg);
        
        let stats = cache.stats();
        assert_eq!(stats.total_entries, 1);
        assert_eq!(stats.active_entries, 1);
    }
}

