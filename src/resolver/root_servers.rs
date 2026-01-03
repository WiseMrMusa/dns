//! Root DNS Server addresses
//!
//! The 13 root DNS server clusters (A through M) are the starting point
//! for all recursive DNS resolution. These IP addresses rarely change.
//!
//! Source: https://www.iana.org/domains/root/servers

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Root server information
#[derive(Debug, Clone)]
pub struct RootServer {
    /// Server identifier (A through M)
    pub id: char,
    /// Hostname
    pub hostname: &'static str,
    /// IPv4 address
    pub ipv4: Ipv4Addr,
    /// IPv6 address
    pub ipv6: Ipv6Addr,
}

/// All 13 root servers
pub static ROOT_SERVERS: &[RootServer] = &[
    RootServer {
        id: 'A',
        hostname: "a.root-servers.net",
        ipv4: Ipv4Addr::new(198, 41, 0, 4),
        ipv6: Ipv6Addr::new(0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 30),
    },
    RootServer {
        id: 'B',
        hostname: "b.root-servers.net",
        ipv4: Ipv4Addr::new(170, 247, 170, 2),
        ipv6: Ipv6Addr::new(0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb),
    },
    RootServer {
        id: 'C',
        hostname: "c.root-servers.net",
        ipv4: Ipv4Addr::new(192, 33, 4, 12),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0x2, 0, 0, 0, 0, 0xc),
    },
    RootServer {
        id: 'D',
        hostname: "d.root-servers.net",
        ipv4: Ipv4Addr::new(199, 7, 91, 13),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd),
    },
    RootServer {
        id: 'E',
        hostname: "e.root-servers.net",
        ipv4: Ipv4Addr::new(192, 203, 230, 10),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0xa8, 0, 0, 0, 0, 0xe),
    },
    RootServer {
        id: 'F',
        hostname: "f.root-servers.net",
        ipv4: Ipv4Addr::new(192, 5, 5, 241),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf),
    },
    RootServer {
        id: 'G',
        hostname: "g.root-servers.net",
        ipv4: Ipv4Addr::new(192, 112, 36, 4),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d),
    },
    RootServer {
        id: 'H',
        hostname: "h.root-servers.net",
        ipv4: Ipv4Addr::new(198, 97, 190, 53),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0x1, 0, 0, 0, 0, 0x53),
    },
    RootServer {
        id: 'I',
        hostname: "i.root-servers.net",
        ipv4: Ipv4Addr::new(192, 36, 148, 17),
        ipv6: Ipv6Addr::new(0x2001, 0x7fe, 0, 0, 0, 0, 0, 0x53),
    },
    RootServer {
        id: 'J',
        hostname: "j.root-servers.net",
        ipv4: Ipv4Addr::new(192, 58, 128, 30),
        ipv6: Ipv6Addr::new(0x2001, 0x503, 0xc27, 0, 0, 0, 2, 30),
    },
    RootServer {
        id: 'K',
        hostname: "k.root-servers.net",
        ipv4: Ipv4Addr::new(193, 0, 14, 129),
        ipv6: Ipv6Addr::new(0x2001, 0x7fd, 0, 0, 0, 0, 0, 1),
    },
    RootServer {
        id: 'L',
        hostname: "l.root-servers.net",
        ipv4: Ipv4Addr::new(199, 7, 83, 42),
        ipv6: Ipv6Addr::new(0x2001, 0x500, 0x9f, 0, 0, 0, 0, 42),
    },
    RootServer {
        id: 'M',
        hostname: "m.root-servers.net",
        ipv4: Ipv4Addr::new(202, 12, 27, 33),
        ipv6: Ipv6Addr::new(0x2001, 0xdc3, 0, 0, 0, 0, 0, 35),
    },
];

/// Get all root server IPv4 addresses
pub fn root_server_ipv4_addrs() -> Vec<Ipv4Addr> {
    ROOT_SERVERS.iter().map(|s| s.ipv4).collect()
}

/// Get all root server IPv6 addresses
pub fn root_server_ipv6_addrs() -> Vec<Ipv6Addr> {
    ROOT_SERVERS.iter().map(|s| s.ipv6).collect()
}

/// Get all root server addresses (IPv4 preferred)
pub fn root_server_addrs() -> Vec<IpAddr> {
    ROOT_SERVERS.iter().map(|s| IpAddr::V4(s.ipv4)).collect()
}

/// Get a random root server address
pub fn random_root_server() -> IpAddr {
    use std::time::{SystemTime, UNIX_EPOCH};
    let idx = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as usize % ROOT_SERVERS.len();
    IpAddr::V4(ROOT_SERVERS[idx].ipv4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_root_servers_count() {
        assert_eq!(ROOT_SERVERS.len(), 13);
    }

    #[test]
    fn test_root_server_ids() {
        let ids: Vec<char> = ROOT_SERVERS.iter().map(|s| s.id).collect();
        assert_eq!(ids, vec!['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M']);
    }
}

