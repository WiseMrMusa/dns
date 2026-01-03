# DNS Resolver

A recursive DNS resolver written in Rust that performs full DNS resolution from root servers.

## Features

- **Full Recursive Resolution**: Starts from root DNS servers and walks the DNS hierarchy
- **Protocol Implementation**: Complete DNS wire format parsing/serialization (RFC 1035)
- **Caching**: TTL-aware caching with concurrent access
- **Record Types**: A, AAAA, NS, CNAME, MX, TXT, SOA, PTR
- **Async I/O**: Built on Tokio for high performance

## Quick Start

```bash
# Build the resolver
cargo build --release

# Run on port 5353 (default)
cargo run --release

# Run on a custom port (e.g., if 5353 is in use by mDNS)
cargo run --release -- 10053

# Test with dig
dig @127.0.0.1 -p 5353 example.com
dig @127.0.0.1 -p 5353 google.com MX
dig @127.0.0.1 -p 5353 github.com AAAA
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      DNS Server                              │
│  ┌─────────────┐    ┌──────────────┐    ┌───────────────┐  │
│  │ UDP Listener│───▶│   Resolver   │───▶│    Cache      │  │
│  │  (port 53)  │    │  (recursive) │    │  (TTL-aware)  │  │
│  └─────────────┘    └──────────────┘    └───────────────┘  │
└─────────────────────────────────────────────────────────────┘
                            │
                            ▼
              ┌──────────────────────────┐
              │   External DNS Servers   │
              │  Root → TLD → Authority  │
              └──────────────────────────┘
```

## Project Structure

```
src/
├── main.rs              # Server entry point
├── lib.rs               # Library exports
├── protocol/            # DNS wire format
│   ├── types.rs         # Record types, classes, opcodes
│   ├── header.rs        # DNS header (12 bytes)
│   ├── question.rs      # Question section & name encoding
│   ├── record.rs        # Resource records
│   └── message.rs       # Complete DNS message
├── resolver/            # Resolution logic
│   ├── root_servers.rs  # 13 root server IPs
│   └── recursive.rs     # Recursive resolution algorithm
├── cache/               # Caching layer
│   └── ttl_cache.rs     # TTL-aware concurrent cache
└── server/              # Server implementation
    └── udp.rs           # UDP server
```

## How It Works

1. **Receive Query**: Client sends DNS query to our server
2. **Check Cache**: If cached and not expired, return immediately
3. **Query Root Servers**: Start with one of 13 root DNS servers
4. **Follow Referrals**: Root → TLD (.com, .org) → Authoritative
5. **Return Answer**: Cache the result and send response to client

## Testing

```bash
# Run all tests
cargo test

# Example queries (adjust port as needed)
dig @127.0.0.1 -p 5353 example.com A        # IPv4 address
dig @127.0.0.1 -p 5353 google.com AAAA      # IPv6 address
dig @127.0.0.1 -p 5353 google.com MX        # Mail servers
dig @127.0.0.1 -p 5353 google.com NS        # Nameservers
dig @127.0.0.1 -p 5353 google.com TXT       # TXT records
```

## Configuration

The server defaults to port 5353. Pass a port number as the first argument to change it:

```bash
# Use a different port (e.g., if 5353 is in use by macOS mDNS)
cargo run --release -- 10053

# Listen on port 53 (requires sudo)
sudo ./target/release/dns-resolver 53
```

## Dependencies

- `tokio` - Async runtime
- `bytes` - Binary parsing
- `dashmap` - Concurrent HashMap
- `thiserror` - Error handling
- `tracing` - Logging

## License

MIT

