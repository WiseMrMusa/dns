//! DNS Resource Record implementation
//!
//! Resource Record format (RFC 1035):
//! ```text
//!                                 1  1  1  1  1  1
//!   0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                                               |
//! /                      NAME                     /
//! /                                               /
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                      TYPE                     |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                     CLASS                     |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                      TTL                      |
//! |                                               |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                   RDLENGTH                    |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! /                     RDATA                     /
//! /                                               /
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! ```

use std::net::{Ipv4Addr, Ipv6Addr};
use super::question::{Name, NameError};
use super::types::{RecordClass, RecordType};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum RecordError {
    #[error("Buffer too small")]
    BufferTooSmall,
    #[error("Name parsing error: {0}")]
    NameError(#[from] NameError),
    #[error("Invalid record data for type {0}")]
    InvalidRecordData(RecordType),
    #[error("Invalid record data length")]
    InvalidDataLength,
}

/// Record data variants for different DNS record types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    /// IPv4 address (A record)
    A(Ipv4Addr),
    /// IPv6 address (AAAA record)
    AAAA(Ipv6Addr),
    /// Nameserver (NS record)
    NS(Name),
    /// Canonical name / alias (CNAME record)
    CNAME(Name),
    /// Mail exchange (MX record)
    MX { preference: u16, exchange: Name },
    /// Text record (TXT record)
    TXT(Vec<String>),
    /// Pointer record (PTR record)
    PTR(Name),
    /// Start of Authority (SOA record)
    SOA {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    /// Unknown/unsupported record data
    Unknown(Vec<u8>),
}

impl RecordData {
    /// Parse record data from the wire format
    pub fn parse(
        buf: &[u8],
        start: usize,
        rtype: RecordType,
        rdlength: u16,
    ) -> Result<Self, RecordError> {
        let rdlength = rdlength as usize;
        if start + rdlength > buf.len() {
            return Err(RecordError::BufferTooSmall);
        }

        let rdata = &buf[start..start + rdlength];

        match rtype {
            RecordType::A => {
                if rdlength != 4 {
                    return Err(RecordError::InvalidDataLength);
                }
                Ok(RecordData::A(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )))
            }
            RecordType::AAAA => {
                if rdlength != 16 {
                    return Err(RecordError::InvalidDataLength);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                Ok(RecordData::AAAA(Ipv6Addr::from(octets)))
            }
            RecordType::NS => {
                let (name, _) = Name::parse(buf, start)?;
                Ok(RecordData::NS(name))
            }
            RecordType::CNAME => {
                let (name, _) = Name::parse(buf, start)?;
                Ok(RecordData::CNAME(name))
            }
            RecordType::PTR => {
                let (name, _) = Name::parse(buf, start)?;
                Ok(RecordData::PTR(name))
            }
            RecordType::MX => {
                if rdlength < 3 {
                    return Err(RecordError::InvalidDataLength);
                }
                let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
                let (exchange, _) = Name::parse(buf, start + 2)?;
                Ok(RecordData::MX { preference, exchange })
            }
            RecordType::TXT => {
                let mut strings = Vec::new();
                let mut pos = 0;
                while pos < rdlength {
                    let len = rdata[pos] as usize;
                    pos += 1;
                    if pos + len > rdlength {
                        return Err(RecordError::InvalidDataLength);
                    }
                    let s = String::from_utf8_lossy(&rdata[pos..pos + len]).to_string();
                    strings.push(s);
                    pos += len;
                }
                Ok(RecordData::TXT(strings))
            }
            RecordType::SOA => {
                let (mname, mname_len) = Name::parse(buf, start)?;
                let (rname, rname_len) = Name::parse(buf, start + mname_len)?;
                let offset = mname_len + rname_len;
                if offset + 20 > rdlength {
                    return Err(RecordError::InvalidDataLength);
                }
                let serial = u32::from_be_bytes([
                    rdata[offset], rdata[offset + 1], rdata[offset + 2], rdata[offset + 3],
                ]);
                let refresh = u32::from_be_bytes([
                    rdata[offset + 4], rdata[offset + 5], rdata[offset + 6], rdata[offset + 7],
                ]);
                let retry = u32::from_be_bytes([
                    rdata[offset + 8], rdata[offset + 9], rdata[offset + 10], rdata[offset + 11],
                ]);
                let expire = u32::from_be_bytes([
                    rdata[offset + 12], rdata[offset + 13], rdata[offset + 14], rdata[offset + 15],
                ]);
                let minimum = u32::from_be_bytes([
                    rdata[offset + 16], rdata[offset + 17], rdata[offset + 18], rdata[offset + 19],
                ]);
                Ok(RecordData::SOA {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                })
            }
            _ => Ok(RecordData::Unknown(rdata.to_vec())),
        }
    }

    /// Write record data to wire format
    /// Returns the number of bytes written
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, RecordError> {
        match self {
            RecordData::A(addr) => {
                if buf.len() < 4 {
                    return Err(RecordError::BufferTooSmall);
                }
                buf[..4].copy_from_slice(&addr.octets());
                Ok(4)
            }
            RecordData::AAAA(addr) => {
                if buf.len() < 16 {
                    return Err(RecordError::BufferTooSmall);
                }
                buf[..16].copy_from_slice(&addr.octets());
                Ok(16)
            }
            RecordData::NS(name) | RecordData::CNAME(name) | RecordData::PTR(name) => {
                name.write(buf).map_err(RecordError::NameError)
            }
            RecordData::MX { preference, exchange } => {
                if buf.len() < 2 {
                    return Err(RecordError::BufferTooSmall);
                }
                buf[0..2].copy_from_slice(&preference.to_be_bytes());
                let name_len = exchange.write(&mut buf[2..]).map_err(RecordError::NameError)?;
                Ok(2 + name_len)
            }
            RecordData::TXT(strings) => {
                let mut pos = 0;
                for s in strings {
                    let bytes = s.as_bytes();
                    if bytes.len() > 255 {
                        return Err(RecordError::InvalidDataLength);
                    }
                    if pos + 1 + bytes.len() > buf.len() {
                        return Err(RecordError::BufferTooSmall);
                    }
                    buf[pos] = bytes.len() as u8;
                    pos += 1;
                    buf[pos..pos + bytes.len()].copy_from_slice(bytes);
                    pos += bytes.len();
                }
                Ok(pos)
            }
            RecordData::SOA { mname, rname, serial, refresh, retry, expire, minimum } => {
                let mname_len = mname.write(buf).map_err(RecordError::NameError)?;
                let rname_len = rname.write(&mut buf[mname_len..]).map_err(RecordError::NameError)?;
                let offset = mname_len + rname_len;
                if buf.len() < offset + 20 {
                    return Err(RecordError::BufferTooSmall);
                }
                buf[offset..offset + 4].copy_from_slice(&serial.to_be_bytes());
                buf[offset + 4..offset + 8].copy_from_slice(&refresh.to_be_bytes());
                buf[offset + 8..offset + 12].copy_from_slice(&retry.to_be_bytes());
                buf[offset + 12..offset + 16].copy_from_slice(&expire.to_be_bytes());
                buf[offset + 16..offset + 20].copy_from_slice(&minimum.to_be_bytes());
                Ok(offset + 20)
            }
            RecordData::Unknown(data) => {
                if buf.len() < data.len() {
                    return Err(RecordError::BufferTooSmall);
                }
                buf[..data.len()].copy_from_slice(data);
                Ok(data.len())
            }
        }
    }

    /// Get the wire format length of this record data
    pub fn wire_len(&self) -> usize {
        match self {
            RecordData::A(_) => 4,
            RecordData::AAAA(_) => 16,
            RecordData::NS(name) | RecordData::CNAME(name) | RecordData::PTR(name) => {
                name.wire_len()
            }
            RecordData::MX { exchange, .. } => 2 + exchange.wire_len(),
            RecordData::TXT(strings) => {
                strings.iter().map(|s| 1 + s.len()).sum()
            }
            RecordData::SOA { mname, rname, .. } => {
                mname.wire_len() + rname.wire_len() + 20
            }
            RecordData::Unknown(data) => data.len(),
        }
    }
}

impl std::fmt::Display for RecordData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordData::A(addr) => write!(f, "{}", addr),
            RecordData::AAAA(addr) => write!(f, "{}", addr),
            RecordData::NS(name) => write!(f, "{}", name),
            RecordData::CNAME(name) => write!(f, "{}", name),
            RecordData::PTR(name) => write!(f, "{}", name),
            RecordData::MX { preference, exchange } => {
                write!(f, "{} {}", preference, exchange)
            }
            RecordData::TXT(strings) => {
                for (i, s) in strings.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "\"{}\"", s)?;
                }
                Ok(())
            }
            RecordData::SOA { mname, rname, serial, refresh, retry, expire, minimum } => {
                write!(
                    f, "{} {} {} {} {} {} {}",
                    mname, rname, serial, refresh, retry, expire, minimum
                )
            }
            RecordData::Unknown(data) => {
                write!(f, "\\# {} ", data.len())?;
                for b in data {
                    write!(f, "{:02x}", b)?;
                }
                Ok(())
            }
        }
    }
}

/// DNS Resource Record
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    /// Domain name this record belongs to
    pub name: Name,
    /// Record type
    pub rtype: RecordType,
    /// Record class
    pub rclass: RecordClass,
    /// Time to live in seconds
    pub ttl: u32,
    /// Record data
    pub rdata: RecordData,
}

impl ResourceRecord {
    /// Create a new A record
    pub fn new_a(name: Name, ttl: u32, addr: Ipv4Addr) -> Self {
        ResourceRecord {
            name,
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RecordData::A(addr),
        }
    }

    /// Create a new AAAA record
    pub fn new_aaaa(name: Name, ttl: u32, addr: Ipv6Addr) -> Self {
        ResourceRecord {
            name,
            rtype: RecordType::AAAA,
            rclass: RecordClass::IN,
            ttl,
            rdata: RecordData::AAAA(addr),
        }
    }

    /// Parse a resource record from the DNS wire format
    pub fn parse(buf: &[u8], start: usize) -> Result<(Self, usize), RecordError> {
        let (name, name_len) = Name::parse(buf, start)?;
        
        let pos = start + name_len;
        if pos + 10 > buf.len() {
            return Err(RecordError::BufferTooSmall);
        }

        let rtype = RecordType::from_u16(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
        let rclass = RecordClass::from_u16(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]);

        let rdata = RecordData::parse(buf, pos + 10, rtype, rdlength)?;

        let total_len = name_len + 10 + rdlength as usize;

        Ok((
            ResourceRecord {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            },
            total_len,
        ))
    }

    /// Write the resource record in DNS wire format
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, RecordError> {
        let name_len = self.name.write(buf).map_err(RecordError::NameError)?;
        
        let pos = name_len;
        if buf.len() < pos + 10 {
            return Err(RecordError::BufferTooSmall);
        }

        buf[pos..pos + 2].copy_from_slice(&self.rtype.to_u16().to_be_bytes());
        buf[pos + 2..pos + 4].copy_from_slice(&self.rclass.to_u16().to_be_bytes());
        buf[pos + 4..pos + 8].copy_from_slice(&self.ttl.to_be_bytes());

        // Write RDATA first to get length
        let rdata_len = self.rdata.write(&mut buf[pos + 10..])?;
        buf[pos + 8..pos + 10].copy_from_slice(&(rdata_len as u16).to_be_bytes());

        Ok(name_len + 10 + rdata_len)
    }

    /// Get the wire format length of this record
    pub fn wire_len(&self) -> usize {
        self.name.wire_len() + 10 + self.rdata.wire_len()
    }
}

impl std::fmt::Display for ResourceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}\t{}\t{}\t{}\t{}",
            self.name, self.ttl, self.rclass, self.rtype, self.rdata
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_record_roundtrip() {
        let record = ResourceRecord::new_a(
            Name::from_str("example.com").unwrap(),
            300,
            Ipv4Addr::new(93, 184, 216, 34),
        );

        let mut buf = vec![0u8; 256];
        let len = record.write(&mut buf).unwrap();
        
        let (parsed, parsed_len) = ResourceRecord::parse(&buf, 0).unwrap();
        assert_eq!(parsed, record);
        assert_eq!(parsed_len, len);
    }

    #[test]
    fn test_aaaa_record() {
        let addr = Ipv6Addr::new(0x2606, 0x2800, 0x220, 0x1, 0x248, 0x1893, 0x25c8, 0x1946);
        let record = ResourceRecord::new_aaaa(
            Name::from_str("example.com").unwrap(),
            300,
            addr,
        );

        let mut buf = vec![0u8; 256];
        let len = record.write(&mut buf).unwrap();
        
        let (parsed, _) = ResourceRecord::parse(&buf, 0).unwrap();
        assert_eq!(parsed.rdata, RecordData::AAAA(addr));
        assert_eq!(len, record.wire_len());
    }

    #[test]
    fn test_record_display() {
        let record = ResourceRecord::new_a(
            Name::from_str("example.com").unwrap(),
            300,
            Ipv4Addr::new(93, 184, 216, 34),
        );
        
        let s = format!("{}", record);
        assert!(s.contains("example.com"));
        assert!(s.contains("300"));
        assert!(s.contains("93.184.216.34"));
    }
}

