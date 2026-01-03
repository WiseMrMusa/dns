//! DNS Header implementation (12 bytes)
//!
//! DNS Header format (RFC 1035):
//! ```text
//!                                 1  1  1  1  1  1
//!   0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                      ID                       |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                    QDCOUNT                    |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                    ANCOUNT                    |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                    NSCOUNT                    |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                    ARCOUNT                    |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! ```

use super::types::{OpCode, ResponseCode};
use thiserror::Error;

/// DNS Header size in bytes
pub const HEADER_SIZE: usize = 12;

#[derive(Error, Debug)]
pub enum HeaderError {
    #[error("Buffer too small: need {HEADER_SIZE} bytes, got {0}")]
    BufferTooSmall(usize),
}

/// DNS message header
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Identifier assigned by the program that generates the query
    pub id: u16,
    /// Query/Response flag: false = query, true = response
    pub qr: bool,
    /// Operation code
    pub opcode: OpCode,
    /// Authoritative Answer - valid in responses
    pub aa: bool,
    /// TrunCation - message was truncated
    pub tc: bool,
    /// Recursion Desired - set in query, copied to response
    pub rd: bool,
    /// Recursion Available - set in response
    pub ra: bool,
    /// Response code
    pub rcode: ResponseCode,
    /// Number of entries in the question section
    pub qdcount: u16,
    /// Number of resource records in the answer section
    pub ancount: u16,
    /// Number of nameserver records in the authority section
    pub nscount: u16,
    /// Number of resource records in the additional section
    pub arcount: u16,
}

impl Header {
    /// Create a new query header with the given ID
    pub fn new_query(id: u16) -> Self {
        Header {
            id,
            qr: false,
            opcode: OpCode::Query,
            aa: false,
            tc: false,
            rd: true,  // We want recursion
            ra: false,
            rcode: ResponseCode::NoError,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// Create a response header based on a query header
    pub fn new_response(query: &Header) -> Self {
        Header {
            id: query.id,
            qr: true,
            opcode: query.opcode,
            aa: false,
            tc: false,
            rd: query.rd,
            ra: true,
            rcode: ResponseCode::NoError,
            qdcount: query.qdcount,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// Parse a header from a byte buffer
    pub fn parse(buf: &[u8]) -> Result<Self, HeaderError> {
        if buf.len() < HEADER_SIZE {
            return Err(HeaderError::BufferTooSmall(buf.len()));
        }

        let id = u16::from_be_bytes([buf[0], buf[1]]);
        
        let flags1 = buf[2];
        let flags2 = buf[3];

        let qr = (flags1 & 0x80) != 0;
        let opcode = OpCode::from_u8((flags1 >> 3) & 0x0F);
        let aa = (flags1 & 0x04) != 0;
        let tc = (flags1 & 0x02) != 0;
        let rd = (flags1 & 0x01) != 0;

        let ra = (flags2 & 0x80) != 0;
        let rcode = ResponseCode::from_u8(flags2 & 0x0F);

        let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
        let ancount = u16::from_be_bytes([buf[6], buf[7]]);
        let nscount = u16::from_be_bytes([buf[8], buf[9]]);
        let arcount = u16::from_be_bytes([buf[10], buf[11]]);

        Ok(Header {
            id,
            qr,
            opcode,
            aa,
            tc,
            rd,
            ra,
            rcode,
            qdcount,
            ancount,
            nscount,
            arcount,
        })
    }

    /// Serialize the header to a byte buffer
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, HeaderError> {
        if buf.len() < HEADER_SIZE {
            return Err(HeaderError::BufferTooSmall(buf.len()));
        }

        // ID (2 bytes)
        buf[0..2].copy_from_slice(&self.id.to_be_bytes());

        // Flags byte 1: QR(1) + OPCODE(4) + AA(1) + TC(1) + RD(1)
        let mut flags1: u8 = 0;
        if self.qr {
            flags1 |= 0x80;
        }
        flags1 |= (self.opcode.to_u8() & 0x0F) << 3;
        if self.aa {
            flags1 |= 0x04;
        }
        if self.tc {
            flags1 |= 0x02;
        }
        if self.rd {
            flags1 |= 0x01;
        }
        buf[2] = flags1;

        // Flags byte 2: RA(1) + Z(3) + RCODE(4)
        let mut flags2: u8 = 0;
        if self.ra {
            flags2 |= 0x80;
        }
        flags2 |= self.rcode.to_u8() & 0x0F;
        buf[3] = flags2;

        // Section counts (2 bytes each)
        buf[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        buf[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        buf[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        buf[10..12].copy_from_slice(&self.arcount.to_be_bytes());

        Ok(HEADER_SIZE)
    }

    /// Serialize header to a new Vec
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_SIZE];
        self.write(&mut buf).expect("buffer is correctly sized");
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_query_header() {
        // Example DNS query header
        let data: [u8; 12] = [
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: RD=1
            0x00, 0x01, // QDCOUNT
            0x00, 0x00, // ANCOUNT
            0x00, 0x00, // NSCOUNT
            0x00, 0x00, // ARCOUNT
        ];

        let header = Header::parse(&data).unwrap();
        assert_eq!(header.id, 0x1234);
        assert!(!header.qr);
        assert_eq!(header.opcode, OpCode::Query);
        assert!(!header.aa);
        assert!(!header.tc);
        assert!(header.rd);
        assert!(!header.ra);
        assert_eq!(header.rcode, ResponseCode::NoError);
        assert_eq!(header.qdcount, 1);
        assert_eq!(header.ancount, 0);
    }

    #[test]
    fn test_roundtrip() {
        let original = Header::new_query(0xABCD);
        let bytes = original.to_bytes();
        let parsed = Header::parse(&bytes).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn test_response_header() {
        let query = Header::new_query(0x1234);
        let response = Header::new_response(&query);
        
        assert!(response.qr);
        assert_eq!(response.id, query.id);
        assert!(response.ra);
        assert_eq!(response.rd, query.rd);
    }
}

