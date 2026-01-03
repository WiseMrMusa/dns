//! Complete DNS Message implementation
//!
//! A DNS message consists of:
//! - Header (12 bytes)
//! - Question section
//! - Answer section (resource records)
//! - Authority section (resource records)
//! - Additional section (resource records)

use super::header::{Header, HeaderError, HEADER_SIZE};
use super::question::{Name, Question, QuestionError};
use super::record::{RecordError, ResourceRecord};
use super::types::{RecordType, ResponseCode};
use thiserror::Error;

/// Maximum UDP DNS message size
pub const MAX_UDP_SIZE: usize = 512;

/// Maximum DNS message size with EDNS
pub const MAX_EDNS_SIZE: usize = 4096;

#[derive(Error, Debug)]
pub enum MessageError {
    #[error("Header error: {0}")]
    Header(#[from] HeaderError),
    #[error("Question error: {0}")]
    Question(#[from] QuestionError),
    #[error("Record error: {0}")]
    Record(#[from] RecordError),
    #[error("Buffer too small")]
    BufferTooSmall,
    #[error("Message truncated")]
    Truncated,
}

/// Complete DNS Message
#[derive(Debug, Clone)]
pub struct Message {
    /// Message header
    pub header: Header,
    /// Question section
    pub questions: Vec<Question>,
    /// Answer section
    pub answers: Vec<ResourceRecord>,
    /// Authority section (nameserver records)
    pub authorities: Vec<ResourceRecord>,
    /// Additional section
    pub additional: Vec<ResourceRecord>,
}

impl Message {
    /// Create a new query message
    pub fn new_query(id: u16, name: Name, qtype: RecordType) -> Self {
        Message {
            header: Header::new_query(id),
            questions: vec![Question::new(name, qtype)],
            answers: vec![],
            authorities: vec![],
            additional: vec![],
        }
    }

    /// Create a response message from a query
    pub fn new_response(query: &Message) -> Self {
        Message {
            header: Header::new_response(&query.header),
            questions: query.questions.clone(),
            answers: vec![],
            authorities: vec![],
            additional: vec![],
        }
    }

    /// Create an error response
    pub fn new_error_response(query: &Message, rcode: ResponseCode) -> Self {
        let mut response = Self::new_response(query);
        response.header.rcode = rcode;
        response
    }

    /// Parse a DNS message from wire format
    pub fn parse(buf: &[u8]) -> Result<Self, MessageError> {
        if buf.len() < HEADER_SIZE {
            return Err(MessageError::BufferTooSmall);
        }

        let header = Header::parse(buf)?;
        
        let mut pos = HEADER_SIZE;

        // Parse questions
        let mut questions = Vec::with_capacity(header.qdcount as usize);
        for _ in 0..header.qdcount {
            let (question, len) = Question::parse(buf, pos)?;
            questions.push(question);
            pos += len;
        }

        // Parse answers
        let mut answers = Vec::with_capacity(header.ancount as usize);
        for _ in 0..header.ancount {
            let (record, len) = ResourceRecord::parse(buf, pos)?;
            answers.push(record);
            pos += len;
        }

        // Parse authorities
        let mut authorities = Vec::with_capacity(header.nscount as usize);
        for _ in 0..header.nscount {
            let (record, len) = ResourceRecord::parse(buf, pos)?;
            authorities.push(record);
            pos += len;
        }

        // Parse additional
        let mut additional = Vec::with_capacity(header.arcount as usize);
        for _ in 0..header.arcount {
            let (record, len) = ResourceRecord::parse(buf, pos)?;
            additional.push(record);
            pos += len;
        }

        Ok(Message {
            header,
            questions,
            answers,
            authorities,
            additional,
        })
    }

    /// Write the message to wire format
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, MessageError> {
        // Update header counts
        let mut header = self.header.clone();
        header.qdcount = self.questions.len() as u16;
        header.ancount = self.answers.len() as u16;
        header.nscount = self.authorities.len() as u16;
        header.arcount = self.additional.len() as u16;

        let mut pos = header.write(buf)?;

        // Write questions
        for question in &self.questions {
            pos += question.write(&mut buf[pos..])?;
        }

        // Write answers
        for answer in &self.answers {
            pos += answer.write(&mut buf[pos..])?;
        }

        // Write authorities
        for authority in &self.authorities {
            pos += authority.write(&mut buf[pos..])?;
        }

        // Write additional
        for additional in &self.additional {
            pos += additional.write(&mut buf[pos..])?;
        }

        Ok(pos)
    }

    /// Serialize to a new Vec
    pub fn to_bytes(&self) -> Result<Vec<u8>, MessageError> {
        let mut buf = vec![0u8; MAX_EDNS_SIZE];
        let len = self.write(&mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Check if this is a query
    pub fn is_query(&self) -> bool {
        !self.header.qr
    }

    /// Check if this is a response
    pub fn is_response(&self) -> bool {
        self.header.qr
    }

    /// Get the first question (if any)
    pub fn question(&self) -> Option<&Question> {
        self.questions.first()
    }

    /// Add an answer record
    pub fn add_answer(&mut self, record: ResourceRecord) {
        self.answers.push(record);
        self.header.ancount = self.answers.len() as u16;
    }

    /// Add an authority record
    pub fn add_authority(&mut self, record: ResourceRecord) {
        self.authorities.push(record);
        self.header.nscount = self.authorities.len() as u16;
    }

    /// Add an additional record
    pub fn add_additional(&mut self, record: ResourceRecord) {
        self.additional.push(record);
        self.header.arcount = self.additional.len() as u16;
    }

    /// Get all A records from answers
    pub fn get_a_records(&self) -> Vec<std::net::Ipv4Addr> {
        use super::record::RecordData;
        self.answers
            .iter()
            .filter_map(|r| match &r.rdata {
                RecordData::A(addr) => Some(*addr),
                _ => None,
            })
            .collect()
    }

    /// Get all AAAA records from answers
    pub fn get_aaaa_records(&self) -> Vec<std::net::Ipv6Addr> {
        use super::record::RecordData;
        self.answers
            .iter()
            .filter_map(|r| match &r.rdata {
                RecordData::AAAA(addr) => Some(*addr),
                _ => None,
            })
            .collect()
    }

    /// Get NS records from authority section
    pub fn get_ns_records(&self) -> Vec<&Name> {
        use super::record::RecordData;
        self.authorities
            .iter()
            .filter_map(|r| match &r.rdata {
                RecordData::NS(name) => Some(name),
                _ => None,
            })
            .collect()
    }

    /// Get glue records (A/AAAA records for nameservers) from additional section
    pub fn get_glue_records(&self, ns_name: &Name) -> Vec<std::net::IpAddr> {
        use super::record::RecordData;
        use std::net::IpAddr;
        
        self.additional
            .iter()
            .filter(|r| &r.name == ns_name)
            .filter_map(|r| match &r.rdata {
                RecordData::A(addr) => Some(IpAddr::V4(*addr)),
                RecordData::AAAA(addr) => Some(IpAddr::V6(*addr)),
                _ => None,
            })
            .collect()
    }
}

impl std::fmt::Display for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, ";; ->>HEADER<<- opcode: {:?}, status: {}, id: {}",
            self.header.opcode, self.header.rcode, self.header.id)?;
        writeln!(f, ";; flags:{}{}{}{}{} QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}",
            if self.header.qr { " qr" } else { "" },
            if self.header.aa { " aa" } else { "" },
            if self.header.tc { " tc" } else { "" },
            if self.header.rd { " rd" } else { "" },
            if self.header.ra { " ra" } else { "" },
            self.header.qdcount,
            self.header.ancount,
            self.header.nscount,
            self.header.arcount)?;

        if !self.questions.is_empty() {
            writeln!(f, "\n;; QUESTION SECTION:")?;
            for q in &self.questions {
                writeln!(f, ";{}\t\t{}\t{}", q.name, q.qclass, q.qtype)?;
            }
        }

        if !self.answers.is_empty() {
            writeln!(f, "\n;; ANSWER SECTION:")?;
            for r in &self.answers {
                writeln!(f, "{}", r)?;
            }
        }

        if !self.authorities.is_empty() {
            writeln!(f, "\n;; AUTHORITY SECTION:")?;
            for r in &self.authorities {
                writeln!(f, "{}", r)?;
            }
        }

        if !self.additional.is_empty() {
            writeln!(f, "\n;; ADDITIONAL SECTION:")?;
            for r in &self.additional {
                writeln!(f, "{}", r)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use crate::protocol::record::RecordData;

    #[test]
    fn test_query_roundtrip() {
        let query = Message::new_query(
            0x1234,
            Name::from_str("example.com").unwrap(),
            RecordType::A,
        );

        let bytes = query.to_bytes().unwrap();
        let parsed = Message::parse(&bytes).unwrap();

        assert_eq!(parsed.header.id, query.header.id);
        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.questions[0].name.to_string(), "example.com.");
        assert_eq!(parsed.questions[0].qtype, RecordType::A);
    }

    #[test]
    fn test_response_with_answers() {
        let query = Message::new_query(
            0x5678,
            Name::from_str("example.com").unwrap(),
            RecordType::A,
        );

        let mut response = Message::new_response(&query);
        response.add_answer(ResourceRecord {
            name: Name::from_str("example.com").unwrap(),
            rtype: RecordType::A,
            rclass: super::super::types::RecordClass::IN,
            ttl: 300,
            rdata: RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
        });

        let bytes = response.to_bytes().unwrap();
        let parsed = Message::parse(&bytes).unwrap();

        assert!(parsed.is_response());
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.get_a_records(),
            vec![Ipv4Addr::new(93, 184, 216, 34)]
        );
    }
}

