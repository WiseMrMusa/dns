//! DNS Question section implementation
//!
//! Question format (RFC 1035):
//! ```text
//!                                 1  1  1  1  1  1
//!   0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                                               |
//! /                     QNAME                     /
//! /                                               /
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                     QTYPE                     |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! |                     QCLASS                    |
//! +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
//! ```

use super::types::{RecordClass, RecordType};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum QuestionError {
    #[error("Buffer too small")]
    BufferTooSmall,
    #[error("Invalid domain name: {0}")]
    InvalidName(String),
    #[error("Name parsing error: {0}")]
    NameError(#[from] NameError),
}

#[derive(Error, Debug)]
pub enum NameError {
    #[error("Buffer too small")]
    BufferTooSmall,
    #[error("Label too long (max 63 bytes): {0}")]
    LabelTooLong(usize),
    #[error("Name too long (max 255 bytes): {0}")]
    NameTooLong(usize),
    #[error("Invalid compression pointer")]
    InvalidPointer,
    #[error("Compression loop detected")]
    CompressionLoop,
    #[error("Invalid label")]
    InvalidLabel,
}

/// DNS domain name
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name {
    /// The domain name labels (e.g., ["www", "example", "com"])
    labels: Vec<String>,
}

impl Name {
    /// Create a new Name from a string (e.g., "www.example.com")
    pub fn from_str(s: &str) -> Result<Self, NameError> {
        // Handle empty/root domain
        if s.is_empty() || s == "." {
            return Ok(Name { labels: vec![] });
        }

        // Remove trailing dot if present
        let s = s.strip_suffix('.').unwrap_or(s);

        let labels: Vec<String> = s.split('.').map(|l| l.to_string()).collect();

        // Validate labels
        for label in &labels {
            if label.len() > 63 {
                return Err(NameError::LabelTooLong(label.len()));
            }
            if label.is_empty() {
                return Err(NameError::InvalidLabel);
            }
        }

        // Check total length (including length bytes and null terminator)
        let total_len: usize = labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1;
        if total_len > 255 {
            return Err(NameError::NameTooLong(total_len));
        }

        Ok(Name { labels })
    }

    /// Parse a domain name from the DNS wire format
    /// Returns the name and the number of bytes consumed from the buffer
    pub fn parse(buf: &[u8], start: usize) -> Result<(Self, usize), NameError> {
        let mut labels = Vec::new();
        let mut pos = start;
        let mut bytes_read = 0;
        let mut jumped = false;
        let mut jump_count = 0;
        const MAX_JUMPS: usize = 128; // Prevent infinite loops

        loop {
            if pos >= buf.len() {
                return Err(NameError::BufferTooSmall);
            }

            let len = buf[pos] as usize;

            // Check for compression pointer (top 2 bits set)
            if (len & 0xC0) == 0xC0 {
                if pos + 1 >= buf.len() {
                    return Err(NameError::BufferTooSmall);
                }

                // If this is the first jump, record how many bytes we've read
                if !jumped {
                    bytes_read = pos - start + 2;
                    jumped = true;
                }

                // Calculate pointer offset
                let offset = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
                
                if offset >= start {
                    return Err(NameError::InvalidPointer);
                }

                jump_count += 1;
                if jump_count > MAX_JUMPS {
                    return Err(NameError::CompressionLoop);
                }

                pos = offset;
                continue;
            }

            // End of name
            if len == 0 {
                if !jumped {
                    bytes_read = pos - start + 1;
                }
                break;
            }

            // Regular label
            if len > 63 {
                return Err(NameError::LabelTooLong(len));
            }

            pos += 1;
            if pos + len > buf.len() {
                return Err(NameError::BufferTooSmall);
            }

            let label = String::from_utf8_lossy(&buf[pos..pos + len]).to_string();
            labels.push(label);
            pos += len;
        }

        Ok((Name { labels }, bytes_read))
    }

    /// Write the domain name in DNS wire format
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, NameError> {
        let mut pos = 0;

        for label in &self.labels {
            let len = label.len();
            if len > 63 {
                return Err(NameError::LabelTooLong(len));
            }
            if pos + 1 + len > buf.len() {
                return Err(NameError::BufferTooSmall);
            }

            buf[pos] = len as u8;
            pos += 1;
            buf[pos..pos + len].copy_from_slice(label.as_bytes());
            pos += len;
        }

        // Null terminator
        if pos >= buf.len() {
            return Err(NameError::BufferTooSmall);
        }
        buf[pos] = 0;
        pos += 1;

        Ok(pos)
    }

    /// Get the wire format length of this name
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }

    /// Convert to a string representation
    pub fn to_string(&self) -> String {
        if self.labels.is_empty() {
            ".".to_string()
        } else {
            format!("{}.", self.labels.join("."))
        }
    }

    /// Check if this is the root domain
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Get the labels
    pub fn labels(&self) -> &[String] {
        &self.labels
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

/// DNS Question
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The domain name being queried
    pub name: Name,
    /// The type of record being requested
    pub qtype: RecordType,
    /// The class of the query (usually IN for Internet)
    pub qclass: RecordClass,
}

impl Question {
    /// Create a new question
    pub fn new(name: Name, qtype: RecordType) -> Self {
        Question {
            name,
            qtype,
            qclass: RecordClass::IN,
        }
    }

    /// Parse a question from the DNS wire format
    pub fn parse(buf: &[u8], start: usize) -> Result<(Self, usize), QuestionError> {
        let (name, name_len) = Name::parse(buf, start)?;
        
        let pos = start + name_len;
        if pos + 4 > buf.len() {
            return Err(QuestionError::BufferTooSmall);
        }

        let qtype = RecordType::from_u16(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
        let qclass = RecordClass::from_u16(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));

        Ok((
            Question { name, qtype, qclass },
            name_len + 4,
        ))
    }

    /// Write the question in DNS wire format
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, QuestionError> {
        let name_len = self.name.write(buf).map_err(QuestionError::NameError)?;
        
        if buf.len() < name_len + 4 {
            return Err(QuestionError::BufferTooSmall);
        }

        let pos = name_len;
        buf[pos..pos + 2].copy_from_slice(&self.qtype.to_u16().to_be_bytes());
        buf[pos + 2..pos + 4].copy_from_slice(&self.qclass.to_u16().to_be_bytes());

        Ok(name_len + 4)
    }

    /// Get the wire format length of this question
    pub fn wire_len(&self) -> usize {
        self.name.wire_len() + 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_name_from_str() {
        let name = Name::from_str("www.example.com").unwrap();
        assert_eq!(name.labels, vec!["www", "example", "com"]);
    }

    #[test]
    fn test_name_write_parse() {
        let name = Name::from_str("www.example.com").unwrap();
        let mut buf = vec![0u8; 256];
        let len = name.write(&mut buf).unwrap();
        
        // Expected: 3www7example3com0
        assert_eq!(buf[0], 3);
        assert_eq!(&buf[1..4], b"www");
        assert_eq!(buf[4], 7);
        assert_eq!(&buf[5..12], b"example");
        assert_eq!(buf[12], 3);
        assert_eq!(&buf[13..16], b"com");
        assert_eq!(buf[16], 0);
        assert_eq!(len, 17);

        let (parsed, parsed_len) = Name::parse(&buf, 0).unwrap();
        assert_eq!(parsed, name);
        assert_eq!(parsed_len, len);
    }

    #[test]
    fn test_name_compression() {
        // Simulated buffer with a pointer
        // Position 0: 3www7example3com0
        // Position 17: 3ftp + pointer to position 4 (example.com)
        let mut buf = vec![0u8; 32];
        
        // www.example.com at position 0
        let name1 = Name::from_str("www.example.com").unwrap();
        name1.write(&mut buf).unwrap();
        
        // ftp at position 17, then pointer to position 4
        buf[17] = 3;
        buf[18..21].copy_from_slice(b"ftp");
        buf[21] = 0xC0; // Compression pointer
        buf[22] = 4;    // Points to "example.com"

        let (parsed, len) = Name::parse(&buf, 17).unwrap();
        assert_eq!(parsed.to_string(), "ftp.example.com.");
        assert_eq!(len, 6); // 1 + 3 + 2 (pointer takes 2 bytes)
    }

    #[test]
    fn test_question_roundtrip() {
        let question = Question::new(
            Name::from_str("example.com").unwrap(),
            RecordType::A,
        );

        let mut buf = vec![0u8; 256];
        let len = question.write(&mut buf).unwrap();
        
        let (parsed, parsed_len) = Question::parse(&buf, 0).unwrap();
        assert_eq!(parsed, question);
        assert_eq!(parsed_len, len);
    }
}

