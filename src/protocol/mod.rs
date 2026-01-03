//! DNS Protocol implementation according to RFC 1035

pub mod types;
pub mod header;
pub mod question;
pub mod record;
pub mod message;

pub use types::*;
pub use header::*;
pub use question::*;
pub use record::*;
pub use message::*;

