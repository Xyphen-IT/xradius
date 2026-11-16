use thiserror::Error;

/// A datagram could not be parsed as a RADIUS packet.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("datagram of {0} bytes is shorter than the 20-byte header")]
    TooShort(usize),
    #[error("header length {header} is invalid for a datagram of {datagram} bytes")]
    BadLength { header: usize, datagram: usize },
    #[error("attribute at offset {0} has an invalid length")]
    BadAttribute(usize),
}

/// A packet or attribute could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EncodeError {
    #[error("encoded packet would be {0} bytes, the maximum is 4096")]
    PacketTooLarge(usize),
    #[error("value of {name} is {len} bytes, the maximum is 253")]
    ValueTooLong { name: String, len: usize },
    #[error("unknown attribute {0}")]
    UnknownAttribute(String),
    #[error("invalid value for {name}: {reason}")]
    InvalidValue { name: String, reason: String },
    #[error("{0} does not take a tag")]
    TagNotAllowed(String),
    #[error("password is longer than 128 bytes")]
    PasswordTooLong,
    #[error("{0} needs the request authenticator and secret to be encrypted")]
    MissingCryptoContext(String),
}

/// A dictionary file could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DictError {
    #[error("{file}:{line}: {msg}")]
    Parse {
        file: String,
        line: usize,
        msg: String,
    },
    #[error("cannot include {0}")]
    Include(String),
}
