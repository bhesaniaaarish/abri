// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Error type and exit codes of the command-line tool.
//!
//! Exit codes: 0 success, 1 usage, 2 cryptographic failure (open or verify failed), 3 I/O.
//! Messages never contain secret material and never include a stack trace.

use std::fmt;

/// Exit code for a usage error.
pub const EXIT_USAGE: u8 = 1;
/// Exit code for a cryptographic failure.
pub const EXIT_CRYPTO: u8 = 2;
/// Exit code for an input or output error.
pub const EXIT_IO: u8 = 3;

/// Failure of a command.
#[derive(Debug)]
pub enum CliError {
    /// Wrong arguments, or a request that the policy refuses before any cryptography runs.
    Usage(String),
    /// A cryptographic operation or an integrity check failed.
    Crypto(String),
    /// A file or stream could not be read or written.
    Io(String),
}

impl CliError {
    /// Returns the process exit code.
    pub fn code(&self) -> u8 {
        match self {
            CliError::Usage(_) => EXIT_USAGE,
            CliError::Crypto(_) => EXIT_CRYPTO,
            CliError::Io(_) => EXIT_IO,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(m) | CliError::Crypto(m) | CliError::Io(m) => f.write_str(m),
        }
    }
}

/// Result of a command.
pub type CliResult<T = ()> = Result<T, CliError>;

/// Builds a usage error.
pub fn usage(msg: impl Into<String>) -> CliError {
    CliError::Usage(msg.into())
}

/// Classifies a facade error raised while opening, verifying or re-wrapping: an input or output
/// error stays one, a bad argument is a usage error, everything else is a cryptographic failure.
pub fn from_open(what: &str, e: abri::Error) -> CliError {
    match e {
        abri::Error::Io(_) => CliError::Io(format!("{what}: {e}")),
        abri::Error::InvalidArgument(_) => CliError::Usage(format!("{what}: {e}")),
        _ => CliError::Crypto(format!("{what}: {e}")),
    }
}

/// Classifies a facade error raised while sealing: a policy refusal (unknown intent, missing
/// secret strand, expired bundle, missing key) is a usage error, since the caller can fix it.
pub fn from_seal(what: &str, e: abri::Error) -> CliError {
    match e {
        abri::Error::Io(_) => CliError::Io(format!("{what}: {e}")),
        abri::Error::Policy(_)
        | abri::Error::InvalidArgument(_)
        | abri::Error::NoRecipient
        | abri::Error::MissingKey(_)
        | abri::Error::NoSecret
        | abri::Error::Anchor(_)
        | abri::Error::OperationalRefused
        | abri::Error::BundleExpired => CliError::Usage(format!("{what}: {e}")),
        _ => CliError::Crypto(format!("{what}: {e}")),
    }
}

/// Classifies an error of a lower crate as a cryptographic failure.
pub fn crypto(what: &str, e: impl fmt::Display) -> CliError {
    CliError::Crypto(format!("{what}: {e}"))
}
