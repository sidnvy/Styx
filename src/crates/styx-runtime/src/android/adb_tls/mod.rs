//! On-device loopback ADB-over-TLS client for Tier 2 (`styx-vdisplay`) self-recovery.
//!
//! Strictly connects to `127.0.0.1:<port>` only, uses BoringSSL-compatible
//! `SPAKE25519` for one-time wireless debugging pairing, and executes a
//! hard-allowlisted `app_process` bootstrap command to restore `styx-vdisplay`
//! after device reboot without requiring a desktop computer.

pub mod bootstrap;
pub mod identity;
pub mod pairing;
pub mod protocol;
pub mod spake25519;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdbTlsError {
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    #[error("crypto operation failed: {0}")]
    Crypto(&'static str),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ADB protocol error: {0}")]
    Protocol(&'static str),
    #[error("pairing failed: {0}")]
    Pairing(&'static str),
    #[error("operation timed out")]
    Timeout,
}
