//! Wire protocol, client, and server for the custodian Unix socket.
//!
//! Framing is a 4-byte big-endian length prefix followed by a CBOR body
//! ([`framing`]); messages are the byte-oriented [`Request`]/[`Response`]
//! serde enums.
//! The synchronous [`server`] and the [`candidate_tx_io_pk`] file are always
//! built. The async [`CustodianClient`] sits behind the opt-in `client`
//! feature, so the custodian can link this crate without tokio.
//!
//! Boundary rule: this crate stays a leaf — no custodian, attestation, or
//! crypto-stack dependencies. Key material crosses the wire as raw bytes and
//! callers convert to typed keys on their side; the server takes dispatch as
//! an injected closure rather than knowing the custodian. Linking any part
//! of this crate never drags the enclave stack into a consumer.

pub mod candidate_tx_io_pk;
#[cfg(feature = "client")]
mod client;
mod error;
pub mod framing;
mod messages;
pub mod server;

#[cfg(feature = "client")]
pub use client::{
    CreateRootKeyBootstrapAttemptResult, CustodianClient,
    InstallRootKeyFromVerifiedBootstrapResponseResult,
};
pub use error::IpcError;
pub use seismic_key_types::{BootstrapPublicKey, TxIoPublicKey};
// The pure encode/decode internals stay crate-private; consumers frame
// messages through these I/O functions (or the client/server above them).
// Re-exporting more later is additive, so start minimal — this crate's API
// gets pinned by consumers at the process split.
pub use framing::{MAX_FRAME_BODY_LEN, read_frame_blocking, write_frame_blocking};
#[cfg(feature = "client")]
pub use framing::{read_frame, write_frame};
pub use messages::{
    AdmittedOn, AttemptId, Request, Response, RngIkmBytes, RootKeyBootstrapAttemptBytes,
    SnapshotKeyBytes, TxIoPublicKeyBytes, TxIoSecretKeyBytes, WrappedRootKeyBytes,
};

/// Default path for the custodian IPC socket. seismic-images creates the
/// dedicated tmpfs directory before the key custodian starts.
pub const DEFAULT_CUSTODIAN_SOCKET_PATH: &str = "/run/seismic/custodian/custodian.sock";
