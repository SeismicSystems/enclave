//! The candidate tx_io_pk file: the public `tx_io_pk@0` of the candidate root
//! key the custodian minted at startup, as the raw bytes of the encapsulation
//! key.
//! The attestation service's founding harvest quotes it, and tdx-init compares
//! it with the manifest's pin at the config POST.
//!
//! A file rather than a socket method, so the candidate never appears in the
//! custodian's API: `GetTxIoPublicKey` only ever answers for a key the
//! manifest pins. The custodian writes the file once, at mint. It is valid
//! until the network manifest exists: after that the candidate may have been
//! discarded, and no reader looks at it. A restart re-mints and rewrites it.

use crate::TxIoPublicKey;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

/// In the custodian's runtime directory, which the image creates
/// `2750 custodian:custodian-ipc`, so readers get the file through the
/// `custodian-ipc` group.
pub const CANDIDATE_TX_IO_PK_PATH: &str = "/run/seismic/custodian/candidate-tx-io-pk";

/// Owner read-write, group read: the key is public, but only the custodian
/// writes it.
const CANDIDATE_TX_IO_PK_FILE_MODE: u32 = 0o640;

/// Why a candidate tx_io_pk file that exists could not be read.
#[derive(Debug, thiserror::Error)]
pub enum CandidateTxIoPkFileError {
    #[error("reading {path}: {source}")]
    Length {
        path: PathBuf,
        source: seismic_key_types::InvalidTxIoPublicKeyLength,
    },
    #[error("reading {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

/// Delete a previous process's candidate tx_io_pk file. The runtime directory
/// outlives a service restart, so without this a failed [`write`] would leave
/// readers with a key no custodian holds.
pub fn remove_stale(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Write the candidate atomically: to a temporary file beside `path`, then
/// renamed over it, so a reader never sees a partial file.
pub fn write(path: &Path, tx_io_pk: &TxIoPublicKey) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    // A tmp file left by a crashed write would fail `create_new`.
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(CANDIDATE_TX_IO_PK_FILE_MODE)
        .open(&tmp)?;
    file.write_all(tx_io_pk)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

/// The candidate's `tx_io_pk@0`, or `None` while the custodian has not
/// written the file.
pub fn read(path: &Path) -> Result<Option<TxIoPublicKey>, CandidateTxIoPkFileError> {
    let io_error = |source| CandidateTxIoPkFileError::Io {
        path: path.to_owned(),
        source,
    };
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(e)),
    };
    // Read one extra byte to detect trailing data without loading an unbounded file.
    let mut bytes = Vec::with_capacity(TxIoPublicKey::LEN + 1);
    file.take((TxIoPublicKey::LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    TxIoPublicKey::try_from(bytes.as_slice())
        .map(Some)
        .map_err(|source| CandidateTxIoPkFileError::Length {
            path: path.to_owned(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn writes_raw_bytes_that_read_back_and_replace_a_previous_candidate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("candidate-tx-io-pk");

        write(&path, &[0x02; TxIoPublicKey::LEN].into()).expect("first write");
        write(&path, &[0x03; TxIoPublicKey::LEN].into()).expect("a restart's re-mint");

        assert_eq!(
            fs::read(&path).expect("read back"),
            [0x03; TxIoPublicKey::LEN]
        );
        assert_eq!(
            read(&path).expect("read"),
            Some([0x03; TxIoPublicKey::LEN].into())
        );
        let mode = fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, CANDIDATE_TX_IO_PK_FILE_MODE);
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn malformed_candidates_are_not_missing_or_truncated_to_fit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate");
        for len in [0, 33, TxIoPublicKey::LEN - 1, TxIoPublicKey::LEN + 1] {
            fs::write(&path, vec![0; len]).unwrap();
            assert!(matches!(
                read(&path),
                Err(CandidateTxIoPkFileError::Length { .. })
            ));
        }
    }

    #[test]
    fn remove_stale_deletes_a_previous_candidate_and_tolerates_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("candidate-tx-io-pk");

        remove_stale(&path).expect("no previous candidate");
        write(&path, &[0x02; TxIoPublicKey::LEN].into()).expect("write");
        remove_stale(&path).expect("remove the previous candidate");
        assert_eq!(read(&path).expect("read"), None);
    }
}
