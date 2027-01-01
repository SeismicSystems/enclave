//! Dispatch for the custodian Unix socket: the shim between the wire
//! protocol and the host's [`CustodianState`].
//!
//! The transport — bind semantics, peer credentials, ACL-before-dispatch,
//! the frame loop — lives in `seismic_custodian_ipc::server`; this module is
//! only the part that must live next to the key: mapping authorized requests
//! onto the custodian state, including the bootstrap transitions through
//! which a joining node acquires its root key.

use crate::state::{CreateAttemptOutcome, CustodianState, InstallOutcome, WrapGate};
use seismic_custodian::{Custodian, VerifiedPeerAuthorization};
use seismic_custodian_ipc::{
    Request, Response, RngIkmBytes, RootKeyBootstrapAttemptBytes, SnapshotKeyBytes,
    TxIoPublicKeyBytes, TxIoSecretKeyBytes, WrappedRootKeyBytes,
};
use tracing::{error, info, warn};

// Keep backend errors in the service. Never send key material or diagnostics over IPC.
fn derive(
    state: &CustodianState,
    f: impl FnOnce(&Custodian) -> anyhow::Result<Response>,
) -> Response {
    match state.with_custodian(f) {
        None => Response::RootKeyAbsent,
        Some(Ok(response)) => response,
        Some(Err(error)) => {
            error!(?error, "purpose key derivation failed");
            Response::Error {
                message: "purpose key derivation failed".into(),
            }
        }
    }
}

/// Map one ACL-authorized socket request onto the custodian state.
///
/// One outcome is process-fatal: an installed root key whose LUKS keyfile
/// can't be written exits the host (see the install arm).
pub fn dispatch(state: &CustodianState, request: Request) -> Response {
    match request {
        Request::Ping => Response::Pong,
        Request::GetTxIoSecretKey { epoch } => derive(state, |c| {
            Ok(Response::TxIoSecretKey(TxIoSecretKeyBytes {
                sk: *c.get_tx_io_sk(epoch)?.as_bytes(),
            }))
        }),
        Request::GetTxIoPublicKey { epoch } => derive(state, |c| {
            Ok(Response::TxIoPublicKey(TxIoPublicKeyBytes {
                pk: c.get_tx_io_pk(epoch)?,
            }))
        }),
        Request::GetRngIkm { epoch } => derive(state, |c| {
            Ok(Response::RngIkm(RngIkmBytes {
                ikm: *c.get_rng_ikm(epoch)?.as_bytes(),
            }))
        }),
        Request::GetSnapshotKey { epoch } => derive(state, |c| {
            Ok(Response::SnapshotKey(SnapshotKeyBytes {
                key: c.get_snapshot_key(epoch)?.into(),
            }))
        }),
        Request::CreateRootKeyBootstrapAttempt => match state.create_bootstrap_attempt() {
            CreateAttemptOutcome::Created {
                attempt_id,
                encapsulation_key,
            } => {
                info!("retained a fresh root-key bootstrap attempt");
                Response::RootKeyBootstrapAttemptCreated(RootKeyBootstrapAttemptBytes {
                    attempt_id,
                    encapsulation_key,
                })
            }
            CreateAttemptOutcome::RootKeyAlreadyPresent => Response::RootKeyAlreadyPresent,
            CreateAttemptOutcome::KeyGenerationFailed(error) => {
                error!(?error, "bootstrap key generation failed");
                Response::Error {
                    message: "bootstrap key generation failed".into(),
                }
            }
            CreateAttemptOutcome::ManifestUnreadable(error) => {
                warn!(
                    ?error,
                    "cannot resolve the candidate root key: manifest unreadable"
                );
                Response::Error {
                    message: "network manifest unreadable".to_string(),
                }
            }
            CreateAttemptOutcome::LuksKeyfileWriteFailed(error) => {
                // Not fatal, unlike the install arm: this process holds the
                // only copy of the pinned key, and a restart would mint an
                // unpinned one. The next call retries the write.
                error!(?error, "LUKS keyfile write failed for the pinned candidate");
                Response::Error {
                    message: "LUKS keyfile write failed".to_string(),
                }
            }
        },
        Request::WrapRootKey {
            root_key_request_binding,
            encapsulation_key,
            admitted_on,
        } => match state.with_custodian_for_wrap(admitted_on, |custodian| {
            wrap_root_key(custodian, root_key_request_binding, &encapsulation_key)
        }) {
            WrapGate::RootKeyAbsent => Response::RootKeyAbsent,
            WrapGate::FoundingPolicyRetired => {
                warn!("refused a founding-policy wrap: the founding policy is retired");
                Response::FoundingPolicyRetired
            }
            WrapGate::Allowed(Ok(wrapped)) => Response::WrappedRootKey(wrapped),
            WrapGate::Allowed(Err(error)) => {
                // Detailed failures stay local to the key-holding process.
                // The wire response is stable and cannot accidentally include
                // key bytes from a future lower-level error implementation.
                warn!(?error, "custodian root-key wrap failed");
                Response::Error {
                    message: "root-key wrap failed".to_string(),
                }
            }
        },
        Request::RetireFoundingPolicy => match state.retire_founding_policy() {
            Some(()) => Response::FoundingPolicyRetired,
            None => Response::RootKeyAbsent,
        },
        Request::InstallRootKeyFromVerifiedBootstrapResponse {
            attempt_id,
            root_key_request_binding,
            kem_ciphertext,
            wrapped_root_key,
        } => match state.install_root_key(
            attempt_id,
            root_key_request_binding,
            &kem_ciphertext,
            &wrapped_root_key,
        ) {
            InstallOutcome::Installed => {
                info!("root key installed; LUKS keyfile written");
                Response::RootKeyInstalled
            }
            InstallOutcome::LuksKeyfileWriteFailed(error) => {
                // Without the LUKS handoff the node can't mount /persistent,
                // so this boot cannot proceed: exit and let the supervisor
                // restart us into a clean re-bootstrap (root_key is RAM-only,
                // so nothing is lost). Skipping the reply is deliberate — the
                // dropped connection tells the caller the exchange died.
                error!(?error, "LUKS keyfile write failed after root-key recovery");
                std::process::exit(1);
            }
            InstallOutcome::RootKeyAlreadyPresent => Response::RootKeyAlreadyPresent,
            InstallOutcome::NotPinned => {
                warn!(
                    "root-key install refused: the fetched key does not derive the \
                     manifest's pinned tx_io_pk@0"
                );
                Response::Error {
                    message: "root key does not match the manifest's founding_tx_io_pk".to_string(),
                }
            }
            InstallOutcome::UnknownAttempt => {
                warn!("root-key install refused: no matching bootstrap attempt");
                Response::Error {
                    message: "no matching bootstrap attempt".to_string(),
                }
            }
            InstallOutcome::InstallFailed(error) => {
                warn!(?error, "custodian root-key install failed");
                Response::Error {
                    message: "root-key install failed".to_string(),
                }
            }
        },
    }
}

fn wrap_root_key(
    custodian: &Custodian,
    root_key_request_binding: [u8; 32],
    encapsulation_key: &seismic_custodian_ipc::BootstrapPublicKey,
) -> anyhow::Result<WrappedRootKeyBytes> {
    let auth = VerifiedPeerAuthorization {
        root_key_request_binding,
    };
    let wrapped = custodian.wrap_root_key_for_peer(&auth, encapsulation_key)?;
    Ok(WrappedRootKeyBytes {
        kem_ciphertext: wrapped.kem_ciphertext,
        wrapped: wrapped.wrapped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use seismic_custodian_ipc::{AdmittedOn, AttemptId};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    const ROOT_KEY: [u8; 32] = [7u8; 32];
    const BINDING: [u8; 32] = [0x33; 32];

    fn tmp_luks() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("luks-keys");
        (dir, path)
    }

    fn with_root_key(luks_keyfile: &Path) -> CustodianState {
        CustodianState::new_with_root_key(Custodian::new(ROOT_KEY), luks_keyfile.to_path_buf())
            .expect("write LUKS keyfile")
    }

    fn awaiting(luks_keyfile: &Path) -> CustodianState {
        let founding_tx_io_pk = Custodian::new(ROOT_KEY).get_tx_io_pk(0).unwrap();
        CustodianState::new_awaiting_root_key(founding_tx_io_pk, luks_keyfile.to_path_buf())
    }

    #[test]
    fn purpose_keys_match_direct_derivation() {
        let (_dir, luks) = tmp_luks();
        let state = with_root_key(&luks);
        let custodian = Custodian::new(ROOT_KEY);

        let Response::TxIoSecretKey(tx_io) =
            dispatch(&state, Request::GetTxIoSecretKey { epoch: 0 })
        else {
            panic!("expected tx-io secret key");
        };
        assert_eq!(tx_io.sk, *custodian.get_tx_io_sk(0).unwrap().as_bytes());

        let Response::TxIoPublicKey(tx_io_public) =
            dispatch(&state, Request::GetTxIoPublicKey { epoch: 0 })
        else {
            panic!("expected tx-io public key");
        };
        assert_eq!(tx_io_public.pk, custodian.get_tx_io_pk(0).unwrap());

        let Response::RngIkm(rng) = dispatch(&state, Request::GetRngIkm { epoch: 0 }) else {
            panic!("expected rng ikm");
        };
        assert_eq!(&rng.ikm, custodian.get_rng_ikm(0).unwrap().as_bytes());

        let Response::SnapshotKey(snapshot) =
            dispatch(&state, Request::GetSnapshotKey { epoch: 0 })
        else {
            panic!("expected snapshot key");
        };
        let expected: [u8; 32] = custodian.get_snapshot_key(0).unwrap().into();
        assert_eq!(snapshot.key, expected);
    }

    #[test]
    fn awaiting_root_key_answers_root_key_absent() {
        let (_dir, luks) = tmp_luks();
        let state = awaiting(&luks);
        for request in [
            Request::GetTxIoSecretKey { epoch: 0 },
            Request::GetTxIoPublicKey { epoch: 0 },
            Request::GetRngIkm { epoch: 0 },
            Request::GetSnapshotKey { epoch: 0 },
            Request::WrapRootKey {
                root_key_request_binding: BINDING,
                encapsulation_key: [0; seismic_custodian_ipc::BootstrapPublicKey::LEN].into(),
                admitted_on: AdmittedOn::LivePolicy,
            },
            Request::RetireFoundingPolicy,
        ] {
            let method = request.method();
            assert!(
                matches!(dispatch(&state, request), Response::RootKeyAbsent),
                "{method} must answer RootKeyAbsent while awaiting"
            );
        }
    }

    // The full N=2 root-key distribution through dispatch alone: a "genesis"
    // host wraps for a joining host's retained attempt, the joiner installs,
    // then derives the same keys and has written its LUKS keyfile.
    #[test]
    fn bootstrap_over_dispatch_installs_and_writes_luks_keyfile() {
        let (_genesis_dir, genesis_luks) = tmp_luks();
        let (_joiner_dir, joiner_luks) = tmp_luks();
        let genesis = with_root_key(&genesis_luks);
        let joiner = awaiting(&joiner_luks);

        let Response::RootKeyBootstrapAttemptCreated(attempt) =
            dispatch(&joiner, Request::CreateRootKeyBootstrapAttempt)
        else {
            panic!("expected a created attempt");
        };
        let Response::WrappedRootKey(wrapped) = dispatch(
            &genesis,
            Request::WrapRootKey {
                root_key_request_binding: BINDING,
                encapsulation_key: attempt.encapsulation_key,
                admitted_on: AdmittedOn::FoundingPolicy,
            },
        ) else {
            panic!("expected a wrapped root key");
        };
        let installed = dispatch(
            &joiner,
            Request::InstallRootKeyFromVerifiedBootstrapResponse {
                attempt_id: attempt.attempt_id,
                root_key_request_binding: BINDING,
                kem_ciphertext: wrapped.kem_ciphertext,
                wrapped_root_key: wrapped.wrapped,
            },
        );
        assert!(matches!(installed, Response::RootKeyInstalled));

        // The joiner now derives the genesis keys...
        let Response::TxIoSecretKey(joiner_keys) =
            dispatch(&joiner, Request::GetTxIoSecretKey { epoch: 0 })
        else {
            panic!("expected tx-io secret key");
        };
        assert_eq!(
            joiner_keys.sk,
            *Custodian::new(ROOT_KEY).get_tx_io_sk(0).unwrap().as_bytes()
        );

        // ...and wrote the LUKS keyfile on install: 64 bytes, mode 0400.
        let metadata = std::fs::metadata(&joiner_luks).expect("keyfile written");
        assert_eq!(metadata.len(), 64);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o400);

        // Restart probe: a fresh create now reports the key present.
        assert!(matches!(
            dispatch(&joiner, Request::CreateRootKeyBootstrapAttempt),
            Response::RootKeyAlreadyPresent
        ));
    }

    #[test]
    fn install_failures_return_stable_sanitized_errors() {
        let (_dir, luks) = tmp_luks();
        let joiner = awaiting(&luks);

        let Response::Error { message } = dispatch(
            &joiner,
            Request::InstallRootKeyFromVerifiedBootstrapResponse {
                attempt_id: AttemptId([1; 32]),
                root_key_request_binding: BINDING,
                kem_ciphertext: vec![3; 33],
                wrapped_root_key: vec![4; 60],
            },
        ) else {
            panic!("expected a sanitized error");
        };
        assert_eq!(message, "no matching bootstrap attempt");

        // A legacy-width KEM ciphertext on a live attempt: sanitized failure, no
        // KEM/AEAD detail on the wire.
        let Response::RootKeyBootstrapAttemptCreated(attempt) =
            dispatch(&joiner, Request::CreateRootKeyBootstrapAttempt)
        else {
            panic!("expected a created attempt");
        };
        let Response::Error { message } = dispatch(
            &joiner,
            Request::InstallRootKeyFromVerifiedBootstrapResponse {
                attempt_id: attempt.attempt_id,
                root_key_request_binding: BINDING,
                kem_ciphertext: vec![0; 33],
                wrapped_root_key: vec![0; 60],
            },
        ) else {
            panic!("expected a sanitized error");
        };
        assert_eq!(message, "root-key install failed");
    }

    #[test]
    fn wrap_root_key_rejects_noncanonical_public_key() {
        let (_dir, luks) = tmp_luks();
        let state = with_root_key(&luks);
        let response = dispatch(
            &state,
            Request::WrapRootKey {
                root_key_request_binding: [0u8; 32],
                encapsulation_key: [0xff; seismic_custodian_ipc::BootstrapPublicKey::LEN].into(),
                admitted_on: AdmittedOn::LivePolicy,
            },
        );
        let Response::Error { message } = response else {
            panic!("expected sanitized custodian error");
        };
        assert_eq!(message, "root-key wrap failed");
    }

    /// Coverage over real `UnixListener`s: two served custodians — one
    /// genesis, one joining — complete the root-key distribution through the
    /// crate server + async client, exactly the calls the attestation service
    /// will make (attestation itself deliberately absent: evidence never
    /// reaches the custodian). Needs an environment permitting `AF_UNIX`
    /// bind; in a sandbox that forbids it, skip with `-- --skip real_socket`.
    mod real_socket {
        use super::*;
        use crate::state::CustodianState;
        use seismic_custodian_ipc::server::{MethodAcl, bind, serve};
        use seismic_custodian_ipc::{
            CreateRootKeyBootstrapAttemptResult, CustodianClient,
            InstallRootKeyFromVerifiedBootstrapResponseResult, IpcError,
        };

        fn spawn_host(state: CustodianState, dir: &tempfile::TempDir) -> PathBuf {
            let socket = dir.path().join("custodian.sock");
            let listener = bind(&socket).expect("bind");
            std::thread::spawn(move || {
                serve(listener, MethodAcl::own_uid_only(), move |request| {
                    dispatch(&state, request)
                })
            });
            socket
        }

        #[tokio::test]
        async fn full_bootstrap_between_two_custodians() {
            let genesis_dir = tempfile::tempdir().expect("tempdir");
            let joiner_dir = tempfile::tempdir().expect("tempdir");
            let genesis_socket = spawn_host(
                with_root_key(&genesis_dir.path().join("luks-keys")),
                &genesis_dir,
            );
            let joiner_socket =
                spawn_host(awaiting(&joiner_dir.path().join("luks-keys")), &joiner_dir);

            let mut genesis = CustodianClient::connect(&genesis_socket)
                .await
                .expect("connect");
            let mut joiner = CustodianClient::connect(&joiner_socket)
                .await
                .expect("connect");

            // Before bootstrap, the joiner serves no keys.
            let error = joiner
                .get_tx_io_secret_key(0)
                .await
                .expect_err("no key yet");
            assert!(matches!(error, IpcError::RootKeyAbsent));

            let CreateRootKeyBootstrapAttemptResult::Created(attempt) = joiner
                .create_root_key_bootstrap_attempt()
                .await
                .expect("create attempt")
            else {
                panic!("joiner must not already hold a root key");
            };

            // The attestation service's role in between — verifying evidence
            // and computing the transcript binding — is opaque to both
            // custodians; any 32 bytes stand in for the binding here.
            let wrapped = genesis
                .wrap_root_key(
                    BINDING,
                    attempt.encapsulation_key.clone(),
                    AdmittedOn::FoundingPolicy,
                )
                .await
                .expect("wrap root key");

            let installed = joiner
                .install_root_key_from_verified_bootstrap_response(
                    attempt.attempt_id,
                    BINDING,
                    wrapped.kem_ciphertext,
                    wrapped.wrapped,
                )
                .await
                .expect("install root key");
            assert_eq!(
                installed,
                InstallRootKeyFromVerifiedBootstrapResponseResult::Installed
            );

            // Both custodians now serve identical purpose keys.
            let genesis_keys = genesis.get_tx_io_secret_key(0).await.expect("genesis keys");
            let joiner_keys = joiner.get_tx_io_secret_key(0).await.expect("joiner keys");
            assert_eq!(genesis_keys.sk, joiner_keys.sk);

            // The joiner wrote its LUKS keyfile on install.
            let metadata =
                std::fs::metadata(joiner_dir.path().join("luks-keys")).expect("keyfile written");
            assert_eq!(metadata.len(), 64);

            // Restarted-service probe: create against a custodian holding the
            // key reports it present instead of erroring.
            let probe = joiner
                .create_root_key_bootstrap_attempt()
                .await
                .expect("probe");
            assert!(matches!(
                probe,
                CreateRootKeyBootstrapAttemptResult::RootKeyAlreadyPresent
            ));

            // The joiner holds an installed key, so it never honors the founding policy.
            let error = joiner
                .wrap_root_key(
                    BINDING,
                    attempt.encapsulation_key,
                    AdmittedOn::FoundingPolicy,
                )
                .await
                .expect_err("an installed key must refuse a founding-policy wrap");
            assert!(matches!(error, IpcError::FoundingPolicyRetired));
        }

        /// The attestation service holds no admission state, so its restart is
        /// a fresh connection from a caller that remembers nothing. The founding
        /// policy one connection retired stays retired for the next.
        #[tokio::test]
        async fn the_founding_policy_stays_retired_across_callers() {
            let dir = tempfile::tempdir().expect("tempdir");
            let socket = spawn_host(with_root_key(&dir.path().join("luks-keys")), &dir);
            let encapsulation_key = seismic_custodian::generate_bootstrap_keypair().unwrap().1;

            let mut before = CustodianClient::connect(&socket).await.expect("connect");
            before
                .wrap_root_key(
                    BINDING,
                    encapsulation_key.clone(),
                    AdmittedOn::FoundingPolicy,
                )
                .await
                .expect("the minting custodian honors the founding policy until retired");
            before
                .retire_founding_policy()
                .await
                .expect("retire the founding policy");
            drop(before);

            let mut after = CustodianClient::connect(&socket).await.expect("connect");
            let error = after
                .wrap_root_key(
                    BINDING,
                    encapsulation_key.clone(),
                    AdmittedOn::FoundingPolicy,
                )
                .await
                .expect_err("a retired founding policy must stay retired for a new caller");
            assert!(matches!(error, IpcError::FoundingPolicyRetired));
            after
                .wrap_root_key(BINDING, encapsulation_key, AdmittedOn::LivePolicy)
                .await
                .expect("live-policy wraps are unaffected");
            after
                .retire_founding_policy()
                .await
                .expect("retiring again is idempotent");
        }
    }
}
