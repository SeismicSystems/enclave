use crate::error::{Result, TdxInitError};
use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    response::Response,
    routing::post,
};
use seismic_crypto::pq::{Kem, TxKem};
use seismic_custodian_ipc::candidate_tx_io_pk;
use std::path::Path;
use std::sync::Arc;
use tdx_init_config::InitConfig;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::info;

const HTTP_PORT: u16 = 8080;

#[derive(Clone)]
struct AppState {
    config_sender: Arc<tokio::sync::Mutex<Option<oneshot::Sender<InitConfig>>>>,
}

pub(crate) async fn run_initialization_server() -> Result<InitConfig> {
    let (config_tx, config_rx) = oneshot::channel();

    let state = AppState {
        config_sender: Arc::new(tokio::sync::Mutex::new(Some(config_tx))),
    };

    let app = Router::new()
        .route("/", post(handle_config))
        // axum's 2 MiB default is too tight for the config since it embeds
        // the reth genesis: a mainnet-sized alloc is ~1 MiB of JSON, ~1.4 MiB
        // as base64, before the rest of the payload.
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state);

    // This listener is unauthenticated and first-POST-wins. An attacker reaching :8080
    // before the operator can post a malicious config. Make sure to:
    // 1. Only open the port to the operator IP (eg. via firewall ACL).
    // 2. Tear down and redeploy if the POST doesn't return 200 OK
    //    (409 Conflict or connection-refused = someone else won the race).
    //
    // TODO(samlaf): move to a pull-based design to remove the inbound port. Either:
    // 1. Enclave fetches from cloud metadata (eg. UserData in Azure IMDS) - trusts cloud
    // 2. Pull from operator-run service that (whose url/domain would be whitelisted in the TDX image).
    //    This model has the advantage of also being able to have the vault remote attest the TDX
    //    before uploading a config/secret. See https://github.com/flashbots/vault-auth-plugin-attest
    let listener = TcpListener::bind(format!("0.0.0.0:{}", HTTP_PORT)).await?;
    info!("HTTP server listening on port {}", HTTP_PORT);

    tokio::select! {
        config = config_rx => {
            config.map_err(|_| TdxInitError::ServerError(
                "Server closed without receiving config".to_string(),
            ))
        }
        result = axum::serve(listener, app) => {
            result?;
            Err(TdxInitError::ServerError("Server exited unexpectedly".to_string()))
        }
    }
}

async fn handle_config(State(state): State<AppState>, body: String) -> Result<Response> {
    let config: InitConfig = toml::from_str(&body)?;

    // Validate while the operator's POST is still waiting on a response: a
    // bad (or absent) manifest, reth genesis, summit genesis, or peer config
    // must 400 the deploy, not fail at boot when the attestation
    // service/reth/summit try to use them. The checks without node state are
    // tdx-init-config's, the same code deploy tooling ran before POSTing; this
    // node never relies on that, since `:8080` is unauthenticated.
    let network = config.validate()?;
    info!(
        "network artifacts valid: name={} chain_id={} namespace={} network_id={}",
        network.manifest().name,
        network.manifest().eth.chain_id,
        network.manifest().summit.namespace,
        network.network_id(),
    );
    check_founding_tx_io_pk_width(&network.manifest().founding_tx_io_pk)?;
    crate::peers::derive_peer_lists(
        &config.node,
        &config.network.bootnodes,
        crate::peers::holds_pinned_candidate(
            Path::new(candidate_tx_io_pk::CANDIDATE_TX_IO_PK_PATH),
            &network.manifest().founding_tx_io_pk,
        )?,
    )?;

    let mut sender_guard = state.config_sender.lock().await;
    match sender_guard.take() {
        Some(sender) => {
            let _ = sender.send(config);
            Ok((
                StatusCode::OK,
                "Configuration received and stored successfully".to_string(),
            )
                .into_response())
        }
        None => Ok((
            StatusCode::CONFLICT,
            "Configuration already received from another caller".to_string(),
        )
            .into_response()),
    }
}

/// The manifest schema keeps `founding_tx_io_pk` opaque, so a pin of the
/// wrong width parses: a pre-KEM 33-byte secp256k1 key, or a truncated value.
/// No candidate can equal such a pin, so every founder would discard its
/// candidate and wait for a root key that nobody holds. Fail the POST instead,
/// while the operator can still fix the manifest.
fn check_founding_tx_io_pk_width(pin: &[u8]) -> Result<()> {
    if pin.len() != TxKem::ENCAPSULATION_KEY_LEN {
        return Err(TdxInitError::FoundingTxIoPkWidth {
            found: pin.len(),
            expected: TxKem::ENCAPSULATION_KEY_LEN,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_founding_tx_io_pk_of_the_wrong_width_is_a_400() {
        assert!(check_founding_tx_io_pk_width(&[0xab; TxKem::ENCAPSULATION_KEY_LEN]).is_ok());

        // A pre-KEM compressed secp256k1 point, and off-by-one widths.
        for len in [
            33,
            TxKem::ENCAPSULATION_KEY_LEN - 1,
            TxKem::ENCAPSULATION_KEY_LEN + 1,
        ] {
            let err = check_founding_tx_io_pk_width(&vec![0x03; len]).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("founding_tx_io_pk is {len} bytes")),
                "{err}"
            );
            assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn a_bootnode_with_shell_syntax_is_a_400_and_consumes_nothing() {
        let (config_tx, _config_rx) = oneshot::channel();
        let state = AppState {
            config_sender: Arc::new(tokio::sync::Mutex::new(Some(config_tx))),
        };
        let body = r#"
[network]
manifest_base64 = "eyJ9"
reth_genesis_base64 = "eyJjb25maWciOnt9fQ=="
summit_genesis_base64 = "bmFtZXNwYWNlID0gIl9TVU1NSVQiCg=="
bootnodes = ["enode://{id}@x;reboot:30303"]

[node]
external_ip = "203.0.113.7"
"#
        .replace("{id}", &"a".repeat(128));
        let err = handle_config(State(state.clone()), body).await.unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
        assert!(state.config_sender.lock().await.is_some());
    }
}
