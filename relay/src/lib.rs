pub mod auth_proxy;
pub mod config;
pub mod protocol;
pub mod reverse;
pub mod security;
mod services;
pub mod tls;
pub mod ws_server;
pub mod wt_server;

use anyhow::{Context, Result};
use auth_proxy::AuthProxy;
use config::RelayConfig;
use security::SecurityPolicy;
use std::net::SocketAddr;
use std::sync::Arc;
use tls::load_or_generate_tls;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Clone)]
pub struct RelayContext {
    pub policy: SecurityPolicy,
    pub motd: Option<String>,
    pub auth_proxy: Option<Arc<AuthProxy>>,
    pub disable_raw_tcp: bool,
}

async fn resolve_bind_addr(addr: &str, flag: &str) -> Result<SocketAddr> {
    tokio::net::lookup_host(addr)
        .await
        .with_context(|| format!("Failed to resolve {flag} address '{addr}'"))?
        .next()
        .with_context(|| format!("{flag} address '{addr}' resolved to no socket addresses"))
}

pub async fn run_relay(mut cfg: RelayConfig) -> Result<()> {
    cfg.apply_dev_preset();
    anyhow::ensure!(cfg.auth_token.as_deref() != Some(""), "Empty auth token");
    anyhow::ensure!(
        (1..=65535).contains(&cfg.max_streams_per_session),
        "Invalid stream limit"
    );
    anyhow::ensure!(
        cfg.cert.is_some() == cfg.key.is_some(),
        "Both --cert and --key are required"
    );

    let wt_bind = resolve_bind_addr(&cfg.wt_bind, "--wt-bind").await?;
    let ws_bind = resolve_bind_addr(&cfg.ws_bind, "--ws-bind").await?;

    let tls = load_or_generate_tls(
        cfg.cert.as_deref(),
        cfg.key.as_deref(),
        cfg.self_signed,
        &cfg.cert_sans,
    )?;

    info!(
        sha256_base64 = %tls.cert_sha256_base64,
        sha256_hex = %tls.cert_sha256_hex,
        "Loaded relay TLS certificate"
    );

    if cfg.dev {
        warn!(
            "DEV MODE ENABLED: self-signed TLS and --allow-any-origin are active; do not use in production"
        );
        let ws_scheme = if cfg.ws_tls { "wss" } else { "ws" };
        info!(
            wt_url = %format!("https://{wt_bind}/"),
            ws_url = %format!("{ws_scheme}://{ws_bind}/"),
            dev_http_url = ?cfg.dev_http_bind.map(|b| format!("http://{b}/cert-hash")),
            "Dev relay endpoints ready"
        );
    } else if cfg.allow_origins.is_empty() && !cfg.allow_any_origin {
        warn!(
            "No --allow-origin configured and --allow-any-origin is false; browser connections with an Origin header will be rejected (pass --allow-origin or --dev for local development)"
        );
    }

    let ctx = Arc::new(RelayContext {
        policy: SecurityPolicy::from_config(&cfg),
        motd: cfg.motd.clone(),
        auth_proxy: cfg
            .auth_proxy_config
            .as_deref()
            .map(AuthProxy::from_file)
            .transpose()?
            .map(Arc::new),
        disable_raw_tcp: cfg.disable_raw_tcp,
    });
    let managed = if let Some(bind) = cfg.control_bind {
        anyhow::ensure!(
            (bind.ip().is_loopback()
                || ((cfg.stdio || cfg.managed_container) && bind.ip().is_unspecified()))
                && !cfg.allow_loopback
                && !cfg.allow_any_origin
                && cfg.auth_token.is_none()
                && cfg.auth_proxy_config.is_none()
                && !cfg.allow_origins.is_empty()
                && cfg.allow_origins.iter().all(|s| !s.contains('*')),
            "Managed mode requires private control, exact origins and private network blocking"
        );
        let secret = std::env::var("WISP_CONTROL_SECRET").context("Missing control secret")?;
        anyhow::ensure!(secret.len() >= 32, "Short control secret");
        Some((
            TcpListener::bind(bind).await?,
            secret,
            ctx.policy.broker.clone().unwrap(),
        ))
    } else {
        None
    };
    let control_port = managed
        .as_ref()
        .map(|(l, _, _)| l.local_addr().map(|a| a.port()))
        .transpose()?;
    let control = async {
        match managed {
            Some((listener, secret, broker)) => {
                broker
                    .serve(listener, secret, tls.cert_sha256_base64.clone())
                    .await
            }
            None => std::future::pending().await,
        }
    };
    let endpoint = wt_server::bind_endpoint(wt_bind, tls.identity)?;
    let listener = TcpListener::bind(ws_bind)
        .await
        .context("Bind WebSocket server")?;
    let wt_bind = endpoint.local_addr()?;
    let ws_bind = listener.local_addr()?;
    let wt_fut = wt_server::serve(endpoint, Arc::clone(&ctx));
    let ws_tls = if cfg.ws_tls {
        Some(tls.rustls_config)
    } else {
        None
    };
    let ws_fut = ws_server::serve(listener, ws_tls, ctx);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    if cfg.stdio {
        println!(
            "{}",
            serde_json::json!({
                "sha256Base64": tls.cert_sha256_base64,
                "wtPort": wt_bind.port(),
                "wsPort": ws_bind.port(),
                "controlPort":control_port,
            })
        );
        // A dropped parent closes the pipe even on an unclean exit.
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
            let _ = shutdown_tx.send(());
        });
    }

    let dev_fut = async {
        match cfg.dev_http_bind {
            Some(dev_bind) => {
                run_dev_http_server(dev_bind, wt_bind, ws_bind, tls.cert_sha256_base64.clone())
                    .await
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        r = control => r?,
        r = wt_fut => r?,
        r = ws_fut => r?,
        r = dev_fut => r?,
        _ = shutdown_rx, if cfg.stdio => {},
    }
    Ok(())
}

async fn run_dev_http_server(
    bind: SocketAddr,
    wt_bind: SocketAddr,
    ws_bind: SocketAddr,
    sha256_base64: String,
) -> Result<()> {
    let listener = TcpListener::bind(bind).await?;
    info!(%bind, "Dev /cert-hash HTTP server listening");

    let body = serde_json::json!({
        "sha256Base64": sha256_base64,
        "wtPort": wt_bind.port(),
        "wsPort": ws_bind.port(),
    })
    .to_string();
    let ok_resp: Arc<[u8]> = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
    .into();

    loop {
        let (mut sock, _) = listener.accept().await?;
        let ok_resp = Arc::clone(&ok_resp);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n =
                match tokio::time::timeout(std::time::Duration::from_secs(5), sock.read(&mut buf))
                    .await
                {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return,
                };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let is_cert_hash = first_line.starts_with("GET /cert-hash ")
                || first_line.starts_with("GET /cert-hash?");
            let resp: &[u8] = if is_cert_hash {
                &ok_resp
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = sock.write_all(resp).await;
        });
    }
}
