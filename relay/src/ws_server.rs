use crate::RelayContext;
use crate::auth_proxy::{AuthProxy, handle_http_proxy_io};
use crate::protocol::{
    Extension, InfoPayload, close_reason, decode_info, encode_info, encode_ws_packet, ext_id,
    extract_token_from_info, ws_pkt, ws_stream_type,
};
use crate::security::{SecurityPolicy, connect_tcp, connect_udp, extract_http_token};
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, info, warn};

const INITIAL_BUFFER: u32 = 128;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run_ws_server(
    bind: SocketAddr,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    ctx: Arc<RelayContext>,
) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .context("Bind WebSocket server")?;
    serve(listener, tls_config, ctx).await
}

pub(crate) async fn serve(
    listener: TcpListener,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    ctx: Arc<RelayContext>,
) -> Result<()> {
    let local_addr = listener.local_addr()?;
    let tls_acceptor = tls_config.map(TlsAcceptor::from);
    info!(%local_addr, tls = tls_acceptor.is_some(), "WebSocket Wisp fallback relay listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let ctx = Arc::clone(&ctx);
        let acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let res = if let Some(acc) = acceptor {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acc.accept(stream)).await {
                    Ok(Ok(tls_stream)) => handle_ws_conn(tls_stream, peer, ctx).await,
                    Ok(Err(e)) => Err(e.into()),
                    Err(_) => Err(anyhow::anyhow!("WebSocket TLS handshake timed out")),
                }
            } else {
                handle_ws_conn(stream, peer, ctx).await
            };
            if let Err(err) = res {
                debug!(?err, %peer, "WebSocket session ended");
            }
        });
    }
}

async fn finish_writer(out_tx: mpsc::Sender<Vec<u8>>, mut writer_task: JoinHandle<()>) {
    drop(out_tx);
    if tokio::time::timeout(Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
}

async fn handle_ws_conn<S>(stream: S, peer: SocketAddr, ctx: Arc<RelayContext>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let policy = &ctx.policy;
    let motd = ctx.motd.as_deref();
    let auth_proxy = ctx.auth_proxy.as_ref();
    let disable_raw_tcp = ctx.disable_raw_tcp;

    let Some(_permit) = policy.try_acquire_session(peer.ip()) else {
        warn!(%peer, "Rejected WebSocket session: rate limit");
        return Ok(());
    };

    let mut is_v2 = false;
    let mut http_token: Option<String> = None;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(65536 + 5);
    ws_cfg.max_frame_size = Some(65536 + 5);

    #[allow(clippy::result_large_err)]
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        accept_hdr_async_with_config(
            stream,
            |req: &Request, mut resp: Response| {
                let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
                if !policy.check_origin(origin) {
                    warn!(?origin, %peer, "Rejected WebSocket session: disallowed Origin");
                    return Err(tokio_tungstenite::tungstenite::http::Response::builder()
                        .status(403)
                        .body(Some("Forbidden origin".into()))
                        .unwrap());
                }

                let path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/");
                let auth_hdr = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok());
                let token = extract_http_token(path, auth_hdr);
                if token.is_some() {
                    if !policy.verify_token(token.as_deref()) {
                        warn!(%peer, "Rejected WebSocket session: invalid HTTP token");
                        return Err(tokio_tungstenite::tungstenite::http::Response::builder()
                            .status(401)
                            .body(Some("Unauthorized".into()))
                            .unwrap());
                    }
                    http_token = token;
                }

                if let Some(proto) = req.headers().get("sec-websocket-protocol")
                    && let Ok(p) = proto.to_str()
                    && p.split(',').map(str::trim).any(|s| s == "wisp-v2")
                {
                    is_v2 = true;
                    if let Ok(val) = "wisp-v2".parse() {
                        resp.headers_mut().insert("sec-websocket-protocol", val);
                    }
                }
                Ok(resp)
            },
            Some(ws_cfg),
        ),
    )
    .await??;

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);

    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            if !matches!(
                tokio::time::timeout(
                    Duration::from_secs(30),
                    ws_sink.send(Message::Binary(pkt.into()))
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    });

    let mut session_token = http_token.clone();
    let mut incoming = None;
    let mut absolute = false;
    if is_v2 {
        let mut exts = vec![Extension {
            id: ext_id::ABSOLUTE_CREDIT,
            data: Vec::new(),
        }];
        if policy.broker.is_some() {
            exts.push(Extension {
                id: ext_id::REVERSE,
                data: vec![1, 2],
            });
        }
        if !disable_raw_tcp
            && auth_proxy.as_ref().is_none_or(|ap| {
                ap.resolve_principal(session_token.as_deref(), false)
                    .allow_raw_tcp
            })
        {
            exts.push(Extension {
                id: ext_id::UDP,
                data: vec![],
            });
            crate::services::advertise(policy, &mut exts);
        }
        if let Some(ap) = &auth_proxy {
            let p = ap.resolve_principal(session_token.as_deref(), disable_raw_tcp);
            exts.push(Extension {
                id: ext_id::AUTH_PROXY,
                data: ap.advertised_extension_json(&p),
            });
        }
        if let Some(m) = motd {
            exts.push(Extension {
                id: ext_id::MOTD,
                data: m.as_bytes().to_vec(),
            });
        }
        let info_bytes = encode_info(&InfoPayload {
            major: 2,
            minor: 1,
            extensions: exts,
        });
        let _ = out_tx
            .send(encode_ws_packet(ws_pkt::INFO, 0, &info_bytes))
            .await;

        // Wait for client INFO with timeout.
        let info_msg = tokio::time::timeout(HANDSHAKE_TIMEOUT, ws_stream.next()).await;
        let Ok(Some(Ok(Message::Binary(first)))) = info_msg else {
            finish_writer(out_tx, writer_task).await;
            return Ok(());
        };
        if first.len() < 5 || first[..5] != [ws_pkt::INFO, 0, 0, 0, 0] {
            let _ = out_tx
                .send(encode_ws_packet(
                    ws_pkt::CLOSE,
                    0,
                    &[close_reason::INVALID_INFO],
                ))
                .await;
            finish_writer(out_tx, writer_task).await;
            return Ok(());
        }
        let client_info = decode_info(&first[5..])?;
        absolute = client_info
            .extensions
            .iter()
            .any(|e| e.id == ext_id::ABSOLUTE_CREDIT);
        let info_tok = extract_token_from_info(&client_info);
        if let Some(broker) = &policy.broker {
            if let Some(ext) = client_info
                .extensions
                .iter()
                .find(|e| e.id == ext_id::REVERSE)
            {
                incoming = info_tok.as_deref().and_then(|t| {
                    broker.consume(
                        t,
                        crate::reverse::Transport::Ws,
                        crate::reverse::source_version(&ext.data),
                    )
                });
            }
            if incoming.is_none() {
                send_ws_close(&out_tx, 0, close_reason::AUTH_INVALID_PASSWORD).await;
                finish_writer(out_tx, writer_task).await;
                return Ok(());
            }
        } else if policy.requires_auth() && session_token.is_none() {
            let reason = match info_tok {
                None => Some(close_reason::AUTH_REQUIRED),
                Some(ref t) if !policy.verify_token(Some(t.as_str())) => {
                    Some(close_reason::AUTH_INVALID_PASSWORD)
                }
                _ => None,
            };
            if let Some(r) = reason {
                send_ws_close(&out_tx, 0, r).await;
                finish_writer(out_tx, writer_task).await;
                return Ok(());
            }
        }
        if session_token.is_none() {
            session_token = info_tok;
        }
    } else if policy.requires_auth() && session_token.is_none() {
        let _ = out_tx
            .send(encode_ws_packet(
                ws_pkt::CLOSE,
                0,
                &[close_reason::AUTH_REQUIRED],
            ))
            .await;
        finish_writer(out_tx, writer_task).await;
        return Ok(());
    }

    let principal = auth_proxy
        .as_ref()
        .map(|ap| Arc::new(ap.resolve_principal(session_token.as_deref(), disable_raw_tcp)));

    let raw = !disable_raw_tcp && principal.as_ref().is_none_or(|p| p.allow_raw_tcp);
    let mut initial = INITIAL_BUFFER.to_le_bytes().to_vec();
    if !is_v2 && raw {
        // Legacy unkernel clients discover DNS and echo in the v1 greeting.
        let flags = u8::from(!policy.dns_servers.is_empty()) | (u8::from(policy.icmp_echo) << 1);
        if flags != 0 {
            initial.extend_from_slice(&[b'k', b'w', flags]);
        }
    }
    let _ = out_tx
        .send(encode_ws_packet(ws_pkt::CONTINUE, 0, &initial))
        .await;

    struct StreamEntry {
        tx: mpsc::Sender<Vec<u8>>,
        task: AbortHandle,
        udp: bool,
    }
    let mut streams: HashMap<u32, StreamEntry> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut stream_limiter = policy.new_stream_limiter();
    let mut reverse: HashMap<u32, (mpsc::Sender<Vec<u8>>, AbortHandle)> = HashMap::new();
    let mut reverse_tasks = JoinSet::new();
    let mut next_reverse = 0u32;

    loop {
        let msg = tokio::select! {
            result = tasks.join_next_with_id(), if !tasks.is_empty() => {
                if let Some(Ok((task, id))) = result
                    && streams.get(&id).is_some_and(|entry| entry.task.id() == task) {
                    streams.remove(&id);
                }
                continue;
            }
            _ = out_tx.closed() => break,
            item = crate::reverse::next(&mut incoming) => {
                let Some(item)=item else {break;};
                if !stream_limiter.allow() || streams.len()+reverse.len()>=policy.max_streams_per_session {continue;}
                let Some(id)=next_reverse.checked_add(1) else {break;};
                next_reverse=id;
                let (tx,rx)=mpsc::channel(4);
                let out=out_tx.clone();
                let task=reverse_tasks.spawn(async move{
                    if crate::reverse::ws(id,item,rx,out.clone()).await.is_err(){
                        let _=out.send(crate::reverse::reset(id)).await;
                    }
                    id
                });
                reverse.insert(id,(tx,task));
                continue;
            }
            result=reverse_tasks.join_next(),if !reverse_tasks.is_empty()=>{
                if let Some(Ok(id))=result {reverse.remove(&id);}
                continue;
            }
            next_msg = ws_stream.next() => {
                match next_msg {
                    Some(Ok(m)) => m,
                    _ => break,
                }
            }
        };
        let Message::Binary(data) = msg else { continue };
        if data.len() < 5 {
            continue;
        }
        let id = u32::from_le_bytes(data[1..5].try_into().unwrap());
        if id == 0 {
            break;
        }
        let payload = &data[5..];

        match data[0] {
            ext_id::REVERSE => {
                if let Some((tx, _)) = reverse.get(&id)
                    && (payload.len() > 32769 || tx.try_send(payload.to_vec()).is_err())
                {
                    if let Some((_, task)) = reverse.remove(&id) {
                        task.abort();
                    }
                    let _ = out_tx.send(crate::reverse::reset(id)).await;
                }
            }
            ws_pkt::CONNECT => {
                if !(3..=1027).contains(&payload.len()) {
                    send_ws_close(&out_tx, id, close_reason::INVALID_INFO).await;
                    continue;
                }
                if !stream_limiter.allow()
                    || streams.len() + reverse.len() >= policy.max_streams_per_session
                {
                    send_ws_close(&out_tx, id, close_reason::THROTTLED).await;
                    continue;
                }
                let kind = payload[0];
                let port = u16::from_le_bytes([payload[1], payload[2]]);
                let Ok(host) = std::str::from_utf8(&payload[3..]) else {
                    send_ws_close(&out_tx, id, close_reason::INVALID_INFO).await;
                    continue;
                };
                if kind != ws_stream_type::HTTP_PROXY && !raw {
                    send_ws_close(&out_tx, id, close_reason::BLOCKED).await;
                    continue;
                }
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(INITIAL_BUFFER as usize);
                let out = out_tx.clone();
                let policy = policy.clone();
                let host = host.to_string();
                let ap = auth_proxy.cloned();
                let principal = principal.clone();
                let task = tasks.spawn(async move {
                    match kind {
                        ws_stream_type::TCP => {
                            match connect_tcp(&host, port, &policy, CONNECT_TIMEOUT).await {
                                Ok(tcp) => {
                                    let _ = tcp.set_nodelay(true);
                                    bridge_ws_io(tcp, id, rx, out, absolute).await;
                                }
                                Err(reason) => send_ws_close(&out, id, reason).await,
                            }
                        }
                        ws_stream_type::UDP => ws_udp(id, &host, port, policy, rx, out).await,
                        ws_stream_type::HTTP_PROXY => {
                            match AuthProxy::authorize_route(
                                ap.as_ref(),
                                principal.as_deref(),
                                &host,
                            ) {
                                Ok((ap, route)) => {
                                    let (client_io, relay_io) = tokio::io::duplex(64 * 1024);
                                    let _ = tokio::join!(
                                        handle_http_proxy_io(client_io, route, ap, policy),
                                        bridge_ws_io(relay_io, id, rx, out, absolute),
                                    );
                                }
                                Err(reason) => send_ws_close(&out, id, reason).await,
                            }
                        }
                        ws_stream_type::DNS | ws_stream_type::ECHO if port == 0 => {
                            let result = if kind == ws_stream_type::DNS {
                                match tokio::time::timeout(HANDSHAKE_TIMEOUT, rx.recv()).await {
                                    Ok(Some(query)) => {
                                        crate::services::resolve(&policy, &query).await
                                    }
                                    _ => Err(close_reason::CONNECT_TIMEOUT),
                                }
                            } else {
                                crate::services::echo(&policy, &host).await
                            };
                            let reason = match result {
                                Ok(reply) => {
                                    let _ =
                                        out.send(encode_ws_packet(ws_pkt::DATA, id, &reply)).await;
                                    close_reason::VOLUNTARY
                                }
                                Err(reason) => reason,
                            };
                            send_ws_close(&out, id, reason).await;
                        }
                        _ => send_ws_close(&out, id, close_reason::INVALID_INFO).await,
                    }
                    id
                });
                let entry = StreamEntry {
                    tx,
                    task,
                    udp: kind == ws_stream_type::UDP,
                };
                if let Some(old) = streams.insert(id, entry) {
                    old.task.abort();
                }
            }
            ws_pkt::DATA => {
                if let Some(entry) = streams.get(&id)
                    && entry.tx.try_send(payload.to_vec()).is_err()
                    && !entry.udp
                {
                    entry.task.abort();
                    streams.remove(&id);
                    send_ws_close(&out_tx, id, close_reason::THROTTLED).await;
                }
            }
            ws_pkt::CLOSE => {
                if let Some(entry) = streams.remove(&id) {
                    entry.task.abort();
                }
            }
            _ => {}
        }
    }
    drop(reverse_tasks);
    drop(tasks);
    finish_writer(out_tx, writer_task).await;
    Ok(())
}

async fn send_ws_close(out_tx: &mpsc::Sender<Vec<u8>>, stream_id: u32, reason: u8) {
    let _ = out_tx
        .send(encode_ws_packet(ws_pkt::CLOSE, stream_id, &[reason]))
        .await;
}

async fn bridge_ws_io<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    stream_id: u32,
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    absolute: bool,
) {
    let (mut reader, mut writer) = tokio::io::split(io);
    let out_w = out_tx.clone();
    let c2s = async move {
        let mut written = 0u64;
        let step = u64::from(INITIAL_BUFFER / 2);
        while let Some(chunk) = in_rx.recv().await {
            if writer.write_all(&chunk).await.is_err() {
                send_ws_close(&out_w, stream_id, close_reason::NETWORK_ERROR).await;
                break;
            }
            written += 1;
            if written.is_multiple_of(step) {
                // Absolute, exclusive DATA packet limit. For legacy peers issue
                // only the credits we have actually retired since the last update.
                let credit = if absolute {
                    (written + u64::from(INITIAL_BUFFER)).to_le_bytes().to_vec()
                } else {
                    (INITIAL_BUFFER / 2).to_le_bytes().to_vec()
                };
                if out_w
                    .send(encode_ws_packet(ws_pkt::CONTINUE, stream_id, &credit))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    };
    let s2c = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => {
                    send_ws_close(&out_tx, stream_id, close_reason::VOLUNTARY).await;
                    break;
                }
                Ok(n) => {
                    if out_tx
                        .send(encode_ws_packet(ws_pkt::DATA, stream_id, &buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    send_ws_close(&out_tx, stream_id, close_reason::NETWORK_ERROR).await;
                    break;
                }
            }
        }
    };
    // Wisp-WS CLOSE ends both directions, including a blocked writer.
    tokio::select! { _ = c2s => {}, _ = s2c => {} }
}

async fn ws_udp(
    id: u32,
    host: &str,
    port: u16,
    policy: SecurityPolicy,
    mut rx: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Vec<u8>>,
) {
    let sock = match connect_udp(host, port, &policy).await {
        Ok(s) => s,
        Err(reason) => return send_ws_close(&out, id, reason).await,
    };
    let mut buf = vec![0; 65535];
    let reason = loop {
        tokio::select! {
            packet = rx.recv() => {
                let Some(packet) = packet else { return };
                if let Err(err) = sock.send(&packet).await { break crate::services::udp_error(err); }
            }
            result = sock.recv(&mut buf) => {
                match result {
                    Ok(n) => { let _ = out.try_send(encode_ws_packet(ws_pkt::DATA, id, &buf[..n])); }
                    Err(err) => break crate::services::udp_error(err),
                }
            }
        }
    };
    send_ws_close(&out, id, reason).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn absolute_credit_advances_only_after_upstream_writes() {
        let window = INITIAL_BUFFER as usize;
        let step = window / 2;
        // Only half a window can reach the upstream until the test drains it.
        let (io, mut upstream) = tokio::io::duplex(step);
        let (tx, rx) = mpsc::channel(window);
        let (out, mut replies) = mpsc::channel(4);
        for _ in 0..window {
            tx.try_send(vec![42]).unwrap();
        }
        let bridge = tokio::spawn(bridge_ws_io(io, 7, rx, out, true));
        for written in [step, window] {
            let packet = tokio::time::timeout(Duration::from_secs(2), replies.recv())
                .await
                .unwrap()
                .unwrap();
            let limit = (written + window) as u64;
            assert_eq!(
                packet,
                encode_ws_packet(ws_pkt::CONTINUE, 7, &limit.to_le_bytes())
            );
            assert!(replies.try_recv().is_err());
            let mut bytes = vec![0; step];
            upstream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, vec![42; step]);
        }
        drop(tx);
        bridge.await.unwrap();
    }
}
