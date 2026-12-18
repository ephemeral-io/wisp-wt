use crate::RelayContext;
use crate::auth_proxy::{AuthProxy, SessionPrincipal, handle_http_proxy_io};
use crate::protocol::{
    Extension, InfoPayload, close_reason, control_msg, decode_info, decode_varint,
    encode_control_frame, encode_info, encode_varint, ext_id, extract_token_from_info, stream_kind,
};
use crate::security::{SecurityPolicy, connect_tcp, connect_udp, extract_http_token};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, info, warn};
use wtransport::endpoint::IncomingSession;
use wtransport::{Connection, Endpoint, RecvStream, SendStream, ServerConfig};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run_wt_server(
    bind: SocketAddr,
    identity: wtransport::Identity,
    ctx: Arc<RelayContext>,
) -> Result<()> {
    serve(bind_endpoint(bind, identity)?, ctx).await
}

pub(crate) fn bind_endpoint(
    bind: SocketAddr,
    identity: wtransport::Identity,
) -> Result<Endpoint<wtransport::endpoint::endpoint_side::Server>> {
    let config = ServerConfig::builder()
        .with_bind_address(bind)
        .with_identity(identity)
        .keep_alive_interval(Some(Duration::from_secs(5)))
        .build();

    Endpoint::server(config).context("Start WebTransport server")
}

pub(crate) async fn serve(
    server: Endpoint<wtransport::endpoint::endpoint_side::Server>,
    ctx: Arc<RelayContext>,
) -> Result<()> {
    let local_addr = server.local_addr()?;
    info!(%local_addr, "WebTransport (HTTP/3) relay listening");

    loop {
        let incoming = server.accept().await;
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(err) = handle_incoming(incoming, ctx).await {
                debug!(?err, "WebTransport session ended");
            }
        });
    }
}

async fn handle_incoming(incoming: IncomingSession, ctx: Arc<RelayContext>) -> Result<()> {
    let policy = &ctx.policy;
    let motd = ctx.motd.as_deref();
    let auth_proxy = ctx.auth_proxy.as_ref();
    let disable_raw_tcp = ctx.disable_raw_tcp;
    let req = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming.into_future()).await??;
    let remote_ip = req.remote_address().ip();
    let origin = req.origin().map(str::to_string);

    if !policy.check_origin(origin.as_deref()) {
        warn!(?origin, %remote_ip, "Rejected WebTransport session: disallowed Origin");
        req.forbidden().await;
        return Ok(());
    }

    let Some(_permit) = policy.try_acquire_session(remote_ip) else {
        warn!(%remote_ip, "Rejected WebTransport session: rate limit");
        req.forbidden().await;
        return Ok(());
    };

    let http_token = extract_http_token(
        req.path(),
        req.headers().get("authorization").map(|s| s.as_str()),
    );

    if http_token.is_some() && !policy.verify_token(http_token.as_deref()) {
        warn!(%remote_ip, "Rejected WebTransport session: invalid HTTP token");
        req.forbidden().await;
        return Ok(());
    }

    let conn = req.accept().await?;
    run_wt_session(
        conn,
        policy.clone(),
        motd.map(str::to_string),
        http_token,
        auth_proxy.cloned(),
        disable_raw_tcp,
    )
    .await
}

struct UdpFlow {
    tx: mpsc::Sender<Vec<u8>>,
    task: AbortHandle,
}

async fn run_wt_session(
    conn: Connection,
    policy: SecurityPolicy,
    motd: Option<String>,
    http_token: Option<String>,
    auth_proxy: Option<Arc<AuthProxy>>,
    disable_raw_tcp: bool,
) -> Result<()> {
    // 1. Accept Control Stream (first bi-stream with kind == 0x00) with handshake timeout.
    let (mut ctrl_send, mut ctrl_recv) = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.accept_bi())
        .await
        .context("WebTransport control stream accept timed out")??;
    let mut kind_buf = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, ctrl_recv.read_exact(&mut kind_buf))
        .await
        .context("WebTransport control stream kind read timed out")??;
    if kind_buf[0] != stream_kind::CONTROL {
        bail!(
            "First WebTransport stream must be control (0x00), got 0x{:02x}",
            kind_buf[0]
        );
    }

    // 2. Read CLIENT_INFO frame.
    let (msg_type, payload) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, read_control_frame(&mut ctrl_recv))
            .await
            .context("WebTransport CLIENT_INFO read timed out")??;
    if msg_type != control_msg::INFO {
        bail!("Expected INFO (0x05) on control stream, got 0x{msg_type:02x}");
    }
    let client_info = decode_info(&payload)?;

    let info_token = extract_token_from_info(&client_info);
    let reverse = client_info
        .extensions
        .iter()
        .find(|e| e.id == ext_id::REVERSE);
    let mut incoming = None;
    if let Some(broker) = &policy.broker {
        if let Some(ext) = reverse {
            incoming = info_token.as_deref().and_then(|t| {
                broker.consume(
                    t,
                    crate::reverse::Transport::Wt,
                    crate::reverse::source_version(&ext.data),
                )
            });
        }
        if incoming.is_none() {
            ctrl_send
                .write_all(&encode_control_frame(
                    control_msg::CLOSE,
                    &[close_reason::AUTH_INVALID_PASSWORD],
                ))
                .await?;
            let _ = ctrl_send.finish().await;
            bail!("Invalid or expired managed ticket");
        }
    } else if policy.requires_auth() && http_token.is_none() {
        if info_token.is_none() {
            let _ = ctrl_send
                .write_all(&encode_control_frame(
                    control_msg::CLOSE,
                    &[close_reason::AUTH_REQUIRED],
                ))
                .await;
            let _ = ctrl_send.finish().await;
            bail!("Authentication required");
        }
        if !policy.verify_token(info_token.as_deref()) {
            let _ = ctrl_send
                .write_all(&encode_control_frame(
                    control_msg::CLOSE,
                    &[close_reason::AUTH_INVALID_PASSWORD],
                ))
                .await;
            let _ = ctrl_send.finish().await;
            bail!("Invalid authentication token");
        }
    }
    let session_token = http_token.or(info_token);
    let principal = auth_proxy
        .as_ref()
        .map(|ap| Arc::new(ap.resolve_principal(session_token.as_deref(), disable_raw_tcp)));

    // 3. Send SERVER_INFO + READY.
    let raw = !disable_raw_tcp && principal.as_ref().is_none_or(|p| p.allow_raw_tcp);
    let mut server_exts = vec![Extension {
        id: ext_id::STREAM_OPEN_CONFIRM,
        data: vec![],
    }];
    if incoming.is_some() {
        server_exts.push(Extension {
            id: ext_id::REVERSE,
            data: reverse
                .filter(|e| crate::reverse::source_version(&e.data) > 0)
                .map(|e| e.data.clone())
                .unwrap_or_default(),
        });
    }
    let large_udp = raw
        && client_info
            .extensions
            .iter()
            .any(|e| e.id == ext_id::UDP_DATA);
    if raw {
        server_exts.push(Extension {
            id: ext_id::UDP,
            data: vec![],
        });
        if large_udp {
            server_exts.push(Extension {
                id: ext_id::UDP_DATA,
                data: vec![],
            });
        }
        crate::services::advertise(&policy, &mut server_exts);
    }
    if let (Some(ap), Some(p)) = (&auth_proxy, &principal) {
        server_exts.push(Extension {
            id: ext_id::AUTH_PROXY,
            data: ap.advertised_extension_json(p),
        });
    }
    if let Some(m) = motd {
        server_exts.push(Extension {
            id: ext_id::MOTD,
            data: m.into_bytes(),
        });
    }
    let server_info = encode_info(&InfoPayload {
        major: 2,
        minor: 1,
        extensions: server_exts,
    });
    ctrl_send
        .write_all(&encode_control_frame(control_msg::INFO, &server_info))
        .await?;

    let max_dgram = conn
        .max_datagram_size()
        .unwrap_or(1200)
        .min(u16::MAX as usize) as u16;
    let mut ready_payload = Vec::with_capacity(6);
    ready_payload.extend_from_slice(&(policy.max_streams_per_session as u32).to_le_bytes());
    ready_payload.extend_from_slice(&max_dgram.to_le_bytes());
    ctrl_send
        .write_all(&encode_control_frame(control_msg::READY, &ready_payload))
        .await?;

    // Dropping the session on any error cancels all pending binds and open sockets.
    let mut tasks = JoinSet::new();
    let mut udp_flows: HashMap<u32, UdpFlow> = HashMap::new();
    let mut limiter = policy.new_stream_limiter();
    let (out, mut replies) = mpsc::channel::<Vec<u8>>(32);
    // Keep the partially read frame alive across select! iterations.
    let mut frame = Box::pin(read_control_frame(&mut ctrl_recv));
    loop {
        tokio::select! {
            result = tasks.join_next_with_id(), if !tasks.is_empty() => {
                if let Some(Ok((task_id, Some(id)))) = result
                    && udp_flows.get(&id).is_some_and(|flow| flow.task.id() == task_id) {
                    udp_flows.remove(&id);
                }
            }
            reverse = crate::reverse::next(&mut incoming) => {
                let Some(reverse)=reverse else {
                    conn.close(0u32.into(),b"Lease expired");
                    break;
                };
                if !limiter.allow() || tasks.len()>=policy.max_streams_per_session {continue;}
                let conn=conn.clone();
                tasks.spawn(async move {
                    let _=crate::reverse::wt(conn,reverse).await;
                    None
                });
            }
            bi = conn.accept_bi() => {
                let (mut send, recv) = bi?;
                if !limiter.allow() || tasks.len() >= policy.max_streams_per_session {
                    tokio::time::timeout(STREAM_HEADER_TIMEOUT, send.write_all(&[close_reason::THROTTLED, 0])).await??;
                    continue;
                }
                let policy = policy.clone();
                let auth_proxy = auth_proxy.clone();
                let principal = principal.clone();
                tasks.spawn(async move {
                    if let Err(err) = handle_tcp_stream(send, recv, policy, auth_proxy, principal, !raw).await {
                        debug!(?err, "WT data stream closed");
                    }
                    None
                });
            }
            result = &mut frame => {
                let (kind, payload) = result?;
                drop(frame);
                frame = Box::pin(read_control_frame(&mut ctrl_recv));
                if kind == control_msg::CLOSE { break; }
                let Some((id, body)) = payload.split_first_chunk::<4>() else {
                    bail!("Short UDP control frame");
                };
                let id = u32::from_le_bytes(*id);
                match kind {
                    control_msg::UDP_BIND => {
                        if udp_flows.contains_key(&id) { bail!("Duplicate flow ID"); }
                        let reason = if !raw { Some(close_reason::BLOCKED) }
                            else if id == 0 || id >= 1 << 30 || body.len() < 4 || body.len() > 1028 ||
                                body.len() != 4 + u16::from_le_bytes([body[2],body[3]]) as usize {
                                Some(close_reason::INVALID_INFO)
                            } else if !limiter.allow() || tasks.len() >= policy.max_streams_per_session {
                                Some(close_reason::THROTTLED)
                            } else { None };
                        if let Some(reason) = reason {
                            let msg = udp_reply(control_msg::UDP_BOUND, id, &[reason]);
                            tokio::time::timeout(STREAM_HEADER_TIMEOUT, ctrl_send.write_all(&msg)).await??;
                            continue;
                        }
                        let (tx, rx) = mpsc::channel(64);
                        let conn = conn.clone();
                        let policy = policy.clone();
                        let out = out.clone();
                        let task = tasks.spawn(async move {
                            let _ = udp_flow(conn, policy, payload, rx, out, large_udp).await;
                            Some(id)
                        });
                        udp_flows.insert(id, UdpFlow { tx, task });
                    }
                    control_msg::UDP_CLOSE => {
                        if let Some(flow) = udp_flows.remove(&id) { flow.task.abort(); }
                    }
                    control_msg::UDP_DATA if large_udp && body.len() <= 65507 => {
                        if let Some(flow) = udp_flows.get(&id) { let _ = flow.tx.try_send(body.to_vec()); }
                    }
                    _ => {}
                }
            }
            Some(msg) = replies.recv() => {
                tokio::time::timeout(STREAM_HEADER_TIMEOUT, ctrl_send.write_all(&msg)).await??;
            }
            dgram = conn.receive_datagram() => {
                let dgram = dgram?;
                if let Ok((id, n)) = decode_varint(&dgram)
                    && let Some(flow) = udp_flows.get(&(id as u32)) {
                    let _ = flow.tx.try_send(dgram[n..].to_vec());
                }
            }
        }
    }
    Ok(())
}

async fn read_control_frame(recv: &mut RecvStream) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    recv.read_exact(&mut hdr).await?;
    let msg_type = hdr[0];
    let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if len > 64 * 1024 {
        bail!("Control frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut payload).await?;
    }
    Ok((msg_type, payload))
}

async fn reject_wt_stream(mut send: SendStream, reason: u8) -> Result<()> {
    let _ = send.write_all(&[reason, 0x00]).await;
    let _ = send.finish().await;
    Ok(())
}

async fn parse_wt_stream_target(recv: &mut RecvStream, len: usize) -> Result<Option<String>> {
    if len == 0 || len > 1024 {
        return Ok(None);
    }
    let mut bytes = vec![0u8; len];
    tokio::time::timeout(STREAM_HEADER_TIMEOUT, recv.read_exact(&mut bytes))
        .await
        .context("WT stream target read timed out")??;
    Ok(String::from_utf8(bytes).ok())
}

async fn handle_tcp_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    policy: SecurityPolicy,
    auth_proxy: Option<Arc<AuthProxy>>,
    principal: Option<Arc<SessionPrincipal>>,
    disable_raw_tcp: bool,
) -> Result<()> {
    let mut kind_buf = [0u8; 1];
    tokio::time::timeout(STREAM_HEADER_TIMEOUT, recv.read_exact(&mut kind_buf))
        .await
        .context("WT stream kind read timed out")??;

    if kind_buf[0] == stream_kind::PROBE {
        send.write_all(&[0, 0]).await?;
        send.finish().await?;
        return Ok(());
    }

    if kind_buf[0] == stream_kind::HTTP_PROXY {
        let mut hdr = [0u8; 3];
        tokio::time::timeout(STREAM_HEADER_TIMEOUT, recv.read_exact(&mut hdr))
            .await
            .context("WT HTTP_PROXY header read timed out")??;
        let route_len = u16::from_le_bytes([hdr[1], hdr[2]]) as usize;
        let Some(route_id) = parse_wt_stream_target(&mut recv, route_len).await? else {
            return reject_wt_stream(send, close_reason::INVALID_INFO).await;
        };
        let (ap, route) = match AuthProxy::authorize_route(
            auth_proxy.as_ref(),
            principal.as_deref(),
            &route_id,
        ) {
            Ok(res) => res,
            Err(reason) => return reject_wt_stream(send, reason).await,
        };
        send.write_all(&[0x00, 0x00]).await?;
        let io = tokio::io::join(recv, send);
        return handle_http_proxy_io(io, route, ap, policy).await;
    }

    if matches!(kind_buf[0], stream_kind::DNS | stream_kind::ECHO) {
        if disable_raw_tcp {
            return reject_wt_stream(send, close_reason::BLOCKED).await;
        }
        let data = tokio::time::timeout(STREAM_HEADER_TIMEOUT, async {
            let len = recv.read_u16_le().await? as usize;
            let mut data = vec![0; len];
            recv.read_exact(&mut data).await?;
            Ok::<_, anyhow::Error>(data)
        })
        .await??;
        let response = if kind_buf[0] == stream_kind::DNS {
            crate::services::resolve(&policy, &data).await
        } else if let Ok(host) = std::str::from_utf8(&data)
            && host.len() <= 1024
        {
            crate::services::echo(&policy, host).await
        } else {
            Err(close_reason::INVALID_INFO)
        };
        match response {
            Ok(data) => {
                send.write_all(&[0, 0]).await?;
                send.write_all(&data).await?;
                send.finish().await?;
                return Ok(());
            }
            Err(reason) => return reject_wt_stream(send, reason).await,
        }
    }

    if kind_buf[0] != stream_kind::TCP {
        return reject_wt_stream(send, close_reason::INVALID_INFO).await;
    }

    let mut hdr_rest = [0u8; 5];
    tokio::time::timeout(STREAM_HEADER_TIMEOUT, recv.read_exact(&mut hdr_rest))
        .await
        .context("WT stream header read timed out")??;
    if disable_raw_tcp || principal.as_ref().is_some_and(|p| !p.allow_raw_tcp) {
        return reject_wt_stream(send, close_reason::BLOCKED).await;
    }
    let port = u16::from_le_bytes([hdr_rest[1], hdr_rest[2]]);
    let host_len = u16::from_le_bytes([hdr_rest[3], hdr_rest[4]]) as usize;
    let Some(host) = parse_wt_stream_target(&mut recv, host_len).await? else {
        return reject_wt_stream(send, close_reason::INVALID_INFO).await;
    };

    let tcp = match connect_tcp(&host, port, &policy, CONNECT_TIMEOUT).await {
        Ok(s) => s,
        Err(reason) => return reject_wt_stream(send, reason).await,
    };

    let _ = tcp.set_nodelay(true);
    send.write_all(&[0x00, 0x00]).await?;

    let (mut tcp_read, mut tcp_write) = tcp.into_split();

    let c2s = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match recv.read(&mut buf).await? {
                Some(0) | None => {
                    let _ = tcp_write.shutdown().await;
                    break;
                }
                Some(n) => {
                    tcp_write.write_all(&buf[..n]).await?;
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    let s2c = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = tcp_read.read(&mut buf).await?;
            if n == 0 {
                let _ = send.finish().await;
                break;
            }
            send.write_all(&buf[..n]).await?;
        }
        Ok::<(), anyhow::Error>(())
    };

    let should_reset = {
        tokio::pin!(c2s);
        tokio::pin!(s2c);
        tokio::select! {
            res = &mut c2s => {
                match res {
                    Ok(()) => {
                        s2c.await.is_err()
                    }
                    Err(_) => true,
                }
            }
            res = &mut s2c => {
                match res {
                    Ok(()) => {
                        c2s.await.is_err()
                    }
                    Err(_) => true,
                }
            }
        }
    };
    if should_reset {
        let _ = send.reset(0u32.into());
    }
    Ok(())
}

fn udp_reply(kind: u8, id: u32, data: &[u8]) -> Vec<u8> {
    let mut payload = id.to_le_bytes().to_vec();
    payload.extend_from_slice(data);
    encode_control_frame(kind, &payload)
}

async fn udp_flow(
    conn: Connection,
    policy: SecurityPolicy,
    payload: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Vec<u8>>,
    large_udp: bool,
) -> Result<()> {
    let id = u32::from_le_bytes(payload[..4].try_into().unwrap());
    let port = u16::from_le_bytes([payload[4], payload[5]]);
    let result = match std::str::from_utf8(&payload[8..]) {
        Ok(host) => connect_udp(host, port, &policy).await,
        Err(_) => Err(close_reason::INVALID_INFO),
    };
    let status = result.as_ref().err().copied().unwrap_or(0);
    out.send(udp_reply(control_msg::UDP_BOUND, id, &[status]))
        .await?;
    let Ok(socket) = result else { return Ok(()) };
    let mut buf = vec![0; 65535];
    let mut prefix = Vec::new();
    encode_varint(id as u64, &mut prefix)?;
    let reason = loop {
        tokio::select! {
            packet = rx.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                if let Err(err) = socket.send(&packet).await { break crate::services::udp_error(err); }
            }
            result = socket.recv(&mut buf) => {
                let n = match result { Ok(n) => n, Err(err) => break crate::services::udp_error(err) };
                let mut pkt = Vec::with_capacity(prefix.len() + n);
                pkt.extend_from_slice(&prefix);
                pkt.extend_from_slice(&buf[..n]);
                match conn.send_datagram(pkt) {
                    Ok(()) => {}
                    Err(wtransport::error::SendDatagramError::TooLarge) => {
                        if large_udp && n <= 65507 {
                            let _ = out.try_send(udp_reply(control_msg::UDP_DATA, id, &buf[..n]));
                        }
                    }
                    Err(_) => break close_reason::NETWORK_ERROR,
                }
            }
        }
    };
    out.send(udp_reply(control_msg::UDP_CLOSE, id, &[reason]))
        .await?;
    Ok(())
}
