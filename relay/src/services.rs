// SPDX-License-Identifier: MIT
// Copyright (c) 2026 wisp-wt contributors

use crate::protocol::{Extension, close_reason, ext_id};
use crate::security::{SecurityPolicy, resolve_and_check_target};
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::time::timeout;

const DNS_TRY: Duration = Duration::from_millis(2500);

pub fn advertise(policy: &SecurityPolicy, exts: &mut Vec<Extension>) {
    if !policy.dns_servers.is_empty() {
        exts.push(Extension {
            id: ext_id::DNS,
            data: vec![],
        });
    }
    if policy.icmp_echo {
        exts.push(Extension {
            id: ext_id::ECHO,
            data: vec![],
        });
    }
}

pub fn udp_error(err: std::io::Error) -> u8 {
    if err.kind() == std::io::ErrorKind::ConnectionRefused {
        close_reason::CONNECTION_REFUSED
    } else {
        close_reason::NETWORK_ERROR
    }
}

fn is_answer(query: &[u8], answer: &[u8]) -> bool {
    answer.len() >= 12 && answer[..2] == query[..2] && answer[2] & 0x80 != 0
}

async fn dns_udp(addr: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(addr).await?;
    socket.send(query).await?;
    let mut buf = vec![0; 65535];
    loop {
        let n = socket.recv(&mut buf).await?;
        if is_answer(query, &buf[..n]) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn dns_tcp(addr: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect(addr).await?;
    tcp.write_u16(query.len() as u16).await?;
    tcp.write_all(query).await?;
    let mut buf = vec![0; tcp.read_u16().await? as usize];
    tcp.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn resolve(policy: &SecurityPolicy, query: &[u8]) -> Result<Vec<u8>, u8> {
    if policy.dns_servers.is_empty() {
        return Err(close_reason::BLOCKED);
    }
    if !(12..=65535).contains(&query.len()) || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
        return Err(close_reason::INVALID_INFO);
    }
    for &addr in &policy.dns_servers {
        let Ok(Ok(answer)) = timeout(DNS_TRY, dns_udp(addr, query)).await else {
            continue;
        };
        if answer[2] & 2 != 0
            && let Ok(Ok(full)) = timeout(DNS_TRY, dns_tcp(addr, query)).await
            && is_answer(query, &full)
        {
            return Ok(full);
        }
        return Ok(answer);
    }
    Err(close_reason::CONNECT_TIMEOUT)
}

pub async fn echo(policy: &SecurityPolicy, host: &str) -> Result<Vec<u8>, u8> {
    if !policy.icmp_echo {
        return Err(close_reason::BLOCKED);
    }
    let _permit = policy
        .echo_slots
        .try_acquire()
        .map_err(|_| close_reason::THROTTLED)?;
    // Resolve and apply the same destination policy as TCP before running ping.
    let addr = resolve_and_check_target(host, 1, policy)
        .await?
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .ok_or(close_reason::UNREACHABLE)?;
    let mut cmd = Command::new("ping");
    cmd.env_remove("WISP_CONTROL_SECRET");
    #[cfg(windows)]
    cmd.args(["-n", "1", "-w", "3000"]);
    #[cfg(not(windows))]
    cmd.args(["-n", "-c", "1"]);
    cmd.arg(addr.ip().to_string())
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match timeout(Duration::from_secs(3), cmd.status()).await {
        Ok(Ok(status)) if status.success() => Ok(vec![]),
        _ => Err(close_reason::CONNECT_TIMEOUT),
    }
}
