// SPDX-License-Identifier: MIT
//! Management is a separate, authenticated loopback protocol, not a Wisp
//! command. Only the supervisor can install a grant or initiate a reverse flow.
use crate::protocol::{encode_ws_packet, ext_id};
use crate::security::ct_eq;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::timeout;
use wtransport::Connection;

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const LEASE: Duration = Duration::from_secs(90);
const TICKET: Duration = Duration::from_secs(40);

pub struct Incoming {
    tunnel: String,
    peer: Option<SocketAddr>,
    tcp: TcpStream,
    routes: watch::Receiver<Vec<String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Wt,
    Ws,
}

// Empty is ID-only, [1] understands IPv4, [1,2] understands both families.
pub fn source_version(data: &[u8]) -> u8 {
    match data {
        [1] => 1,
        [1, 2] => 2,
        _ => 0,
    }
}

#[derive(Default)]
struct Slot {
    source: u8,
    ticket: Option<String>,
    sender: Option<mpsc::Sender<Incoming>>,
}

struct Grant {
    vm: Option<String>,
    expires: Instant,
    deadline: Instant,
    wt: Slot,
    ws: Slot,
    routes: watch::Sender<Vec<String>>,
}

impl Grant {
    fn channel(&self, source: u8) -> Option<(&'static str, &mpsc::Sender<Incoming>)> {
        for (kind, slot) in [("webtransport", &self.wt), ("websocket", &self.ws)] {
            if let Some(tx) = &slot.sender
                && !tx.is_closed()
                && slot.source >= source
            {
                return Some((kind, tx));
            }
        }
        None
    }
}

#[derive(Default, Clone)]
pub struct Broker(Arc<Mutex<HashMap<String, Grant>>>);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Grant {
        vm: Option<String>,
        wt: String,
        ws: String,
        tunnels: Vec<String>,
    },
    Renew {
        tunnels: Vec<String>,
    },
    Routes {
        tunnels: Vec<String>,
    },
    Status,
    Revoke,
    Connect {
        tunnel: String,
        peer: Option<SocketAddr>,
    },
}
#[derive(Deserialize)]
struct Request {
    secret: String,
    id: String,
    #[serde(flatten)]
    command: Command,
}

fn valid(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Broker {
    // Taking the ticket and installing the channel is one critical section.
    // Independent tickets allow a racing transport to finish and be cancelled.
    pub fn consume(
        &self,
        ticket: &str,
        transport: Transport,
        source: u8,
    ) -> Option<mpsc::Receiver<Incoming>> {
        let digest = format!("{:x}", Sha256::digest(ticket.as_bytes()));
        let mut grants = self.0.lock().ok()?;
        let now = Instant::now();
        for grant in grants.values_mut() {
            if grant.deadline <= now || grant.expires <= now {
                continue;
            }
            let slot = if transport == Transport::Wt {
                &mut grant.wt
            } else {
                &mut grant.ws
            };
            if slot
                .ticket
                .as_ref()
                .is_some_and(|s| ct_eq(s.as_bytes(), digest.as_bytes()))
            {
                slot.ticket = None;
                slot.source = source;
                let (tx, rx) = mpsc::channel(16);
                slot.sender = Some(tx);
                return Some(rx);
            }
        }
        None
    }

    // A supervisor query has no effect on lifetime. Only grant and renew
    // extend a lease. Removing it closes both transports and all child tasks.
    fn apply(&self, r: Request, tcp: &mut Option<TcpStream>) -> Result<Option<&'static str>> {
        ensure!(valid(&r.id), "invalid lease id");
        let now = Instant::now();
        let mut grants = self.0.lock().unwrap();
        grants.retain(|_, g| g.expires > now);
        let check = |tunnels: &Vec<String>| tunnels.len() <= 32 && tunnels.iter().all(|s| valid(s));
        match r.command {
            Command::Grant {
                vm,
                wt,
                ws,
                tunnels,
            } => {
                ensure!(
                    grants.len() < 256 && !grants.contains_key(&r.id),
                    "lease in use"
                );
                ensure!(
                    wt.len() == 64 && ws.len() == 64 && wt != ws && check(&tunnels),
                    "bad grant"
                );
                if let Some(ref machine) = vm {
                    ensure!(valid(machine), "invalid machine id");
                    grants.retain(|_, previous| previous.vm.as_ref() != Some(machine));
                }
                grants.insert(
                    r.id.clone(),
                    Grant {
                        vm,
                        expires: now + LEASE,
                        deadline: now + TICKET,
                        routes: watch::channel(tunnels).0,
                        wt: Slot {
                            ticket: Some(wt),
                            ..Slot::default()
                        },
                        ws: Slot {
                            ticket: Some(ws),
                            ..Slot::default()
                        },
                    },
                );
            }
            Command::Revoke => {
                grants.remove(&r.id);
                return Ok(None);
            }
            Command::Connect { tunnel, peer } => {
                let grant = grants.get(&r.id).context("offline")?;
                ensure!(grant.routes.borrow().contains(&tunnel), "unpublished");
                let (_, tx) = grant
                    .channel(match peer {
                        None => 0,
                        Some(SocketAddr::V4(_)) => 1,
                        Some(SocketAddr::V6(_)) => 2,
                    })
                    .context("offline")?;
                tx.try_send(Incoming {
                    tcp: tcp.take().unwrap(),
                    routes: grant.routes.subscribe(),
                    peer,
                    tunnel,
                })
                .map_err(|_| anyhow::anyhow!("busy"))?;
                return Ok(None);
            }
            Command::Status => {}
            Command::Renew { ref tunnels } | Command::Routes { ref tunnels } => {
                ensure!(check(tunnels), "bad routes");
                let grant = grants.get_mut(&r.id).context("offline")?;
                if &*grant.routes.borrow() != tunnels {
                    grant.routes.send_replace(tunnels.clone());
                }
                if matches!(r.command, Command::Renew { .. }) {
                    grant.expires = now + LEASE;
                }
            }
        }
        let g = grants.get(&r.id).context("offline")?;
        Ok(g.channel(0).map(|(kind, _)| kind))
    }

    async fn handle(&self, tcp: TcpStream, secret: &str, pin: &str) -> Result<()> {
        tcp.set_nodelay(true)?;
        // The supervisor MUST wait for the success byte before writing data.
        let mut reader = BufReader::new(tcp.take(8192));
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).await?;
        ensure!(
            line.last() == Some(&b'\n') && reader.buffer().is_empty(),
            "bad control frame"
        );
        let r: Request = serde_json::from_slice(&line)?;
        ensure!(
            ct_eq(r.secret.as_bytes(), secret.as_bytes()),
            "unauthorized"
        );
        let mut socket = Some(reader.into_inner().into_inner());
        let transport = self.apply(r, &mut socket)?;
        if let Some(mut tcp) = socket {
            let reply =
                serde_json::json!({"ok":true,"transport":transport,"pin":pin}).to_string() + "\n";
            tcp.write_all(reply.as_bytes()).await?;
        }
        Ok(())
    }

    pub async fn serve(self, listener: TcpListener, secret: String, pin: String) -> Result<()> {
        let limit = Arc::new(Semaphore::new(128));
        let secret = Arc::new(secret);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut last_active = Instant::now();
        loop {
            tokio::select! {
                _=tick.tick()=>{
                    let mut grants=self.0.lock().unwrap();
                    grants.retain(|_,g|g.expires>Instant::now());
                    if !grants.is_empty() {last_active=Instant::now();}
                    else if last_active.elapsed()>LEASE {return Ok(());}
                }
                result=listener.accept()=>{
                    let (stream,_)=result?;
                    let Ok(permit)=limit.clone().try_acquire_owned() else {continue};
                    let (broker,key,pin)=(self.clone(),secret.clone(),pin.clone());
                    tokio::spawn(async move{
                        let _permit=permit;
                        let _=timeout(Duration::from_secs(3),broker.handle(stream,&key,&pin)).await;
                    });
                }
            }
        }
    }
}

pub async fn next(rx: &mut Option<mpsc::Receiver<Incoming>>) -> Option<Incoming> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn withdrawn(mut routes: watch::Receiver<Vec<String>>, tunnel: &str) -> Result<()> {
    // Check the current value too, since OPEN may have spent time in a queue.
    while routes.borrow_and_update().iter().any(|s| s == tunnel) {
        if routes.changed().await.is_err() {
            break;
        }
    }
    anyhow::bail!("route withdrawn")
}

fn open_payload(tunnel: &str, peer: Option<SocketAddr>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(19 + tunnel.len());
    if let Some(peer) = peer {
        match peer {
            SocketAddr::V4(addr) => {
                payload.push(4);
                payload.extend_from_slice(&addr.ip().octets());
            }
            SocketAddr::V6(addr) => {
                payload.push(6);
                payload.extend_from_slice(&addr.ip().octets());
            }
        }
        payload.extend_from_slice(&peer.port().to_be_bytes());
    }
    payload.extend_from_slice(tunnel.as_bytes());
    payload
}

pub async fn wt(
    conn: Connection,
    Incoming {
        tunnel,
        peer,
        tcp,
        routes,
    }: Incoming,
) -> Result<()> {
    tokio::select! {
        biased;
        result=withdrawn(routes,&tunnel)=>result,
        result=wt_stream(conn,tcp,open_payload(&tunnel,peer))=>result,
    }
}

async fn wt_stream(conn: Connection, mut tcp: TcpStream, payload: Vec<u8>) -> Result<()> {
    let (mut send, mut recv) = timeout(OPEN_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await?.await?;
        let mut frame = vec![ext_id::REVERSE, payload.len() as u8];
        frame.extend_from_slice(&payload);
        send.write_all(&frame).await?;
        let mut status = [1];
        recv.read_exact(&mut status).await?;
        ensure!(status == [0], "guest refused");
        tcp.write_all(&[0]).await?;
        Ok::<_, anyhow::Error>((send, recv))
    })
    .await??;
    let (mut read, mut write) = tcp.split();
    tokio::try_join!(
        async {
            tokio::io::copy(&mut read, &mut send).await?;
            send.finish().await?;
            Ok::<_, anyhow::Error>(())
        },
        async {
            tokio::io::copy(&mut recv, &mut write).await?;
            write.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        }
    )?;
    Ok(())
}

// Fallback keeps one in-flight 32 KiB frame per direction per connection.
// It has its own ID namespace so it cannot address an outbound Wisp stream.
const OPEN: u8 = 0;
const ACCEPT: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const RESET: u8 = 4;
const CREDIT: u8 = 5;
pub fn frame(id: u32, op: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + payload.len());
    data.push(op);
    data.extend_from_slice(payload);
    encode_ws_packet(ext_id::REVERSE, id, &data)
}
pub fn reset(id: u32) -> Vec<u8> {
    frame(id, RESET, &[])
}

pub async fn ws(
    id: u32,
    Incoming {
        tunnel,
        peer,
        tcp,
        routes,
    }: Incoming,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    tokio::select! {
        biased;
        result=withdrawn(routes,&tunnel)=>result,
        result=ws_stream(id,tcp,open_payload(&tunnel,peer),rx,tx)=>result,
    }
}

async fn ws_stream(
    id: u32,
    mut tcp: TcpStream,
    payload: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    timeout(OPEN_TIMEOUT, async {
        tx.send(frame(id, OPEN, &payload)).await?;
        ensure!(
            rx.recv().await.as_deref() == Some(&[ACCEPT]),
            "guest refused"
        );
        tcp.write_all(&[0]).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let (mut read, mut write) = tcp.split();
    let (mut sent_fin, mut got_fin, mut credit) = (false, false, true);
    let mut data = vec![0; 32768];
    while !sent_fin || !got_fin {
        tokio::select! {
            n=read.read(&mut data),if !sent_fin && credit=>{
                let n=n?;
                sent_fin=n==0;
                credit=false;
                tx.send(frame(id,if sent_fin{FIN}else{DATA},&data[..n])).await?;
            }
            msg=rx.recv()=>{
                let msg=msg.context("closed")?;
                match msg.as_slice(){
                    [CREDIT] if !credit && !sent_fin=>credit=true,
                    [FIN] if !got_fin=>{got_fin=true;write.shutdown().await?;}
                    [DATA,bytes @ ..] if !got_fin && (1..=32768).contains(&bytes.len())=>{
                        write.write_all(bytes).await?;
                        tx.send(frame(id,CREDIT,&[])).await?;
                    }
                    _=>anyhow::bail!("invalid reverse frame"),
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn grant(broker: &Broker, id: &str) {
        let digest = |s: &str| format!("{:x}", Sha256::digest(s));
        let command = Command::Grant {
            vm: Some("one".into()),
            wt: digest("first"),
            ws: digest("second"),
            tunnels: vec!["public".into()],
        };
        broker
            .apply(
                Request {
                    secret: String::new(),
                    id: id.into(),
                    command,
                },
                &mut None,
            )
            .unwrap();
    }
    #[tokio::test]
    async fn replacing_a_machine_grant_closes_the_previous_channel() {
        let broker = Broker::default();
        grant(&broker, "previous");
        let mut rx = broker.consume("first", Transport::Wt, 0).unwrap();
        grant(&broker, "new");
        assert!(rx.recv().await.is_none());
        assert!(broker.consume("first", Transport::Wt, 0).is_some());
    }

    #[tokio::test]
    async fn single_use_transport_bound_revocable_leases() {
        let broker = Broker::default();
        grant(&broker, "lease");
        assert!(broker.consume("first", Transport::Ws, 1).is_none());
        let mut wt = broker.consume("first", Transport::Wt, 0).unwrap();
        assert!(broker.consume("first", Transport::Wt, 0).is_none());
        // A source-aware OPEN must never degrade into an ID-only OPEN.
        assert!(broker.0.lock().unwrap()["lease"].channel(1).is_none());
        let mut ws = broker.consume("second", Transport::Ws, 1).unwrap();
        assert_eq!(
            broker.0.lock().unwrap()["lease"].channel(1).unwrap().0,
            "websocket"
        );
        assert_eq!(open_payload("legacy", None), b"legacy");
        assert!(broker.0.lock().unwrap()["lease"].channel(2).is_none());
        assert_eq!(source_version(&[1, 2]), 2);
        assert_eq!(
            open_payload("id", Some("[2001:db8::42]:4660".parse().unwrap())),
            [
                6, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 66, 18, 52, b'i', b'd'
            ]
        );
        let command = |command| Request {
            secret: String::new(),
            id: "lease".into(),
            command,
        };
        assert!(
            broker
                .apply(
                    command(Command::Connect {
                        tunnel: "other".into(),
                        peer: None
                    }),
                    &mut None
                )
                .is_err()
        );
        assert_eq!(
            broker.apply(command(Command::Status), &mut None).unwrap(),
            Some("webtransport")
        );
        broker.apply(command(Command::Revoke), &mut None).unwrap();
        assert!(wt.recv().await.is_none());
        assert!(ws.recv().await.is_none());
        assert!(
            broker
                .apply(command(Command::Renew { tunnels: vec![] }), &mut None)
                .is_err()
        );
    }

    #[tokio::test]
    async fn route_removal_cancels_open_without_closing_the_lease() {
        let broker = Broker::default();
        grant(&broker, "lease");
        let mut rx = broker.consume("second", Transport::Ws, 1).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut socket = Some(listener.accept().await.unwrap().0);
        let command = |command| Request {
            secret: String::new(),
            id: "lease".into(),
            command,
        };
        broker
            .apply(
                command(Command::Connect {
                    tunnel: "public".into(),
                    peer: Some("203.0.113.42:4660".parse().unwrap()),
                }),
                &mut socket,
            )
            .unwrap();
        let item = rx.recv().await.unwrap();
        let (tx, mut packets) = mpsc::channel(4);
        let (control, reads) = mpsc::channel(4);
        let session = tokio::spawn(ws(1, item, reads, tx));
        assert_eq!(
            packets.recv().await.unwrap(),
            frame(1, OPEN, b"\x04\xcb\x00\x71\x2a\x12\x34public")
        );
        control.send(vec![ACCEPT]).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 0);
        broker
            .apply(command(Command::Routes { tunnels: vec![] }), &mut None)
            .unwrap();
        assert!(
            timeout(Duration::from_secs(1), session)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(
            broker.apply(command(Command::Status), &mut None).unwrap(),
            Some("websocket")
        );
    }
}
