// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A small service-discovery consumer: select by SNI and relay TLS unchanged.

mod cache;
mod discovery;

use std::io::{self, Cursor};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENT_HELLO: usize = 64 * 1024;

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// rustls owns `ClientHello` parsing. No cryptographic handshake or TLS termination
/// happens here; every received byte is forwarded unchanged after SNI selection.
async fn client_hello(stream: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut hello = Vec::new();
    loop {
        let mut bytes = [0; 4096];
        let count = stream.read(&mut bytes).await?;
        if count == 0 {
            return Err(denied("incomplete ClientHello"));
        }
        if hello.len() + count > MAX_CLIENT_HELLO {
            return Err(denied("ClientHello too large"));
        }
        hello.extend_from_slice(&bytes[..count]);
        acceptor.read_tls(&mut Cursor::new(&bytes[..count]))?;
        if let Some(accepted) = acceptor
            .accept()
            .map_err(|_| denied("invalid ClientHello"))?
        {
            let hostname = accepted
                .client_hello()
                .server_name()
                .filter(|name| cache::valid_hostname(name))
                .ok_or_else(|| denied("service SNI required"))?
                .to_string();
            return Ok((hostname, hello));
        }
    }
}

async fn connection(
    mut incoming: TcpStream,
    mut updates: watch::Receiver<cache::Routes>,
) -> io::Result<()> {
    openshell_core::net::set_tcp_nodelay_best_effort(&incoming);
    let (host, hello) = tokio::time::timeout(SETUP_TIMEOUT, client_hello(&mut incoming))
        .await
        .map_err(|_| denied("ClientHello timeout"))??;
    let route = updates
        .borrow()
        .get(&host)
        .filter(|route| route.deadline > Instant::now())
        .cloned()
        .ok_or_else(|| denied("unknown or expired service"))?;
    let mut outgoing = tokio::time::timeout(
        SETUP_TIMEOUT,
        openshell_core::net::connect_tcp_nodelay_best_effort(route.endpoint),
    )
    .await
    .map_err(|_| denied("backend connect timeout"))??;
    let current = updates
        .borrow()
        .get(&host)
        .filter(|current| {
            current.version == route.version
                && Arc::ptr_eq(&current.lease_epoch, &route.lease_epoch)
                && current.endpoint == route.endpoint
                && current.deadline > Instant::now()
        })
        .cloned()
        .ok_or_else(|| denied("installation changed during setup"))?;
    tokio::time::timeout_at(
        current.deadline.min(Instant::now() + SETUP_TIMEOUT),
        outgoing.write_all(&hello),
    )
    .await
    .map_err(|_| denied("backend setup timeout"))??;
    let transfer = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing);
    tokio::pin!(transfer);
    loop {
        let current = updates.borrow_and_update().get(&host).cloned();
        let Some(current) = current.filter(|current| {
            current.version == route.version
                && Arc::ptr_eq(&current.lease_epoch, &route.lease_epoch)
                && current.endpoint == route.endpoint
                && current.deadline > Instant::now()
        }) else {
            return Ok(());
        };
        let deadline = current.deadline;
        tokio::select! {
            result = &mut transfer => return result.map(|_| ()),
            // A renewal can be queued alongside the old timer. Recheck the
            // current lease; the epoch fences renewals received after a lapse.
            () = tokio::time::sleep_until(deadline) => {},
            result = updates.changed() => { if result.is_err() { return Ok(()); } }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = discovery::Args::parse();
    args.validate()?;
    let listener = TcpListener::bind(args.listen_address).await?;
    let (routes, _) = watch::channel(cache::Routes::new());
    let discovery = tokio::spawn(discovery::run(args, routes.clone()));
    tracing::info!(address = %listener.local_addr()?, "proxy listening");
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let updates = routes.subscribe();
                tokio::spawn(async move {
                    if let Err(error) = connection(stream, updates).await {
                        tracing::debug!(%error, "connection closed");
                    }
                });
            }
            result = tokio::signal::ctrl_c() => {
                result?;
                discovery.abort();
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(host: &str) -> Vec<u8> {
        let config = openshell_crypto::tls::client_builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut client =
            rustls::ClientConnection::new(Arc::new(config), host.to_owned().try_into().unwrap())
                .unwrap();
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        bytes
    }

    #[tokio::test]
    async fn passthrough_preserves_bytes_and_revokes_replaced_installations() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = frontend.local_addr().unwrap();
        let (routes, _) = watch::channel(cache::Routes::from([(
            "demo.example.com".into(),
            cache::Route {
                endpoint: backend.local_addr().unwrap(),
                version: "owner-1".into(),
                deadline: Instant::now() + Duration::from_secs(10),
                lease_epoch: Arc::new(()),
            },
        )]));
        let updates = routes.subscribe();
        let server = tokio::spawn(async move {
            let (stream, _) = frontend.accept().await.unwrap();
            connection(stream, updates).await.unwrap();
        });
        let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        let bytes = hello("demo.example.com");
        client.write_all(&bytes).await.unwrap();
        let (mut peer, _) = backend.accept().await.unwrap();
        let mut received = vec![0; bytes.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, bytes);
        peer.write_all(b"tls-stream").await.unwrap();
        let mut response = [0; 10];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"tls-stream");
        routes.send_modify(|view| {
            view.get_mut("demo.example.com").unwrap().deadline =
                Instant::now() + Duration::from_secs(14);
        });
        peer.write_all(b"renewed").await.unwrap();
        let mut renewed = [0; 7];
        client.read_exact(&mut renewed).await.unwrap();
        assert_eq!(&renewed, b"renewed");
        routes.send_modify(|view| {
            view.get_mut("demo.example.com").unwrap().version = "owner-2".into();
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client.read(&mut response))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        server.await.unwrap();
    }
}
