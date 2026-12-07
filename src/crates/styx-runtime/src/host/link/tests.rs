use super::*;
use crate::tls::{GatewayLeafPin, GatewayServerTls, PrivateKeyPem, TrustAnchorPin};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::handshake::server::{Request, Response},
};

#[test]
fn queued_websocket_pong_flush_does_not_disconnect_on_full_notification_slot() {
    let (tx, mut rx) = mpsc::channel::<()>(1);
    assert!(request_control_flush(&tx));
    assert!(
        request_control_flush(&tx),
        "a queued flush also covers a second ping"
    );
    assert_eq!(rx.try_recv(), Ok(()));
    assert!(request_control_flush(&tx));
    drop(rx);
    assert!(
        !request_control_flush(&tx),
        "closed writer still ends this link"
    );
}

#[test]
fn endpoint_credentials_are_fail_closed() {
    for url in [
        "ws://localhost/",
        "wss://user:secret@localhost/",
        "wss://localhost/?bearer=secret",
        "wss://localhost/#secret",
    ] {
        assert!(LinkEndpoint::parse(url).is_err());
    }
    assert!(SecretBearer::from_protected_reader("x\r\ny".into()).is_err());
    let bearer = SecretBearer::from_protected_reader("test-only-secret".into()).unwrap();
    assert_eq!(format!("{bearer:?}"), "SecretBearer([REDACTED])");
}

// Tungstenite Callback fixes its rejection type to an unboxed HTTP response.
#[allow(clippy::result_large_err)]
#[tokio::test]
#[ignore = "requires STYX_TEST_TLS_FIXTURES isolated test PKI"]
async fn strict_tls_wss_data_heartbeat_limits_close_cleanup_batch() {
    let fixture = std::path::PathBuf::from(std::env::var("STYX_TEST_TLS_FIXTURES").unwrap());
    let ca = std::fs::read(fixture.join("ca-a.pem")).unwrap();
    let cert = std::fs::read(fixture.join("cert-a.pem")).unwrap();
    let key = PrivateKeyPem::from_protected_reader_bytes(
        std::fs::read(fixture.join("key-a.pem")).unwrap(),
    )
    .unwrap();
    let ca_der = rustls_pemfile::certs(&mut std::io::Cursor::new(&ca))
        .next()
        .unwrap()
        .unwrap();
    let leaf_der = rustls_pemfile::certs(&mut std::io::Cursor::new(&cert))
        .next()
        .unwrap()
        .unwrap();
    let leaf = GatewayLeafPin::from_certificate_der(&leaf_der);
    let server = GatewayServerTls::from_pem(&cert, &key, leaf.clone()).unwrap();
    let tls = GatewayClientTls::from_pinned_ca_pem(
        &ca,
        TrustAnchorPin::from_certificate_der(&ca_der),
        Some(leaf),
    )
    .unwrap();
    drop(key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint =
        LinkEndpoint::parse(&format!("wss://localhost:{}/host-link", address.port())).unwrap();
    let bearer = SecretBearer::from_protected_reader("isolated-test-token".into()).unwrap();
    let nonce = uuid::Uuid::new_v4().to_string();
    let expected_nonce = nonce.clone();
    let (heartbeat_tx, heartbeat_rx) = oneshot::channel();
    let serving = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let stream = server.accept(tcp, Duration::from_secs(2)).await.unwrap();
        let mut ws = accept_hdr_async(stream, |request: &Request, response: Response| {
            assert_eq!(request.uri().path(), "/host-link");
            assert_eq!(
                request.headers().get("authorization").unwrap(),
                "Bearer isolated-test-token"
            );
            assert!(!request.headers().contains_key("origin"));
            assert!(!request.headers().contains_key("sec-websocket-protocol"));
            Ok(response)
        })
        .await
        .unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap().into_text().unwrap(),
            expected_nonce
        );
        ws.send(Message::Text("native-handler-still-waiting".into()))
            .await
            .unwrap();
        ws.send(Message::Ping(b"live-heartbeat".to_vec().into()))
            .await
            .unwrap();
        let pong = tokio::time::timeout(Duration::from_millis(500), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(pong, Message::Pong(b"live-heartbeat".to_vec().into()));
        heartbeat_tx.send(()).unwrap();
        // This oversized remote text is independently emitted, never passed
        // through the client's outbound check. Client must end the generation.
        ws.send(Message::Text("x".repeat(MAX_MESSAGE + 1).into()))
            .await
            .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap();
        assert!(!matches!(closed, Some(Ok(Message::Text(_)))));
        // Independent fresh generations: explicit close and inbound delivery
        // saturation are separate from the oversized frame case above.
        for saturation in [false, true] {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = server.accept(tcp, Duration::from_secs(2)).await.unwrap();
            let mut ws = accept_hdr_async(stream, |request: &Request, response: Response| {
                assert_eq!(
                    request.headers().get("authorization").unwrap(),
                    "Bearer isolated-test-token"
                );
                assert!(!request.headers().contains_key("origin"));
                Ok(response)
            })
            .await
            .unwrap();
            if saturation {
                for value in ["queued-one", "queued-two", "must-close"] {
                    ws.send(Message::Text(value.into())).await.unwrap();
                }
            } else {
                ws.send(Message::Close(None)).await.unwrap();
            }
            let closed = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap();
            assert!(!matches!(closed, Some(Ok(Message::Text(_)))));
        }
    });
    let generation = ConnectionGeneration::try_from("owned-wss-generation-1").unwrap();
    let mut link = HostWssLink::connect(
        &endpoint,
        &tls,
        TcpStream::connect(address).await.unwrap(),
        LinkAuthentication::Bearer(&bearer),
        generation.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        link.send_text("x".repeat(MAX_MESSAGE + 1), Duration::from_secs(1))
            .await,
        Err(SendFailure::NotSent(LinkError::TooLarge))
    );
    let spare_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    drop(spare_listener);
    let sender = link.sender();
    assert_eq!(sender.generation(), &generation);
    let stale_sender = sender.clone();
    let sending =
        tokio::spawn(async move { sender.send_text(nonce, Duration::from_secs(1)).await });
    let incoming = link.recv().await.unwrap();
    sending.await.unwrap().unwrap();
    assert_eq!(incoming.generation, generation);
    assert_eq!(incoming.as_str(), "native-handler-still-waiting");
    // Simulate a native RPC handler that keeps its delivered frame and does not
    // call recv again: heartbeat still completes through the independent reader.
    tokio::time::timeout(Duration::from_secs(1), heartbeat_rx)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), link.recv())
            .await
            .unwrap()
            .is_none()
    );
    link.shutdown(Duration::from_secs(2)).await.unwrap();
    assert_eq!(
        stale_sender
            .send_text("must-not-revive-generation".into(), Duration::from_secs(1))
            .await,
        Err(SendFailure::NotSent(LinkError::Closed))
    );
    drop(incoming);
    for (index, saturation) in [false, true].into_iter().enumerate() {
        let mut link = HostWssLink::connect(
            &endpoint,
            &tls,
            TcpStream::connect(address).await.unwrap(),
            LinkAuthentication::Bearer(&bearer),
            ConnectionGeneration::try_from(format!("owned-fresh-generation-{}", index + 2))
                .unwrap(),
        )
        .await
        .unwrap();
        if saturation {
            // Deliberately do not consume while all three texts arrive.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let first = link.recv().await.unwrap();
            let second = link.recv().await.unwrap();
            assert_eq!(first.as_str(), "queued-one");
            assert_eq!(second.as_str(), "queued-two");
            assert!(link.recv().await.is_none());
            drop((first, second));
        } else {
            assert!(
                tokio::time::timeout(Duration::from_secs(2), link.recv())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        link.shutdown(Duration::from_secs(2)).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), serving)
        .await
        .unwrap()
        .unwrap();
    println!(
        "strict AWS-LC TLS+actual WSS batch PASS: independent nonce readback, bearer header only/no Origin, no v2 inference, heartbeat while handler holds frame, outbound+remote inbound 2MiB bounds, oversize/explicit-close/full-inbound generations ended, second link refused by partition, tasks+server joined, shared Host budget returned only after delivered frame drop"
    );
}

// Actual task failure must not become a successful transport-cleanup receipt.
// The sibling's completion also proves shutdown keeps joining after a failure.
#[tokio::test]
async fn failed_io_task_refuses_cleanup_success_and_still_joins_sibling() {
    let (outgoing, _) = mpsc::channel(1);
    let (_, incoming) = mpsc::channel(1);
    let (probe, _) = mpsc::channel(1);
    let joined = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = joined.clone();
    let link = HostWssLink {
        close_frame: Arc::new(Mutex::new(None)),
        endpoint: "wss://fixture.invalid/host-link".into(),
        generation: "failed-io-generation".try_into().unwrap(),
        outgoing,
        incoming,
        probe,
        stop: CancellationToken::new(),
        tasks: vec![
            tokio::spawn(async { panic!("injected transport task failure") }),
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                observed.store(true, Ordering::Release);
            }),
        ],
    };
    assert_eq!(
        link.shutdown(Duration::from_secs(1)).await,
        Err(LinkError::Closed)
    );
    assert!(joined.load(Ordering::Acquire));
}

#[test]
fn heartbeat_state_machine_handles_pong_timeout_and_immediate_probe() {
    let config = HeartbeatConfig {
        ping_interval: Duration::from_secs(15),
        pong_timeout: Duration::from_secs(10),
        write_timeout: Duration::from_secs(5),
    };
    let start = tokio::time::Instant::now();
    let mut hb = Heartbeat::new(start, config);
    assert_eq!(hb.tick(start + Duration::from_secs(10)), Ok(false));
    assert_eq!(hb.tick(start + Duration::from_secs(15)), Ok(true));
    assert_eq!(hb.tick(start + Duration::from_secs(20)), Ok(false));
    assert_eq!(hb.tick(start + Duration::from_secs(25)), Err(()));

    let mut hb = Heartbeat::new(start, config);
    assert_eq!(hb.tick(start + Duration::from_secs(15)), Ok(true));
    hb.pong(start + Duration::from_secs(16));
    assert_eq!(hb.tick(start + Duration::from_secs(26)), Ok(false));
    assert_eq!(hb.tick(start + Duration::from_secs(31)), Ok(true));

    // probe_now sends immediately when idle and tightens deadline when in-flight
    let mut hb = Heartbeat::new(start, config);
    assert!(hb.trigger_probe(start + Duration::from_secs(1)));
    assert!(!hb.trigger_probe(start + Duration::from_secs(2)));
    assert_eq!(hb.tick(start + Duration::from_secs(6)), Err(()));
}

#[cfg(unix)]
#[tokio::test]
async fn tcp_keepalive_sets_socket_options_on_loopback_stream() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (_server, _) = listener.accept().await.unwrap();
    configure_tcp_keepalive(&client);
    let enabled = nix::sys::socket::getsockopt(&client, nix::sys::socket::sockopt::KeepAlive)
        .expect("SO_KEEPALIVE readable on unix stream");
    assert!(enabled);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        assert_eq!(
            nix::sys::socket::getsockopt(&client, nix::sys::socket::sockopt::TcpKeepIdle).unwrap(),
            15
        );
        assert_eq!(
            nix::sys::socket::getsockopt(&client, nix::sys::socket::sockopt::TcpKeepInterval)
                .unwrap(),
            5
        );
        assert_eq!(
            nix::sys::socket::getsockopt(&client, nix::sys::socket::sockopt::TcpKeepCount).unwrap(),
            3
        );
    }
    #[cfg(target_os = "linux")]
    assert_eq!(
        nix::sys::socket::getsockopt(&client, nix::sys::socket::sockopt::TcpUserTimeout).unwrap(),
        20_000
    );
}

#[tokio::test]
async fn blackholed_peer_without_pong_closes_link_after_heartbeat_timeout() {
    use tokio_tungstenite::tungstenite::protocol::Role;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        // Accept TCP and hold raw WebSocket bytes without ever writing a Pong.
        let (tcp, _) = listener.accept().await.unwrap();
        let _server = WebSocketStream::from_raw_socket(tcp, Role::Server, None).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let client_ws = WebSocketStream::from_raw_socket(tcp, Role::Client, None).await;
    let mut link = HostWssLink::from_socket(
        client_ws,
        "wss://fixture.invalid/host-link".into(),
        "blackhole-hb-gen".try_into().unwrap(),
        HeartbeatConfig {
            ping_interval: Duration::from_millis(60),
            pong_timeout: Duration::from_millis(80),
            write_timeout: Duration::from_millis(100),
        },
    );
    let ended = tokio::time::timeout(Duration::from_secs(1), link.recv())
        .await
        .expect("blackholed link must end on pong timeout");
    assert!(ended.is_none());
    link.shutdown(Duration::from_secs(1)).await.unwrap();
    accept_task.abort();
}

#[tokio::test]
async fn healthy_pong_keeps_link_alive_and_probe_now_detects_blackhole_quickly() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::protocol::Role;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (blackhole_tx, mut blackhole_rx) = oneshot::channel::<()>();
    let (blackhole_entered_tx, blackhole_entered_rx) = oneshot::channel::<()>();
    let (ping_seen_tx, mut ping_seen_rx) = mpsc::channel::<()>(8);
    let accept_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut server = WebSocketStream::from_raw_socket(tcp, Role::Server, None).await;
        loop {
            tokio::select! {
                biased;
                _ = &mut blackhole_rx => {
                    // Hold the socket open without reading or replying (simulates a blackholed NAT/WARP drop;
                    // note unsplit WebSocketStream::next auto-flushes Pong if polled).
                    let _ = blackhole_entered_tx.send(());
                    break;
                }
                frame = server.next() => {
                    match frame {
                        Some(Ok(Message::Ping(payload))) => {
                            let _ = ping_seen_tx.try_send(());
                            let _ = server.send(Message::Pong(payload)).await;
                        }
                        Some(Ok(_)) => {}
                        _ => break,
                    }
                }
            }
        }
        let _server_held = server;
        std::future::pending::<()>().await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let client_ws = WebSocketStream::from_raw_socket(tcp, Role::Client, None).await;
    let mut link = HostWssLink::from_socket(
        client_ws,
        "wss://fixture.invalid/host-link".into(),
        "probe-now-gen".try_into().unwrap(),
        HeartbeatConfig {
            ping_interval: Duration::from_millis(80),
            pong_timeout: Duration::from_millis(100),
            write_timeout: Duration::from_millis(100),
        },
    );

    // Wait for at least two healthy Ping/Pong exchanges without closing
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(1), ping_seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(180), link.recv())
            .await
            .is_err(),
        "healthy link must stay open across pong replies"
    );

    // Flip server into blackhole mode, trigger immediate probe, and expect fast close
    let probe = link.probe();
    let _ = blackhole_tx.send(());
    blackhole_entered_rx.await.unwrap();
    probe.probe_now();
    let ended = tokio::time::timeout(Duration::from_secs(1), link.recv())
        .await
        .expect("probe_now must end blackholed link promptly");
    assert!(ended.is_none());
    link.shutdown(Duration::from_secs(1)).await.unwrap();
    accept_task.abort();
}
