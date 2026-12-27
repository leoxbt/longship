//! Interface tests for `server::detect` (local/LAN-only node detection).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use server::detect::{
    build_targets, detect_local_nodes, detect_targets, electrum_candidate_url, explorer_candidate_urls, is_private_ip, parse_electrum_version_response,
    parse_mempool_tip_height, verify_resolved_private_addrs, CandidateKind, CandidatePreset,
    DetectConfig, DetectTarget, DetectedCandidate, TriedTarget, DEFAULT_PROBE_TIMEOUT,
};
use server::{Place, StartosBoot};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wallet::Network;

#[test]
fn private_ip_guard_accepts_local_and_private_ranges_and_rejects_public_ips() {
    let accepted = [
        "127.0.0.1",
        "127.0.0.5",
        "10.0.3.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.50",
        "169.254.1.10",
        "::1",
        "fc00::1",
        "fd12:3456:789a::5",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.1.50",
    ];
    for raw in accepted {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_private_ip(ip), "{raw} should be accepted as private/local");
    }

    let rejected = [
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "172.15.255.255",
        "172.32.0.1",
        "100.64.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "2606:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:1.1.1.1",
        "::ffff:8.8.8.8",
    ];
    for raw in rejected {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_private_ip(ip), "{raw} must be rejected as non-private");
    }
}

#[test]
fn post_dns_guard_rejects_public_ips_poisoned_dns_and_onion_hosts() {
    let private_addrs: Vec<SocketAddr> = vec![
        "192.168.1.50:50001".parse().unwrap(),
        "[fd12:3456::1]:50001".parse().unwrap(),
    ];
    assert_eq!(
        verify_resolved_private_addrs("umbrel.local", &private_addrs).unwrap(),
        private_addrs
    );

    let loopback: Vec<SocketAddr> = vec!["127.0.0.1:50001".parse().unwrap()];
    assert_eq!(
        verify_resolved_private_addrs("127.0.0.1", &loopback).unwrap(),
        loopback
    );

    let startos: Vec<SocketAddr> = vec!["10.0.3.1:50001".parse().unwrap()];
    assert_eq!(
        verify_resolved_private_addrs("10.0.3.1", &startos).unwrap(),
        startos
    );

    // Public IPs rejected even if presented directly.
    assert!(verify_resolved_private_addrs("1.1.1.1", &["1.1.1.1:50001".parse().unwrap()]).is_err());
    assert!(verify_resolved_private_addrs("8.8.8.8", &["8.8.8.8:50001".parse().unwrap()]).is_err());

    // Poisoned DNS (even mixed with a valid private IP) rejects ALL addresses.
    let mixed: Vec<SocketAddr> = vec![
        "192.168.1.50:50001".parse().unwrap(),
        "1.1.1.1:50001".parse().unwrap(),
    ];
    assert!(verify_resolved_private_addrs("umbrel.local", &mixed).is_err());

    // `.onion` hosts are rejected unconditionally even if synthetic private addrs are supplied.
    assert!(verify_resolved_private_addrs("abcdef123456.onion", &loopback).is_err());
    assert!(verify_resolved_private_addrs("ABCDEF.ONION.", &loopback).is_err());

    // Empty resolution rejected.
    assert!(verify_resolved_private_addrs("umbrel.local", &[]).is_err());
}

#[test]
fn electrum_version_parser_extracts_server_banner_and_rejects_non_electrum() {
    assert_eq!(
        parse_electrum_version_response(r#"{"jsonrpc":"2.0","id":1,"result":["electrs/0.10.0","1.4"]}"#)
            .unwrap(),
        "electrs/0.10.0"
    );
    assert_eq!(
        parse_electrum_version_response(r#"{"id":1,"result":["Fulcrum 1.11.0","1.4"]}"#).unwrap(),
        "Fulcrum 1.11.0"
    );
    assert!(parse_electrum_version_response(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"not found"}}"#).is_err());
    assert!(parse_electrum_version_response(r#"{"jsonrpc":"2.0","id":1,"result":null}"#).is_err());
    assert!(parse_electrum_version_response(r#"{"jsonrpc":"2.0","id":1,"result":[]}"#).is_err());
    assert!(parse_electrum_version_response("HTTP/1.1 400 Bad Request\r\n").is_err());
    assert!(parse_electrum_version_response("").is_err());
}

#[test]
fn mempool_tip_height_parser_accepts_http_200_integer_and_rejects_invalid_responses() {
    assert_eq!(
        parse_mempool_tip_height("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n875420\n")
            .unwrap(),
        875420
    );
    assert_eq!(
        parse_mempool_tip_height("HTTP/1.0 200 OK\r\n\r\n0").unwrap(),
        0
    );
    assert_eq!(
        parse_mempool_tip_height(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n875421\r\n0\r\n\r\n"
        )
        .unwrap(),
        875421
    );
    assert!(parse_mempool_tip_height("HTTP/1.1 404 Not Found\r\n\r\n875420").is_err());
    assert!(parse_mempool_tip_height("HTTP/1.1 200 OK\r\n\r\n<html>mempool</html>").is_err());
    assert!(parse_mempool_tip_height("HTTP/1.1 200 OK\r\n\r\n-1").is_err());
    assert!(parse_mempool_tip_height("HTTP/1.1 200 OK\r\n\r\n").is_err());
    assert!(parse_mempool_tip_height("not http").is_err());
}

#[test]
fn build_targets_covers_startos_network_ports_umbrel_and_private_host_hint() {
    // StartOS configured local node + mainnet + distinct private host_hint.
    let targets = build_targets(&DetectConfig {
        network: Network::Bitcoin,
        electrum_local: true,
        electrum_url: Some("tcp://10.0.3.1:49517".into()),
        offered_url: None,
        host_hint: Some("192.168.1.50".into()),
        timeout: DEFAULT_PROBE_TIMEOUT,
        startos: None,
        place: Place::Elsewhere,
    });
    assert_eq!(
        targets,
        vec![
            DetectTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Startos,
                label: "StartOS".into(),
                host: "10.0.3.1".into(),
                port: 49517,
            },
            DetectTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "This machine".into(),
                host: "127.0.0.1".into(),
                port: 50001,
            },
            DetectTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Umbrel,
                label: "Umbrel".into(),
                host: "umbrel.local".into(),
                port: 50001,
            },
            DetectTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Lan,
                label: "This machine".into(),
                host: "192.168.1.50".into(),
                port: 50001,
            },
            DetectTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Umbrel,
                label: "Umbrel mempool".into(),
                host: "umbrel.local".into(),
                port: 3006,
            },
            DetectTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Localhost,
                label: "Local mempool".into(),
                host: "127.0.0.1".into(),
                port: 3006,
            },
            DetectTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Localhost,
                label: "Local mempool".into(),
                host: "127.0.0.1".into(),
                port: 4080,
            },
            DetectTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Lan,
                label: "Local mempool".into(),
                host: "192.168.1.50".into(),
                port: 3006,
            },
            DetectTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Lan,
                label: "Local mempool".into(),
                host: "192.168.1.50".into(),
                port: 4080,
            },
        ]
    );

    // Saved own node at a non-StartOS private address is labelled "Your node";
    // a distinct loopback host hint (::1) is labelled "This machine" / "Local mempool".
    let own_node = build_targets(&DetectConfig {
        network: Network::Bitcoin,
        electrum_local: true,
        electrum_url: Some("tcp://192.168.1.50:50001".into()),
        offered_url: None,
        host_hint: Some("::1".into()),
        timeout: DEFAULT_PROBE_TIMEOUT,
        startos: None,
        place: Place::Elsewhere,
    });
    assert_eq!(
        own_node[0],
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "Your node".into(),
            host: "192.168.1.50".into(),
            port: 50001,
        }
    );
    assert_eq!(
        own_node[3],
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "This machine".into(),
            host: "::1".into(),
            port: 50001,
        }
    );
    assert_eq!(
        own_node[7],
        DetectTarget {
            kind: CandidateKind::Explorer,
            preset: CandidatePreset::Localhost,
            label: "Local mempool".into(),
            host: "::1".into(),
            port: 3006,
        }
    );

    // Network-matched localhost Electrum ports: Signet 60601, Regtest 60401, Testnet 50001.
    for (network, want_port) in [
        (Network::Signet, 60601u16),
        (Network::Regtest, 60401),
        (Network::Testnet, 50001),
    ] {
        let ts = build_targets(&DetectConfig {
            network,
            electrum_local: false,
            electrum_url: None,
            offered_url: None,
            host_hint: None,
            timeout: DEFAULT_PROBE_TIMEOUT,
            startos: None,
            place: Place::Elsewhere,
        });
        assert_eq!(ts[0].host, "127.0.0.1");
        assert_eq!(ts[0].port, want_port);
    }

    // Public IP, `.onion`, and duplicate `127.0.0.1` / `umbrel.local` host hints are ignored.
    for ignored in ["1.1.1.1", "8.8.8.8", "abc123.onion", "127.0.0.1", "localhost", "umbrel.local"] {
        let ts = build_targets(&DetectConfig {
            network: Network::Bitcoin,
            electrum_local: false,
            electrum_url: None,
            offered_url: None,
            host_hint: Some(ignored.into()),
            timeout: DEFAULT_PROBE_TIMEOUT,
            startos: None,
            place: Place::Elsewhere,
        });
        assert_eq!(ts.len(), 5, "host_hint={ignored} should add zero extra targets");
        assert!(ts.iter().all(|t| t.host != "1.1.1.1" && t.host != "8.8.8.8" && !t.host.ends_with(".onion")));
    }
}

#[tokio::test]
async fn detect_targets_probes_mock_electrum_and_mempool_dedups_and_enforces_timeout() {
    // 1. Mock Electrum server on an ephemeral loopback port; capture the raw wire line
    //    to verify zero wallet data is sent.
    let electrum_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let electrum_port = electrum_listener.local_addr().unwrap().port();
    let (wire_tx, mut wire_rx) = tokio::sync::mpsc::channel::<String>(4);
    tokio::spawn(async move {
        while let Ok((stream, _)) = electrum_listener.accept().await {
            let tx = wire_tx.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let _ = tx.send(line).await;
                    let _ = write_half
                        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[\"electrs/0.10.5\",\"1.4\"]}\n")
                        .await;
                }
            });
        }
    });

    // 2. Mock Mempool/Esplora HTTP server on an ephemeral loopback port.
    let mempool_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mempool_port = mempool_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = mempool_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /api/blocks/tip/height HTTP/") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n875420")
                        .await;
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
                }
            });
        }
    });

    // 3. Stalling tarpit listener: accepts TCP and never writes back.
    let tarpit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tarpit_port = tarpit_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((_stream, _)) = tarpit_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });

    let targets = vec![
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "Your node".into(),
            host: "127.0.0.1".into(),
            port: electrum_port,
        },
        // Duplicate of the same Electrum server via "localhost" — must be answered in `tried`
        // and deduplicated to 1 candidate.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "This machine".into(),
            host: "localhost".into(),
            port: electrum_port,
        },
        DetectTarget {
            kind: CandidateKind::Explorer,
            preset: CandidatePreset::Localhost,
            label: "Local mempool".into(),
            host: "127.0.0.1".into(),
            port: mempool_port,
        },
        // Tarpit must time out quickly without hanging, reported as answered: false.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "This machine".into(),
            host: "127.0.0.1".into(),
            port: tarpit_port,
        },
        // Public IP and `.onion` must be rejected cleanly before connecting (in neither list).
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Lan,
            label: "This machine".into(),
            host: "1.1.1.1".into(),
            port: 50001,
        },
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Lan,
            label: "This machine".into(),
            host: "example123456.onion".into(),
            port: 50001,
        },
    ];

    let started = Instant::now();
    let report = detect_targets(targets, Duration::from_millis(250)).await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(1200),
        "tarpit should be bounded by timeout, took {elapsed:?}"
    );
    assert_eq!(
        report.candidates,
        vec![
            DetectedCandidate {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "Your node".into(),
                url: format!("tcp://127.0.0.1:{electrum_port}"),
                local: true,
                note: "electrs/0.10.5".into(),
                link_url: None,
            },
            DetectedCandidate {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Localhost,
                label: "Local mempool".into(),
                url: format!("http://127.0.0.1:{mempool_port}"),
                local: true,
                note: "block 875,420".into(),
                link_url: Some(format!("http://127.0.0.1:{mempool_port}")),
            },
        ]
    );
    assert_eq!(
        report.tried,
        vec![
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "Your node".into(),
                address: format!("127.0.0.1:{electrum_port}"),
                answered: true,
            },
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "This machine".into(),
                address: format!("localhost:{electrum_port}"),
                answered: true,
            },
            TriedTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Localhost,
                label: "Local mempool".into(),
                address: format!("127.0.0.1:{mempool_port}"),
                answered: true,
            },
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "This machine".into(),
                address: format!("127.0.0.1:{tarpit_port}"),
                answered: false,
            },
        ]
    );

    // Wire check: Electrum received ONLY a server.version handshake (zero wallet data).
    let wire_line = wire_rx.recv().await.expect("electrum probe sent a request");
    let parsed: serde_json::Value = serde_json::from_str(wire_line.trim()).unwrap();
    assert_eq!(parsed["method"], "server.version");
    assert_eq!(parsed["params"], serde_json::json!(["longship", "1.4"]));
}

#[tokio::test]
async fn detect_targets_formats_resolved_name_note_ipv6_address_and_other_no_answers() {
    // Mock Electrum server answering with a banner.
    let electrum_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let electrum_port = electrum_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = electrum_listener.accept().await {
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let _ = write_half
                        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[\"electrs 0.10.5\",\"1.4\"]}\n")
                        .await;
                }
            });
        }
    });

    // Listener that replies with a wrong answer (HTTP 404) for both Electrum and Explorer probes.
    let wrong_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wrong_port = wrong_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = wrong_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
            });
        }
    });

    // Closed ephemeral IPv6 loopback port (refused connection).
    let ipv6_closed_port = {
        let l = TcpListener::bind("[::1]:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let targets = vec![
        // Resolved from a name (other than literal "localhost") -> note appends ` · <host>`.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Umbrel,
            label: "Umbrel".into(),
            host: "localhost.".into(),
            port: electrum_port,
        },
        // Wrong answer on Electrum and Explorer ports -> tried, answered: false.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "This machine".into(),
            host: "127.0.0.1".into(),
            port: wrong_port,
        },
        DetectTarget {
            kind: CandidateKind::Explorer,
            preset: CandidatePreset::Localhost,
            label: "Local mempool".into(),
            host: "127.0.0.1".into(),
            port: wrong_port,
        },
        // IPv6 host appears bracketed in `tried.address` and is answered: false on refusal.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Localhost,
            label: "This machine".into(),
            host: "::1".into(),
            port: ipv6_closed_port,
        },
        // Unresolved name -> tried, answered: false.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Umbrel,
            label: "Umbrel".into(),
            host: "does-not-exist.invalid".into(),
            port: 50001,
        },
        // Public IPv6 address -> refused before any connection, in neither list.
        DetectTarget {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Lan,
            label: "This machine".into(),
            host: "2606:4700::1111".into(),
            port: 50001,
        },
    ];

    let report = detect_targets(targets, Duration::from_millis(500)).await;

    assert_eq!(
        report.candidates,
        vec![DetectedCandidate {
            kind: CandidateKind::Electrum,
            preset: CandidatePreset::Umbrel,
            label: "Umbrel".into(),
            url: format!("tcp://127.0.0.1:{electrum_port}"),
            local: true,
            note: "electrs 0.10.5 · localhost.".into(),
            link_url: None,
        }]
    );
    assert_eq!(
        report.tried,
        vec![
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Umbrel,
                label: "Umbrel".into(),
                address: format!("localhost.:{electrum_port}"),
                answered: true,
            },
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "This machine".into(),
                address: format!("127.0.0.1:{wrong_port}"),
                answered: false,
            },
            TriedTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Localhost,
                label: "Local mempool".into(),
                address: format!("127.0.0.1:{wrong_port}"),
                answered: false,
            },
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Localhost,
                label: "This machine".into(),
                address: format!("[::1]:{ipv6_closed_port}"),
                answered: false,
            },
            TriedTarget {
                kind: CandidateKind::Electrum,
                preset: CandidatePreset::Umbrel,
                label: "Umbrel".into(),
                address: "does-not-exist.invalid:50001".into(),
                answered: false,
            },
        ]
    );
}

/// On StartOS the fixed targets (`127.0.0.1`, `umbrel.local`, the page's host) can never
/// answer: only the saved own node and the Mempool the wrapper named are tried.
#[test]
fn build_targets_on_startos_yields_the_saved_node_and_the_startos_mempool_only() {
    let saved_node = DetectTarget {
        kind: CandidateKind::Electrum,
        preset: CandidatePreset::Startos,
        label: "StartOS".into(),
        host: "10.0.3.1".into(),
        port: 49517,
    };
    let targets = build_targets(&DetectConfig {
        network: Network::Bitcoin,
        electrum_local: true,
        electrum_url: Some("tcp://10.0.3.1:49517".into()),
        offered_url: None,
        host_hint: Some("192.168.1.50".into()),
        timeout: DEFAULT_PROBE_TIMEOUT,
        startos: Some(StartosBoot {
            mempool: Some("http://10.0.3.1:49720".into()),
            mempool_link: Some("https://mempool.local/".into()),
        }),
        place: Place::Elsewhere,
    });
    assert_eq!(
        targets,
        vec![
            saved_node.clone(),
            DetectTarget {
                kind: CandidateKind::Explorer,
                preset: CandidatePreset::Startos,
                label: "StartOS mempool".into(),
                host: "10.0.3.1".into(),
                port: 49720,
            },
        ]
    );

    // Newer StartOS versions name the bridge: the same two, under that name.
    let by_name = build_targets(&DetectConfig {
        network: Network::Bitcoin,
        electrum_local: true,
        electrum_url: Some("tcp://startos.internal:49517".into()),
        offered_url: None,
        host_hint: None,
        timeout: DEFAULT_PROBE_TIMEOUT,
        startos: Some(StartosBoot { mempool: Some("http://startos.internal:49720".into()), mempool_link: None }),
        place: Place::Elsewhere,
    });
    assert_eq!(
        by_name.iter().map(|t| (t.preset, t.label.as_str(), t.host.as_str(), t.port)).collect::<Vec<_>>(),
        vec![
            (CandidatePreset::Startos, "StartOS", "startos.internal", 49517),
            (CandidatePreset::Startos, "StartOS mempool", "startos.internal", 49720),
        ]
    );

    // No Mempool flag: the saved node only.
    let targets = build_targets(&DetectConfig {
        network: Network::Bitcoin,
        electrum_local: true,
        electrum_url: Some("tcp://10.0.3.1:49517".into()),
        offered_url: None,
        host_hint: Some("192.168.1.50".into()),
        timeout: DEFAULT_PROBE_TIMEOUT,
        startos: Some(StartosBoot::default()),
        place: Place::Elsewhere,
    });
    assert_eq!(targets, vec![saved_node]);

    // A custom server (no saved own node) and no Mempool: nothing to try.
    let targets = build_targets(&DetectConfig {
        network: Network::Bitcoin,
        electrum_local: false,
        electrum_url: Some("ssl://electrum.example.onion:50002".into()),
        offered_url: None,
        host_hint: None,
        timeout: DEFAULT_PROBE_TIMEOUT,
        startos: Some(StartosBoot::default()),
        place: Place::Elsewhere,
    });
    assert_eq!(targets, vec![]);
}

/// The vault saved the box's node at a port it has no more: the address the box offers now is
/// tried too, so detection finds the node the page offers.
#[test]
fn build_targets_on_startos_also_tries_the_box_s_node_at_its_new_address() {
    let at = |offered: &str| {
        build_targets(&DetectConfig {
            network: Network::Bitcoin,
            electrum_local: true,
            electrum_url: Some("tcp://10.0.3.1:50001".into()),
            offered_url: Some(offered.into()),
            host_hint: None,
            timeout: DEFAULT_PROBE_TIMEOUT,
            startos: Some(StartosBoot::default()),
            place: Place::Elsewhere,
        })
        .into_iter()
        .map(|t| (t.kind, t.preset, t.label, t.host, t.port))
        .collect::<Vec<_>>()
    };
    let node = |host: &str, port| (CandidateKind::Electrum, CandidatePreset::Startos, "StartOS".to_string(), host.to_string(), port);
    assert_eq!(at("tcp://10.0.3.1:50011"), vec![node("10.0.3.1", 50001), node("10.0.3.1", 50011)]);
    assert_eq!(at("tcp://startos.internal:50011"), vec![node("10.0.3.1", 50001), node("startos.internal", 50011)]);
}

/// In the Docker version `127.0.0.1` is the container and `umbrel.local` does not resolve:
/// the user's computer is tried by Docker's name for it, for a node and for a Mempool, and a
/// loopback address never.
#[test]
fn build_targets_in_the_docker_version_tries_this_computer_by_its_docker_name() {
    let at = |network, saved: Option<&str>, hint: &str| {
        build_targets(&DetectConfig {
            network,
            electrum_local: saved.is_some(),
            electrum_url: saved.map(str::to_string),
            offered_url: None,
            host_hint: Some(hint.into()),
            timeout: DEFAULT_PROBE_TIMEOUT,
            startos: None,
            place: Place::DockerVersion,
        })
        .into_iter()
        .map(|t| (t.kind, t.preset, t.label, format!("{}:{}", t.host, t.port)))
        .collect::<Vec<_>>()
    };
    let node = |label: &str, address: &str| (CandidateKind::Electrum, CandidatePreset::Localhost, label.to_string(), address.to_string());
    let mempool = |address: &str| (CandidateKind::Explorer, CandidatePreset::Localhost, "Mempool on this computer".to_string(), address.to_string());
    let mempools = [mempool("host.docker.internal:3006"), mempool("host.docker.internal:4080")];
    let with_mempools = |nodes: &[_]| [nodes, &mempools[..]].concat();
    let here = node("This computer", "host.docker.internal:50001");
    for hint in ["127.0.0.1", "localhost", "127.0.0.2", "::1", "umbrel.local"] {
        assert_eq!(at(Network::Bitcoin, None, hint), with_mempools(std::slice::from_ref(&here)), "{hint}");
    }
    assert_eq!(at(Network::Signet, None, "127.0.0.1"), with_mempools(&[node("This computer", "host.docker.internal:60601")]));
    // A saved own node elsewhere is tried beside it; one saved at loopback, by a vault from
    // another installation, is not.
    assert_eq!(at(Network::Bitcoin, Some("tcp://192.168.1.9:50001"), "127.0.0.1"), with_mempools(&[node("Your node", "192.168.1.9:50001"), here.clone()]));
    assert_eq!(at(Network::Bitcoin, Some("tcp://host.docker.internal:50001"), "127.0.0.1"), with_mempools(&[node("Your node", "host.docker.internal:50001")]));
    assert_eq!(at(Network::Bitcoin, Some("tcp://127.0.0.1:50009"), "127.0.0.1"), with_mempools(&[here]));
}

/// A browser cannot open Docker's name for the computer, so a Mempool found there has two
/// addresses. Every other explorer is opened where it was asked.
#[test]
fn a_mempool_on_this_computer_is_asked_by_the_docker_name_and_opened_at_localhost() {
    let at = |host: &str, addr: &str| {
        let (url, link) = explorer_candidate_urls(host, addr.parse().unwrap());
        [url, link]
    };
    assert_eq!(at("host.docker.internal", "192.168.65.254:3006"), ["http://host.docker.internal:3006", "http://localhost:3006"]);
    assert_eq!(at("host.docker.internal", "[fdc4:f303:9324::254]:4080"), ["http://host.docker.internal:4080", "http://localhost:4080"]);
    assert_eq!(at("umbrel.local", "192.168.1.50:3006"), ["http://umbrel.local:3006", "http://umbrel.local:3006"]);
    assert_eq!(at("127.0.0.1", "127.0.0.1:4080"), ["http://127.0.0.1:4080", "http://127.0.0.1:4080"]);
    assert_eq!(at("startos.internal", "10.0.3.1:49720"), ["http://10.0.3.1:49720", "http://10.0.3.1:49720"]);
}

/// A node that answered is reported at the address it was reached at, except by one of the two
/// accepted names: the vault saves the name, and only the same address reads as the one in use.
#[test]
fn a_found_node_keeps_an_accepted_name_and_no_other() {
    let at = |host: &str, addr: &str| electrum_candidate_url(host, addr.parse().unwrap());
    assert_eq!(at("startos.internal", "10.0.3.1:49517"), "tcp://startos.internal:49517");
    assert_eq!(at("10.0.3.1", "10.0.3.1:49517"), "tcp://10.0.3.1:49517");
    assert_eq!(at("host.docker.internal", "192.168.65.254:50001"), "tcp://host.docker.internal:50001");
    assert_eq!(at("umbrel.local", "192.168.1.50:50001"), "tcp://192.168.1.50:50001");
    assert_eq!(at("localhost", "[::1]:50001"), "tcp://[::1]:50001");
}

/// A listener standing in for Mempool: answers every request with tip height `height`.
async fn spawn_mock_mempool(height: u64) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = height.to_string();
                let _ = stream
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
                    .await;
            });
        }
    });
    port
}

/// The StartOS Mempool is probed at the bridge address the wrapper named and offered with
/// the address a browser can open beside it; nothing else is tried.
#[tokio::test]
async fn detect_on_startos_finds_the_startos_mempool_with_its_browser_link() {
    let mempool_port = spawn_mock_mempool(890_000).await;
    let config = |mempool_link: Option<&str>| DetectConfig {
        network: Network::Bitcoin,
        electrum_local: false,
        electrum_url: None,
        offered_url: None,
        host_hint: Some("192.168.1.50".into()),
        timeout: Duration::from_millis(500),
        startos: Some(StartosBoot {
            mempool: Some(format!("http://127.0.0.1:{mempool_port}")),
            mempool_link: mempool_link.map(str::to_string),
        }),
        place: Place::Elsewhere,
    };

    let report = detect_local_nodes(&config(Some("https://mempool-abc.local/"))).await;
    assert!(report.startos);
    assert_eq!(
        report.candidates,
        vec![DetectedCandidate {
            kind: CandidateKind::Explorer,
            preset: CandidatePreset::Startos,
            label: "StartOS mempool".into(),
            url: format!("http://127.0.0.1:{mempool_port}"),
            local: true,
            note: "block 890,000".into(),
            link_url: Some("https://mempool-abc.local/".into()),
        }]
    );
    assert_eq!(
        report.tried,
        vec![TriedTarget {
            kind: CandidateKind::Explorer,
            preset: CandidatePreset::Startos,
            label: "StartOS mempool".into(),
            address: format!("127.0.0.1:{mempool_port}"),
            answered: true,
        }]
    );

    // No browser address from the wrapper: the candidate has no link, never the bridge address.
    let report = detect_local_nodes(&config(None)).await;
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(report.candidates[0].link_url, None);
    assert_eq!(
        serde_json::to_value(&report.candidates[0]).unwrap()["link_url"],
        serde_json::Value::Null
    );

    // Off StartOS the report says so.
    let report = detect_targets(vec![], Duration::from_millis(100)).await;
    assert!(!report.startos);
}
