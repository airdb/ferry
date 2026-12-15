//! End-to-end integration tests for:
//! - RFC 21: `ferry-fcgen` (`FakeCertGenerator` + `CertAgent` remote UDS + `Singleflight` + guardrails)
//! - RFC 22: `ferry-keyless` (`KeylessSigningKey` + `KeylessServerEngine` + real TLS 1.3 handshake + Anti-Oracle ACL)

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ferry_config::{
    CertificateConfig, EgressCertAgentConfig, IngressKeylessConfig, ListenerConfig,
};
use ferry_tls::{
    build_tls_acceptor_with_keyless, read_framed_json, write_framed_json, CertAgent,
    CertAgentError, FakeCertGenerator, FakeCertPolicy, FcgenSignRequest, KeylessSecurityPolicy,
    KeylessServerEngine, KeylessSignRequest, LocalRootCa, UpstreamTlsConnector, UpstreamTlsSpec,
    TLS13_SERVER_CERT_VERIFY_PREFIX,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_fcgen_remote_uds_singleflight_and_guardrails() {
    let ca = Arc::new(LocalRootCa::generate("fcgen-test-ca").unwrap());
    let gen = Arc::new(FakeCertGenerator::new(
        Arc::clone(&ca),
        FakeCertPolicy {
            leaf_ttl_secs: 600,
            not_before_skew_secs: 60,
            allow_wildcards: false,
            protect_apple_services: true,
            deny_domains: vec!["forbidden.internal".into()],
        },
    ));

    let sock_path = std::env::temp_dir().join(format!(
        "ferry-fcgen-test-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    let srv_gen = Arc::clone(&gen);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let g = Arc::clone(&srv_gen);
            tokio::spawn(async move {
                while let Ok(req) = read_framed_json::<_, FcgenSignRequest>(&mut stream).await {
                    let resp = g.handle_wire_request(&req);
                    if write_framed_json(&mut stream, &resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let cfg = EgressCertAgentConfig {
        mode: "remote".into(),
        transport: "uds".into(),
        endpoints: vec![format!("unix://{}", sock_path.display())],
        timeout_ms: 2000,
        cache_capacity: 64,
        negative_cache_secs: 10,
        on_error: "fail_closed".into(),
        ..Default::default()
    };
    let agent = CertAgent::from_config(&cfg, None).unwrap();

    // Fan out 16 concurrent fetches for the exact same uncached SNI to verify Singleflight coalescing.
    let mut handles = Vec::new();
    for _ in 0..16 {
        let a = Arc::clone(&agent);
        handles.push(tokio::spawn(async move {
            a.fetch("api.openai.com").await.unwrap()
        }));
    }
    for h in handles {
        let ck = h.await.unwrap();
        assert!(!ck.cert.is_empty());
    }
    let (_hits, misses, merged, errs) = agent.stats();
    assert_eq!(errs, 0);
    assert!(
        misses <= 2,
        "expected singleflight to coalesce 16 concurrent fetches, got misses={misses}"
    );
    assert!(
        merged >= 1,
        "expected singleflight_merged >= 1, got merged={merged}"
    );

    // Subsequent fetch hits L1 cache directly.
    let _ = agent.fetch("api.openai.com").await.unwrap();
    let (hits_after, _, _, _) = agent.stats();
    assert!(hits_after >= 1);

    // Guardrail 1: Apple pinned domain must be denied by fcgen.
    let apple_err = agent.fetch("p12-caldav.icloud.com").await.unwrap_err();
    assert!(matches!(apple_err, CertAgentError::Denied(_)));
    assert_eq!(apple_err.reason_code(), "EGR_MITM_CERT_DENIED");

    // Guardrail 2: Wildcard minting must be denied by default.
    let wild_err = agent.fetch("*.evil.example").await.unwrap_err();
    assert!(matches!(wild_err, CertAgentError::Denied(_)));

    server_task.abort();
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_keyless_ssl_e2e_tls13_handshake_and_anti_oracle() {
    let tmp = std::env::temp_dir().join(format!("ferry-keyless-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);

    // 1. Mint a Root CA + production leaf cert for `api.bank.local`
    let ca = LocalRootCa::generate("bank-root-ca").unwrap();
    let leaf = ca.issue_leaf(&["api.bank.local".into()]).unwrap();

    let ca_crt_path = tmp.join("ca.crt");
    let leaf_crt_path = tmp.join("bank.crt");
    let leaf_key_path = tmp.join("bank.key");
    std::fs::write(&ca_crt_path, ca.cert_pem()).unwrap();
    std::fs::write(&leaf_crt_path, &leaf.cert_pem).unwrap();
    std::fs::write(&leaf_key_path, &leaf.key_pem).unwrap();

    // 2. Start core-zone KeylessServerEngine holding the private key
    let mut engine = KeylessServerEngine::new(KeylessSecurityPolicy::default());
    engine
        .register_pem_key_file(
            "bank-prod-ecdsa",
            leaf_key_path.to_str().unwrap(),
            vec![],
        )
        .unwrap();
    let engine = Arc::new(engine);

    // Verify Anti-Oracle guardrail: arbitrary message without TLS 1.3 prefix MUST be rejected.
    let oracle_resp = engine.handle_wire_request(
        Some("edge-pop-hk-01"),
        &KeylessSignRequest {
            key_id: "bank-prod-ecdsa".into(),
            scheme: "ecdsa_nistp256_sha256".into(),
            message_b64: BASE64.encode(b"arbitrary-non-tls-payload"),
        },
    );
    assert!(!oracle_resp.ok);
    assert_eq!(
        oracle_resp.error_code.as_deref(),
        Some("ING_TLS_KEYLESS_DENIED")
    );

    // Verify Client CN ACL enforcement on a restricted key.
    let mut acl_engine = KeylessServerEngine::new(KeylessSecurityPolicy::default());
    acl_engine
        .register_pem_key_file(
            "bank-acl-key",
            leaf_key_path.to_str().unwrap(),
            vec!["edge-pop-hk-*".into()],
        )
        .unwrap();
    let mut valid_tls13_msg = TLS13_SERVER_CERT_VERIFY_PREFIX.to_vec();
    valid_tls13_msg.extend_from_slice(&[0xab; 32]);
    let denied_acl = acl_engine.handle_wire_request(
        Some("edge-pop-us-01"),
        &KeylessSignRequest {
            key_id: "bank-acl-key".into(),
            scheme: "ecdsa_nistp256_sha256".into(),
            message_b64: BASE64.encode(&valid_tls13_msg),
        },
    );
    assert!(!denied_acl.ok);
    let allowed_acl = acl_engine.handle_wire_request(
        Some("edge-pop-hk-07"),
        &KeylessSignRequest {
            key_id: "bank-acl-key".into(),
            scheme: "ecdsa_nistp256_sha256".into(),
            message_b64: BASE64.encode(&valid_tls13_msg),
        },
    );
    assert!(allowed_acl.ok);

    // 3. Expose KeylessServerEngine on a loopback TCP port
    let keyless_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let keyless_addr = keyless_listener.local_addr().unwrap();
    let eng_srv = Arc::clone(&engine);
    let keyless_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = keyless_listener.accept().await else {
                break;
            };
            let e = Arc::clone(&eng_srv);
            tokio::spawn(async move {
                while let Ok(req) = read_framed_json::<_, KeylessSignRequest>(&mut stream).await {
                    let resp = e.handle_wire_request(Some("edge-pop-hk-01"), &req);
                    if write_framed_json(&mut stream, &resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 4. Build Edge Ingress TlsAcceptor with ONLY `bank.crt` (key_path is empty, keyless = true!)
    let mut certs = BTreeMap::new();
    certs.insert(
        "bank_prod".to_string(),
        CertificateConfig {
            domains: vec!["api.bank.local".into()],
            cert_path: leaf_crt_path.to_str().unwrap().to_string(),
            key_path: String::new(),
            keyless: true,
            key_id: Some("bank-prod-ecdsa".into()),
        },
    );
    let listener_cfg = ListenerConfig {
        addr: "127.0.0.1:0".into(),
        protocols: vec!["http1".into(), "http2".into()],
        tls: true,
        auto_tls: Some(false),
        ssl_reject_handshake: false,
        default_cert: Some("bank_prod".into()),
        tls_min_version: Some("1.3".into()),
        client_ca_path: None,
        client_auth: None,
        proxy_protocol: false,
        max_conns: None,
        merge_slashes: true,
        slash_mode: None,
    };
    let keyless_cfg = IngressKeylessConfig {
        endpoints: vec![keyless_addr.to_string()],
        timeout_ms: 2000,
        max_concurrent_handshakes: 32,
        ..Default::default()
    };

    let edge_acceptor =
        build_tls_acceptor_with_keyless(&listener_cfg, &certs, None, Some(&keyless_cfg)).unwrap();

    // 5. Perform two sequential real end-to-end TLS 1.3 handshakes against the Edge POP
    //    to verify both Keyless signing AND persistent connection pooling!
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = edge_listener.accept().await.unwrap();
            let mut tls = edge_acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"PING");
            tls.write_all(b"PONG").await.unwrap();
            tls.flush().await.unwrap();
        }
    });

    for _ in 0..2 {
        let client_tls = UpstreamTlsConnector::build(&UpstreamTlsSpec {
            ca_path: Some(ca_crt_path.to_str().unwrap().to_string()),
            insecure_skip_verify: false,
            sni_override: Some("api.bank.local".into()),
            client_cert_path: None,
            client_key_path: None,
        })
        .unwrap();
        let tcp = tokio::net::TcpStream::connect(edge_addr).await.unwrap();
        let mut tls_client = client_tls
            .connect_stream(tcp, Some("api.bank.local"), &edge_addr.to_string())
            .await
            .unwrap();
        tls_client.write_all(b"PING").await.unwrap();
        tls_client.flush().await.unwrap();
        let mut resp = [0u8; 4];
        tls_client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"PONG");
    }

    // Verify KeylessClient persistent connection pool reused connections directly
    let direct_client = ferry_tls::KeylessClient::from_config(&keyless_cfg).unwrap();
    let _ = direct_client
        .sign_remote(
            "bank-prod-ecdsa",
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            &valid_tls13_msg,
        )
        .await
        .unwrap();
    let _ = direct_client
        .sign_remote(
            "bank-prod-ecdsa",
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            &valid_tls13_msg,
        )
        .await
        .unwrap();
    assert!(
        direct_client.pool_reused_count() >= 1,
        "expected KeylessClient persistent pool reuse >= 1, got {}",
        direct_client.pool_reused_count()
    );

    edge_task.await.unwrap();
    keyless_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}
