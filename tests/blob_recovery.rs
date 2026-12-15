use std::{future, sync::Arc, time::Duration};

use oci_client::{
    client::{BlobRecovery, Client, ClientConfig, ClientProtocol},
    errors::{DigestError, OciDistributionError},
    secrets::RegistryAuth,
    transport, Reference,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, Mutex},
};

const POLICY: BlobRecovery = BlobRecovery {
    max_attempts: 3,
    replay_without_ranges: false,
    retry_timeouts: false,
};

const PARTIAL: &str = "200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 6\r\n\r\nabc";
const SUFFIX: &str =
    "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n\r\ndef";
const FULL: &str = "200 OK\r\nContent-Length: 6\r\n\r\nabcdef";

fn test_client() -> Client {
    Client::try_from(ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    })
    .unwrap()
}

fn digest() -> String {
    "sha256:bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721".into()
}

async fn request(socket: &mut TcpStream) -> String {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(socket.read_u8().await.unwrap());
        assert!(headers.len() < 8192);
    }
    String::from_utf8(headers).unwrap().to_ascii_lowercase()
}

async fn serve(responses: impl IntoIterator<Item = &str>) -> (Reference, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reference = format!("{}/fixtures/blob:latest", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let responses = responses.into_iter().map(str::to_owned).collect::<Vec<_>>();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = requests.clone();
    tokio::spawn(async move {
        for response in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            captured.lock().await.push(request(&mut socket).await);
            if !response.is_empty() {
                socket
                    .write_all(format!("HTTP/1.1 {response}").as_bytes())
                    .await
                    .unwrap();
            }
            socket.shutdown().await.unwrap();
        }
    });
    (reference, requests)
}

#[tokio::test]
async fn invalid_expected_digests_fail_before_blob_gets() {
    let transport = tower::service_fn(
        |_: transport::Request| -> future::Ready<Result<transport::Response, std::io::Error>> {
            panic!("unexpected blob GET")
        },
    );
    let client = Client::new_with_transport(ClientConfig::default(), transport);
    let image = "registry.example/fixtures/blob:latest".parse().unwrap();
    for expected in [
        "sha256:abcd".into(),
        format!("sha384:{}", "A".repeat(96)),
        format!("sha512:{}", "x".repeat(128)),
    ] {
        let once = client
            .pull_blob_once(&image, &expected, None, tokio::io::sink())
            .await;
        let recovered = client
            .pull_blob_with_recovery(&image, &expected, None, tokio::io::sink(), POLICY, |_| {
                future::ready(())
            })
            .await;
        let layer = oci_client::manifest::OciDescriptor {
            digest: expected,
            urls: Some(vec!["https://mirror.example/blob".into()]),
            ..Default::default()
        };
        let ordinary = client.pull_blob(&image, &layer, tokio::io::sink()).await;
        let stream = client.pull_blob_stream(&image, &layer).await;
        for err in [
            once.unwrap_err(),
            recovered.unwrap_err(),
            ordinary.unwrap_err(),
            stream.err().unwrap(),
        ] {
            assert!(matches!(
                err,
                OciDistributionError::DigestError(DigestError::InvalidEncoding)
            ));
        }
    }
}

#[tokio::test]
async fn one_shot_checks_size_and_distinct_digest_through_eof() {
    use sha2::{Digest, Sha384};
    let header = format!("sha384:{}", hex::encode(Sha384::digest(b"abcdef")));
    let other = format!("sha384:{}", hex::encode(Sha384::digest(b"other")));
    for (size, claim, succeeds) in [
        (None, &header, true),
        (Some(6), &header, true),
        (Some(5), &header, false),
        (Some(7), &header, false),
        (Some(6), &other, false),
    ] {
        let response = format!(
            "200 OK\r\nAccept-Ranges: bytes\r\nDocker-Content-Digest: {claim}\r\n\r\nabcdef"
        );
        let (image, requests) = serve([response.as_str()]).await;
        let mut bytes = Vec::new();
        let result = test_client()
            .pull_blob_once(&image, &digest(), size, &mut bytes)
            .await;
        assert_eq!(result.is_ok(), succeeds, "{result:?}");
        if succeeds {
            assert_eq!(bytes, b"abcdef");
        }
        assert_eq!(requests.lock().await.len(), 1);
    }
}

#[tokio::test]
async fn one_shot_keeps_terminal_status_when_diagnostics_are_incomplete() {
    for (status, response) in [
        (404, "404 Not Found\r\nContent-Length: 12\r\n\r\nmissing"),
        (410, "410 Gone\r\nContent-Length: 12\r\n\r\ngone"),
    ] {
        let (image, requests) = serve([response]).await;
        let mut bytes = Vec::new();
        let error = test_client()
            .pull_blob_once(&image, &digest(), Some(6), &mut bytes)
            .await
            .unwrap_err();
        assert!(matches!(error, OciDistributionError::RegistryError {
            code, envelope, ..
        } if code == status && envelope.errors.is_empty()));
        assert!(bytes.is_empty());
        assert_eq!(requests.lock().await.len(), 1);
    }
}

#[tokio::test]
async fn range_recovery_uses_authenticated_get_and_preserves_the_digest() {
    let challenge = "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"fixture\"\r\nContent-Length: 0\r\n\r\n";
    let first = "200 OK\r\nAccept-Ranges: bytes\r\nDocker-Content-Digest: sha512:e32ef19623e8ed9d267f657a81944b3d07adbb768518068e88435745564e8d4150a0a703be2a7d88b61e3d390c2bb97e2d4c311fdc69d6b1267f05f59aa920e7\r\nContent-Length: 6\r\n\r\nabc";
    let second = "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n\r\nd";
    let third = "206 Partial Content\r\nContent-Range: bytes 4-5/6\r\nContent-Length: 2\r\n\r\nef";
    let (image, requests) = serve([challenge, first, second, third]).await;
    let client = test_client();
    client
        .store_auth_if_needed(
            image.resolve_registry(),
            &RegistryAuth::Basic("fixture".into(), "fixture".into()),
        )
        .await;
    let mut bytes = Vec::new();
    let mut failures = Vec::new();
    let verified = client
        .pull_blob_with_recovery(&image, &digest(), Some(6), &mut bytes, POLICY, |retry| {
            failures.push((retry.attempt, retry.status));
            future::ready(())
        })
        .await
        .unwrap();

    assert_eq!(verified, 6);
    assert_eq!(bytes, b"abcdef");
    assert_eq!(failures, [(1, None), (2, None)]);
    let requests = requests.lock().await;
    assert_eq!(requests.len(), 4);
    assert!(!requests[0].contains("authorization:"));
    for request in &requests[1..] {
        assert!(request.contains("authorization: basic "));
        assert!(request.contains("accept-encoding: identity\r\n"));
    }
    assert!(requests[2].contains("range: bytes=3-\r\n"));
    assert!(requests[3].contains("range: bytes=4-\r\n"));
}

#[tokio::test]
async fn full_replay_requires_opt_in_and_keeps_one_prefix() {
    const NO_RANGE: &str = "200 OK\r\nContent-Length: 6\r\n\r\nabc";
    const REPLAY_INTERRUPTED_BEFORE_OFFSET: &str = "200 OK\r\nContent-Length: 6\r\n\r\na";
    for replay_without_ranges in [false, true] {
        let (image, requests) = serve([NO_RANGE, REPLAY_INTERRUPTED_BEFORE_OFFSET, FULL]).await;
        let mut bytes = Vec::new();
        let result = test_client()
            .pull_blob_with_recovery(
                &image,
                &digest(),
                None,
                &mut bytes,
                BlobRecovery {
                    replay_without_ranges,
                    ..POLICY
                },
                |_| future::ready(()),
            )
            .await;
        let requests = requests.lock().await;
        if replay_without_ranges {
            result.unwrap();
            assert_eq!(bytes, b"abcdef");
            assert_eq!(requests.len(), 3);
            assert!(requests
                .iter()
                .all(|request| !request.contains("\r\nrange:")));
        } else {
            assert!(result.is_err());
            assert_eq!(requests.len(), 1);
            assert_eq!(bytes, b"abc");
        }
    }
}

#[tokio::test]
async fn terminal_body_and_range_errors_do_not_retry() {
    let wrong_start =
        "206 Partial Content\r\nContent-Range: bytes 2-5/6\r\nContent-Length: 4\r\n\r\ncdef";
    let wrong_total =
        "206 Partial Content\r\nContent-Range: bytes 3-6/7\r\nContent-Length: 4\r\n\r\ndefg";
    let wrong_bytes =
        "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n\r\nxyz";
    let ignored = "200 OK\r\nContent-Length: 6\r\n\r\nabcdef";
    let range_unavailable = "416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n";
    let wrong_digest = "206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nDocker-Content-Digest: sha256:f312795e322c87461a6f3c49e09897c59ca0d5a36245d2a00f08cbc66eee976d\r\nContent-Length: 3\r\n\r\ndef";
    for second in [
        wrong_start,
        wrong_total,
        wrong_bytes,
        ignored,
        range_unavailable,
        wrong_digest,
    ] {
        let (image, requests) = serve([PARTIAL, second]).await;
        let mut bytes = Vec::new();
        let mut waits = 0;
        let result = test_client()
            .pull_blob_with_recovery(&image, &digest(), Some(6), &mut bytes, POLICY, |_| {
                waits += 1;
                future::ready(())
            })
            .await;
        assert!(result.is_err(), "unexpected success for {second}");
        assert_eq!(requests.lock().await.len(), 2);
        assert_eq!(waits, 1);
    }
    let broken_prefix = "200 OK\r\nContent-Length: 6\r\n\r\nxyzdef";
    let (image, _) = serve(["200 OK\r\nContent-Length: 6\r\n\r\nabc", broken_prefix]).await;
    let mut bytes = Vec::new();
    assert!(test_client()
        .pull_blob_with_recovery(
            &image,
            &digest(),
            Some(6),
            &mut bytes,
            BlobRecovery {
                replay_without_ranges: true,
                ..POLICY
            },
            |_| future::ready(()),
        )
        .await
        .is_err());
    assert_eq!(bytes, b"abc");

    for response in [
        "200 OK\r\nContent-Length: 3\r\n\r\nabc",
        "200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 6\r\n\r\nabcdef",
        "403 Forbidden\r\nContent-Length: 9\r\n\r\nforbidden",
        "404 Not Found\r\nContent-Length: 12\r\n\r\nmissing",
    ] {
        let (image, requests) = serve([response]).await;
        let error = test_client()
            .pull_blob_with_recovery(
                &image,
                &digest(),
                Some(6),
                tokio::io::sink(),
                POLICY,
                |_| async { panic!("a terminal response entered the retry loop") },
            )
            .await
            .unwrap_err();
        if response.starts_with("403") {
            assert!(matches!(
                error,
                oci_client::errors::OciDistributionError::ServerError { code: 403, .. }
            ));
        }
        if response.starts_with("404") {
            assert!(matches!(
                error,
                oci_client::errors::OciDistributionError::RequestError(_)
            ));
        }
        assert_eq!(requests.lock().await.len(), 1);
    }
}

#[tokio::test]
async fn retry_before_payload_honors_the_budget_and_exposes_retry_after() {
    let overloaded = "503 Service Unavailable\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n";
    let empty_prefix = "200 OK\r\nContent-Length: 6\r\n\r\n";
    let (image, requests) = serve([overloaded, empty_prefix, FULL]).await;
    let mut retries = Vec::new();
    test_client()
        .pull_blob_with_recovery(
            &image,
            &digest(),
            Some(6),
            tokio::io::sink(),
            POLICY,
            |retry| {
                retries.push(retry);
                future::ready(())
            },
        )
        .await
        .unwrap();
    assert_eq!(retries.len(), 2);
    assert_eq!(
        retries[0].status,
        Some(http::StatusCode::SERVICE_UNAVAILABLE)
    );
    assert_eq!(retries[0].retry_after, Some(Duration::from_secs(7)));
    assert_eq!(retries[1].status, None);
    assert!(requests
        .lock()
        .await
        .iter()
        .all(|request| !request.contains("\r\nrange:")));

    let (image, requests) = serve(["", FULL]).await;
    test_client()
        .pull_blob_with_recovery(
            &image,
            &digest(),
            Some(6),
            tokio::io::sink(),
            POLICY,
            |_| future::ready(()),
        )
        .await
        .unwrap();
    assert_eq!(requests.lock().await.len(), 2);

    for max_attempts in [0, 1, 2] {
        let (image, requests) = serve([overloaded, overloaded, FULL]).await;
        let mut waits = 0;
        assert!(test_client()
            .pull_blob_with_recovery(
                &image,
                &digest(),
                Some(6),
                tokio::io::sink(),
                BlobRecovery {
                    max_attempts,
                    ..POLICY
                },
                |_| {
                    waits += 1;
                    future::ready(())
                },
            )
            .await
            .is_err());
        assert_eq!(requests.lock().await.len(), max_attempts.max(1) as usize);
        assert_eq!(waits, max_attempts.saturating_sub(1));
    }
}

#[tokio::test]
async fn cancellation_drops_the_wait_and_the_inflight_body() {
    let (image, requests) = serve([PARTIAL, SUFFIX]).await;
    let client = test_client();
    let digest = digest();
    let (waited, waiting) = oneshot::channel();
    let mut waited = Some(waited);
    {
        let transfer = client.pull_blob_with_recovery(
            &image,
            &digest,
            Some(6),
            tokio::io::sink(),
            POLICY,
            |_| {
                waited.take().unwrap().send(()).unwrap();
                future::pending()
            },
        );
        tokio::select! {
            _ = waiting => {}
            _ = transfer => panic!("completed while retry wait was pending"),
        }
    }
    assert_eq!(requests.lock().await.len(), 1);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let image: Reference = format!("{}/fixtures/blob:latest", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        socket
            .write_all(format!("HTTP/1.1 {PARTIAL}").as_bytes())
            .await
            .unwrap();
        let mut byte = [0];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
    });
    let (mut consumer, writer) = tokio::io::duplex(6);
    {
        let transfer =
            client.pull_blob_with_recovery(&image, &digest, Some(6), writer, POLICY, |_| async {
                panic!("a stalled body without a timeout entered the retry loop")
            });
        let mut prefix = [0; 3];
        tokio::select! {
            result = consumer.read_exact(&mut prefix) => { result.unwrap(); }
            _ = transfer => panic!("completed before the body ended"),
        }
        assert_eq!(&prefix, b"abc");
    }
    tokio::time::timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn redirected_resume_starts_at_the_registry_without_forwarding_credentials() {
    let (mirror, mirrored) = serve([PARTIAL, SUFFIX]).await;
    let redirect = format!(
        "307 Temporary Redirect\r\nLocation: http://{}/downloads/blob\r\nContent-Length: 0\r\n\r\n",
        mirror.resolve_registry()
    );
    let (registry, original) = serve([redirect.as_str(), redirect.as_str()]).await;
    let client = test_client();
    client
        .store_auth_if_needed(
            registry.resolve_registry(),
            &RegistryAuth::Bearer("fixture".into()),
        )
        .await;
    let mut bytes = Vec::new();
    client
        .pull_blob_with_recovery(&registry, &digest(), Some(6), &mut bytes, POLICY, |_| {
            future::ready(())
        })
        .await
        .unwrap();

    assert_eq!(bytes, b"abcdef");
    let original = original.lock().await;
    let mirrored = mirrored.lock().await;
    assert_eq!(original.len(), 2);
    assert_eq!(mirrored.len(), 2);
    assert!(original
        .iter()
        .all(|request| request.contains("authorization: bearer fixture")));
    assert!(mirrored
        .iter()
        .all(|request| !request.contains("authorization:")));
    assert!(original[1].contains("range: bytes=3-\r\n"));
    assert!(mirrored[1].contains("range: bytes=3-\r\n"));
}

#[tokio::test]
async fn typed_timeout_is_retryable_only_when_selected() {
    use oci_client::transport::{Body, Request};
    use std::sync::atomic::{AtomicUsize, Ordering};

    for retry_timeouts in [false, true] {
        let hits = Arc::new(AtomicUsize::new(0));
        let transport = tower::service_fn({
            let hits = hits.clone();
            move |_: Request| {
                let attempt = hits.fetch_add(1, Ordering::Relaxed);
                async move {
                    if attempt == 0 {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "read timed out",
                        ))
                    } else {
                        Ok(http::Response::new(Body::from_bytes("abcdef")))
                    }
                }
            }
        });
        let image: Reference = "registry.example/fixtures/blob:latest".parse().unwrap();
        let result = Client::new_with_transport(ClientConfig::default(), transport)
            .pull_blob_with_recovery(
                &image,
                &digest(),
                Some(6),
                tokio::io::sink(),
                BlobRecovery {
                    retry_timeouts,
                    ..POLICY
                },
                |_| future::ready(()),
            )
            .await;
        assert_eq!(result.is_ok(), retry_timeouts);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            if retry_timeouts { 2 } else { 1 }
        );
    }
}

#[test]
fn retry_after_accepts_dates_and_seconds_and_ignores_invalid_hints() {
    use oci_client::client::parse_retry_after;
    assert_eq!(parse_retry_after(" 12 "), Some(Duration::from_secs(12)));
    for past in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(parse_retry_after(past), Some(Duration::ZERO));
    }
    assert_eq!(parse_retry_after("later"), None);
}

#[tokio::test]
async fn retry_after_http_dates_reach_status_and_body_retries() {
    for hint in [
        "Sun, 06 Nov 2050 08:49:37 GMT",
        "Sunday, 06-Nov-50 08:49:37 GMT",
        "Sun Nov  6 08:49:37 2050",
        "later",
    ] {
        let status = format!("503 Busy\r\nRetry-After: {hint}\r\nContent-Length: 0\r\n\r\n");
        let partial = format!("200 OK\r\nRetry-After: {hint}\r\nContent-Length: 6\r\n\r\n");
        let (image, _) = serve([status.as_str(), partial.as_str(), FULL]).await;
        let mut hints = Vec::new();
        let mut bytes = Vec::new();
        test_client()
            .pull_blob_with_recovery(&image, &digest(), Some(6), &mut bytes, POLICY, |retry| {
                hints.push(retry.retry_after);
                future::ready(())
            })
            .await
            .unwrap();
        assert_eq!(hints.len(), 2);
        for delay in hints {
            if hint == "later" {
                assert_eq!(delay, None);
            } else {
                assert!(delay.is_some_and(|d| !d.is_zero()), "{hint}");
            }
        }
    }
}
