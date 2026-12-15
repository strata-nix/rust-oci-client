use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use http::header::{ACCEPT, AUTHORIZATION, RANGE, WWW_AUTHENTICATE};
use http::{Method, Response, StatusCode};
use oci_client::errors::{DigestError, OciDistributionError as Error};
use oci_client::secrets::RegistryAuth;
use oci_client::token_cache::{RegistryToken, RegistryTokenType};
use oci_client::transport::{self, Body, EffectiveUrl};
use oci_client::{Client, Reference, RegistryOperation};
use tower::service_fn;

const BLOB: &str = "sha256:7b24cf3d897fd680e0258c1c7c23db50a5428581ed1785c08de505c381b4c4b5";
const ANON: RegistryAuth = RegistryAuth::Anonymous;
const MANIFEST: &str = "https://registry.example/v2/cache/manifests/latest";
const BEARER: &str = r#"Bearer realm="https://192.0.2.1/token",service="registry",scope="repository:other:pull,push""#;
const BASIC: &str = "Basic dXNlcjpwYXNz";

fn image() -> Reference {
    "registry.example/cache:latest".parse().unwrap()
}

fn credentials() -> RegistryAuth {
    RegistryAuth::Basic("user".into(), "pass".into())
}

fn registry(
    handler: impl Fn(usize, transport::Request) -> transport::Response + Clone + Send + Sync + 'static,
) -> Client {
    let seen = Arc::new(AtomicUsize::new(0));
    Client::new_with_transport(
        Default::default(),
        service_fn(move |req| {
            let step = seen.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Ok::<_, Infallible>(handler(step, req)))
        }),
    )
}

fn challenge(url: &str, header: &str) -> transport::Response {
    Response::builder()
        .status(401)
        .extension(EffectiveUrl(url.parse().unwrap()))
        .header(WWW_AUTHENTICATE, header)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn public_reads_skip_discovery_even_on_fresh_clients() {
    for _ in 0..2 {
        let client = registry(|step, req| {
            assert!(!req.headers().contains_key(AUTHORIZATION));
            match step {
                0 => {
                    assert_eq!(req.uri(), MANIFEST);
                    assert_eq!(req.headers()[ACCEPT], "application/json");
                    Response::new(Body::from("{}"))
                }
                1 | 2 => {
                    assert_eq!(req.uri().path(), format!("/v2/cache/blobs/{BLOB}"));
                    assert_eq!(
                        req.method(),
                        if step == 1 { Method::HEAD } else { Method::GET }
                    );
                    Response::new(Body::from("blob content"))
                }
                _ => panic!("unexpected request"),
            }
        });
        client
            .pull_manifest_raw(&image(), &ANON, &["application/json"])
            .await
            .unwrap();
        assert!(client.blob_exists(&image(), BLOB).await.unwrap());
        let mut body = Vec::new();
        client.pull_blob(&image(), BLOB, &mut body).await.unwrap();
        assert_eq!(body, b"blob content");
    }
}

#[tokio::test]
async fn raw_manifest_checks_header_encoding_then_distinct_pin_before_header_body() {
    use sha2::Digest as _;
    let pin = format!("sha512:{}", "0".repeat(128));
    let reference = image().clone_with_digest(pin.clone());
    let client = registry(|step, _| {
        let header = match step {
            0 => "sha256:invalid".to_owned(),
            1 => format!("sha256:{}", "0".repeat(64)),
            _ => panic!("unexpected request"),
        };
        Response::builder()
            .header("Docker-Content-Digest", header)
            .body(Body::from("{}"))
            .unwrap()
    });
    assert!(matches!(
        client
            .pull_manifest_raw_with_stored_auth(&reference, &[])
            .await,
        Err(Error::DigestError(DigestError::InvalidEncoding))
    ));
    assert!(matches!(
        client.pull_manifest_raw_with_stored_auth(&reference, &[]).await,
        Err(Error::DigestError(DigestError::VerificationError { expected, actual }))
            if expected == pin && actual == format!("sha512:{}", hex::encode(sha2::Sha512::digest("{}")))
    ));
}

#[tokio::test]
async fn raw_manifest_can_prefer_verified_sha256_without_changing_canonical_digest() {
    use sha2::Digest as _;
    let sha = format!("sha256:{}", hex::encode(sha2::Sha256::digest("{}")));
    let alt = format!("sha384:{}", hex::encode(sha2::Sha384::digest("{}")));
    let other = format!("sha512:{}", hex::encode(sha2::Sha512::digest("{}")));
    let pinned = image().clone_with_digest(sha.clone());
    for (reference, headers, preferred) in [
        (image(), vec![], &sha),
        (image(), vec![&alt, &other, &sha], &sha),
        (image(), vec![&sha, &alt], &sha),
        (pinned.clone(), vec![], &sha),
        (pinned.clone(), vec![&sha], &sha),
        (image().clone_with_digest(alt.clone()), vec![&sha], &sha),
        (pinned, vec![&other, &alt], &sha),
        (image(), vec![&alt], &alt),
    ] {
        let canonical = headers.first().copied().unwrap_or(&sha).clone();
        let headers: Vec<_> = headers.into_iter().cloned().collect();
        let client = registry(move |step, req| {
            assert!(step < 3);
            assert_eq!(req.method(), Method::GET);
            let mut response = Response::builder();
            for value in &headers {
                response = response.header("Docker-Content-Digest", value);
            }
            response.body(Body::from("{}")).unwrap()
        });
        let (_, digest) = client
            .pull_manifest_raw_with_stored_auth(&reference, &[])
            .await
            .unwrap();
        assert_eq!(digest, canonical);
        let (_, digest) = client
            .pull_manifest_raw_preferring_sha256(&reference, &[])
            .await
            .unwrap();
        assert_eq!(&digest, preferred);
        let required = client
            .pull_manifest_raw_requiring_sha256(&reference, &[])
            .await;
        if preferred == &sha {
            assert_eq!(required.unwrap().1, sha);
        } else {
            assert!(matches!(
                required,
                Err(Error::DigestError(DigestError::MissingSha256))
            ));
        }
    }

    let client = registry(move |_, _| {
        Response::builder()
            .header("Docker-Content-Digest", &sha)
            .header(
                "Docker-Content-Digest",
                format!("sha384:{}", "0".repeat(96)),
            )
            .body(Body::from("{}"))
            .unwrap()
    });
    assert!(matches!(
        client
            .pull_manifest_raw_preferring_sha256(&image(), &[])
            .await,
        Err(Error::DigestError(DigestError::VerificationError { .. }))
    ));
    assert!(matches!(
        client
            .pull_manifest_raw_requiring_sha256(&image(), &[])
            .await,
        Err(Error::DigestError(DigestError::VerificationError { .. }))
    ));
}

#[tokio::test]
async fn ordinary_blob_verifies_the_descriptor_and_any_distinct_header() {
    const GOOD: &str = "blob content";
    const OTHER: &str = "other blob content";
    const GOOD_SHA512: &str = concat!(
        "sha512:e057151a678881fbff3ea72fbc5f954c724dac8e72f557b42e5eca8703f7fb1c",
        "0a4e6054c8e97c28d935c16ea7981d4da38a902655929e7c2f13c768664aab60"
    );
    const OTHER_SHA512: &str = concat!(
        "sha512:d8e2c6643570f812a4a24630b63e35b6087890af1ac6ecb369287fb1ed901e5f",
        "a55d36ffa1e34b8dd431d03aafb64ea8f333dece119e04d2da3e940663d29b36"
    );
    const OTHER_SHA256: &str =
        "sha256:24505c810962e72a9dc67bc428ecc39f4e9a2166c5398b7aae547326a24773fe";

    for (header, body, wrong_digest) in [
        (BLOB, GOOD, None),
        (GOOD_SHA512, GOOD, None),
        (BLOB, OTHER, Some(OTHER_SHA256)),
        (OTHER_SHA512, GOOD, Some(GOOD_SHA512)),
    ] {
        let client = registry(move |step, req| {
            assert_eq!(step, 0);
            assert_eq!(req.method(), Method::GET);
            assert_eq!(req.uri().path(), format!("/v2/cache/blobs/{BLOB}"));
            Response::builder()
                .header("Docker-Content-Digest", header)
                .body(Body::from(body))
                .unwrap()
        });
        let mut bytes = Vec::new();
        let result = client.pull_blob(&image(), BLOB, &mut bytes).await;
        assert_eq!(bytes, body.as_bytes());
        if let Some(wrong_digest) = wrong_digest {
            assert!(matches!(
                result.unwrap_err(),
                Error::DigestError(DigestError::VerificationError { expected, actual })
                    if expected == header && actual == wrong_digest
            ));
        } else {
            result.unwrap();
        }

        use futures_util::StreamExt;
        let client = registry(move |_, _| {
            Response::builder()
                .header("Docker-Content-Digest", header)
                .body(Body::from(body))
                .unwrap()
        });
        let mut stream = client.pull_blob_stream(&image(), BLOB).await.unwrap();
        assert_eq!(stream.next().await.unwrap().unwrap(), body.as_bytes());
        if let Some(wrong_digest) = wrong_digest {
            let err = stream.next().await.unwrap().unwrap_err();
            assert!(
                matches!(err.get_ref().unwrap().downcast_ref::<DigestError>(),
                Some(DigestError::VerificationError { expected, actual })
                    if expected == header && actual == wrong_digest)
            );
        }
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
    }
}

#[tokio::test]
async fn full_blob_claim_conflicts_fail_before_body_read() {
    let client = registry(|_, _| {
        let stream = futures_util::stream::poll_fn::<Result<&str, Infallible>, _>(|_| {
            panic!("read body after contradictory digest claims")
        });
        Response::builder()
            .header(
                "Docker-Content-Digest",
                format!("sha256:{}", "0".repeat(64)),
            )
            .body(Body::wrap(reqwest::Body::wrap_stream(stream)))
            .unwrap()
    });
    let mut out = Vec::new();
    for error in [
        client
            .pull_blob(&image(), BLOB, &mut out)
            .await
            .unwrap_err(),
        client.pull_blob_stream(&image(), BLOB).await.err().unwrap(),
        client
            .pull_blob_stream_partial(&image(), BLOB, 2, None)
            .await
            .err()
            .unwrap(),
    ] {
        assert!(
            matches!(error, Error::DigestError(DigestError::VerificationError { expected, .. }) if expected == BLOB)
        );
    }
    assert!(out.is_empty());
}

#[tokio::test]
async fn partial_blob_exposes_distinct_claim_without_verifying_the_suffix() {
    use futures_util::TryStreamExt;
    use oci_client::client::BlobResponse;

    let client = registry(|step, _| {
        let claim = match step {
            0 => BLOB.to_owned(),
            1 => format!("sha512:{}", "0".repeat(128)),
            _ => "sha512:short".into(),
        };
        Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header("Docker-Content-Digest", claim)
            .body(Body::from("content"))
            .unwrap()
    });
    for header in [None, Some(format!("sha512:{}", "0".repeat(128)))] {
        let BlobResponse::Partial(mut stream) = client
            .pull_blob_stream_partial(&image(), BLOB, 5, None)
            .await
            .unwrap()
        else {
            panic!("expected a partial response");
        };
        assert_eq!(stream.digest_header_value, header);
        assert_eq!(stream.try_next().await.unwrap().unwrap(), "content");
        assert!(stream.try_next().await.unwrap().is_none());
    }
    assert!(matches!(
        client
            .pull_blob_stream_partial(&image(), BLOB, 5, None)
            .await,
        Err(Error::DigestError(DigestError::InvalidEncoding))
    ));
}

#[tokio::test]
async fn range_requests_distinguish_partial_claims_from_full_verification() {
    use futures_util::TryStreamExt;
    use oci_client::client::BlobResponse;

    let client = registry(|step, _| {
        Response::builder()
            .status(if step < 1 {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            })
            .body(Body::from("content"))
            .unwrap()
    });
    assert!(matches!(
        client
            .pull_blob_stream_partial(&image(), "sha256:short", 5, None)
            .await,
        Ok(BlobResponse::Partial(_))
    ));
    assert!(matches!(
        client
            .pull_blob_stream_partial(&image(), "unknown:abc", 5, None)
            .await,
        Err(Error::DigestError(DigestError::UnsupportedAlgorithm(_)))
    ));
    assert!(matches!(
        client
            .pull_blob_stream_partial(&image(), "sha256:short", 5, None)
            .await,
        Err(Error::DigestError(DigestError::InvalidEncoding))
    ));
    let BlobResponse::Full(mut stream) = client
        .pull_blob_stream_partial(&image(), BLOB, 5, None)
        .await
        .unwrap()
    else {
        panic!("expected a full response");
    };
    assert_eq!(stream.try_next().await.unwrap().unwrap(), "content");
    assert!(stream.try_next().await.is_err());
}

#[tokio::test]
async fn only_explicit_auth_probes_a_public_registry() {
    let client = registry(|step, req| {
        assert!(!req.headers().contains_key(AUTHORIZATION));
        match step {
            0 => assert_eq!(req.uri().path(), "/v2/"),
            1 => assert_eq!(req.method(), Method::HEAD),
            _ => panic!("redundant request"),
        }
        Response::new(Body::empty())
    });
    client
        .auth(&image(), &ANON, RegistryOperation::Pull)
        .await
        .unwrap();
    assert!(client.blob_exists(&image(), BLOB).await.unwrap());
}

#[tokio::test]
async fn basic_retries_the_same_range_once_and_preserves_terminal_401() {
    let client = registry(|step, req| {
        assert_eq!(req.method(), Method::GET);
        assert_eq!(req.uri().path(), format!("/v2/cache/blobs/{BLOB}"));
        assert_eq!(req.headers()[RANGE], "bytes=2-5");
        assert!(req.headers().contains_key(ACCEPT));
        match step {
            0 => assert!(!req.headers().contains_key(AUTHORIZATION)),
            1 => {
                assert_eq!(req.headers()[AUTHORIZATION], BASIC);
                assert!(req.headers()[AUTHORIZATION].is_sensitive());
            }
            _ => panic!("unbounded retry"),
        }
        challenge(
            &format!("{}?canonical={step}", req.uri()),
            r#"Basic realm="registry""#,
        )
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &credentials())
        .await;
    assert!(
        matches!(client.pull_blob_stream_partial(&image(), BLOB, 2, Some(4)).await,
        Err(Error::UnauthorizedError {url}) if url.ends_with("?canonical=1"))
    );
}

#[tokio::test]
async fn operation_token_is_local_to_client_registry_repository_and_operation() {
    for auth in [ANON, credentials()] {
        let anonymous = auth == ANON;
        let client = registry(move |step, req| match step {
            0 => {
                assert!(!req.headers().contains_key(AUTHORIZATION));
                assert_eq!(req.uri(), MANIFEST);
                challenge(MANIFEST, BEARER)
            }
            1 => {
                assert_eq!(
                    req.uri(),
                    "https://192.0.2.1/token?scope=repository%3Acache%3Apull&service=registry"
                );
                if anonymous {
                    assert!(!req.headers().contains_key(AUTHORIZATION));
                } else {
                    assert_eq!(req.headers()[AUTHORIZATION], BASIC);
                    assert!(req.headers()[AUTHORIZATION].is_sensitive());
                }
                Response::new(Body::from(r#"{"token":"read"}"#))
            }
            2 | 3 => {
                assert_eq!(req.uri(), MANIFEST);
                assert_eq!(req.headers()[AUTHORIZATION], "Bearer read");
                assert!(req.headers()[AUTHORIZATION].is_sensitive());
                Response::new(Body::from("private"))
            }
            4 | 5 => {
                assert!(!req.headers().contains_key(AUTHORIZATION));
                Response::new(Body::from("public"))
            }
            _ => panic!("unexpected request"),
        });
        client
            .tokens
            .insert(
                &image(),
                RegistryOperation::Push,
                RegistryTokenType::Bearer(RegistryToken::Token {
                    token: "write".into(),
                }),
            )
            .await;
        for _ in 0..2 {
            assert_eq!(
                client
                    .pull_manifest_raw(&image(), &auth, &[])
                    .await
                    .unwrap()
                    .0,
                "private"
            );
        }
        for other in [
            "registry.example/other:latest",
            "registry.example:444/cache:latest",
        ] {
            let reference = other.parse().unwrap();
            assert_eq!(
                client
                    .pull_manifest_raw(&reference, &auth, &[])
                    .await
                    .unwrap()
                    .0,
                "public"
            );
        }
    }
}

#[tokio::test]
async fn denied_missing_and_untrusted_challenges_are_terminal() {
    for (status, effective, header) in [
        (403, MANIFEST, BEARER),
        (404, MANIFEST, BEARER),
        (
            401,
            "https://other.example/v2/cache/manifests/latest",
            BEARER,
        ),
        (
            401,
            "https://registry.example:444/v2/cache/manifests/latest",
            BEARER,
        ),
        (
            401,
            "http://registry.example/v2/cache/manifests/latest",
            BEARER,
        ),
        (
            401,
            "https://registry.example/v2/other/manifests/latest",
            r#"Basic realm="registry""#,
        ),
        (401, MANIFEST, r#"Bearer service="missing-realm""#),
        (
            401,
            "https://registry.example/v2/cache/manifests/latest?ns=other",
            BEARER,
        ),
        (401, MANIFEST, "Unknown"),
        (401, MANIFEST, ""),
    ] {
        let client = registry(move |step, req| {
            assert_eq!(step, 0);
            assert_eq!(req.uri(), MANIFEST);
            assert!(!req.headers().contains_key(AUTHORIZATION));
            let mut response = challenge(effective, header);
            *response.status_mut() = StatusCode::from_u16(status).unwrap();
            response
        });
        let err = client
            .pull_manifest_raw(&image(), &credentials(), &[])
            .await
            .unwrap_err();
        match err {
            Error::UnauthorizedError { url } => {
                assert_eq!(status, 401);
                assert_eq!(url, effective);
            }
            Error::ServerError { code, .. } => assert_eq!(code, status),
            _ => panic!("unexpected error: {err}"),
        }
    }
}

#[tokio::test]
async fn unsafe_realms_never_receive_a_request() {
    for realm in [
        "http://registry.example/token",
        "ftp://registry.example/token",
        "https://user@registry.example/token",
        "https://registry.example/token?scope=repository:other:push",
        "https://127.0.0.1/token",
        "https://[::1]/token",
        "https://[::ffff:127.0.0.1]/token",
        "https://[64:ff9b::7f00:1]/token",
        "https://[2002:7f00:1::]/token",
        "https://169.254.169.254/token",
        "https://localhost/token",
    ] {
        let client = registry(move |step, req| {
            assert_eq!(step, 0);
            assert_eq!(req.uri(), MANIFEST);
            assert!(!req.headers().contains_key(AUTHORIZATION));
            challenge(MANIFEST, &format!(r#"Bearer realm="{realm}""#))
        });
        assert!(
            matches!(
                client
                    .pull_manifest_raw(&image(), &credentials(), &[])
                    .await,
                Err(Error::AuthenticationFailure { .. })
            ),
            "{realm}"
        );
    }
}

#[tokio::test]
async fn token_refusal_does_not_become_a_cache_miss_or_anonymous_retry() {
    let client = registry(|step, req| match step {
        0 => challenge(MANIFEST, BEARER),
        1 => {
            assert_eq!(req.uri().host(), Some("192.0.2.1"));
            Response::builder()
                .status(403)
                .body(Body::from("refused"))
                .unwrap()
        }
        _ => panic!("unexpected retry"),
    });
    assert!(
        matches!(client.pull_manifest_raw(&image(), &credentials(), &[]).await,
        Err(Error::AuthenticationFailure { status: 403, reason }) if reason == "refused")
    );
}

#[tokio::test]
async fn no_credentials_without_an_effective_challenge_url() {
    let client = registry(|step, req| {
        assert_eq!(step, 0);
        assert!(!req.headers().contains_key(AUTHORIZATION));
        let mut response = challenge(MANIFEST, BEARER);
        response.extensions_mut().remove::<EffectiveUrl>();
        response
    });
    assert!(matches!(
        client
            .pull_manifest_raw(&image(), &credentials(), &[])
            .await,
        Err(Error::UnauthorizedError { .. })
    ));
}

async fn seed(client: &Client) {
    client
        .tokens
        .insert(
            &image(),
            RegistryOperation::Pull,
            RegistryTokenType::Bearer(RegistryToken::Token {
                token: "old".into(),
            }),
        )
        .await;
}

#[tokio::test]
async fn cached_bearer_refreshes_once_then_reuses_the_replacement() {
    let client = registry(|step, req| match step {
        0 => {
            assert_eq!(req.headers()[AUTHORIZATION], "Bearer old");
            challenge(MANIFEST, BEARER)
        }
        1 => {
            assert_eq!(req.uri().path(), "/token");
            assert_eq!(req.headers()[AUTHORIZATION], BASIC);
            Response::new(Body::from(r#"{"access_token":"new","expires_in":300}"#))
        }
        2 | 3 => {
            assert_eq!(req.uri(), MANIFEST);
            assert_eq!(req.headers()[AUTHORIZATION], "Bearer new");
            Response::new(Body::from("private"))
        }
        _ => panic!("unexpected request"),
    });
    seed(&client).await;
    for _ in 0..2 {
        client
            .pull_manifest_raw(&image(), &credentials(), &[])
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn rejected_replacement_is_terminal_and_does_not_restore_old_token() {
    let client = registry(|step, req| match step {
        0 | 2 => {
            assert_eq!(
                req.headers()[AUTHORIZATION],
                if step == 0 {
                    "Bearer old"
                } else {
                    "Bearer new"
                }
            );
            challenge(MANIFEST, BEARER)
        }
        1 => Response::new(Body::from(r#"{"token":"new"}"#)),
        3 => {
            assert!(!req.headers().contains_key(AUTHORIZATION));
            Response::new(Body::from("public"))
        }
        _ => panic!("unexpected request"),
    });
    seed(&client).await;
    assert!(matches!(
        client
            .pull_manifest_raw(&image(), &credentials(), &[])
            .await,
        Err(Error::UnauthorizedError { .. })
    ));
    let (body, _) = client
        .pull_manifest_raw(&image(), &credentials(), &[])
        .await
        .unwrap();
    assert_eq!(body, "public");
}

#[tokio::test]
async fn cached_token_never_bypasses_challenge_validation_or_downgrades_to_basic() {
    for (effective, challenge_header) in [
        ("https://other.example/v2/cache/manifests/latest", BEARER),
        ("https://registry.example/v2/other/manifests/latest", BEARER),
        (MANIFEST, r#"Bearer realm="http://registry.example/token""#),
        (MANIFEST, r#"Basic realm="registry""#),
    ] {
        let client = registry(move |step, req| {
            assert_eq!(step, 0);
            assert_eq!(req.headers()[AUTHORIZATION], "Bearer old");
            challenge(effective, challenge_header)
        });
        seed(&client).await;
        assert!(matches!(
            client
                .pull_manifest_raw(&image(), &credentials(), &[])
                .await,
            Err(Error::UnauthorizedError { .. } | Error::AuthenticationFailure { .. })
        ));
    }
    let client = registry(|step, _| {
        assert_eq!(step, 0);
        challenge(MANIFEST, BEARER)
    });
    assert!(matches!(
        client
            .pull_manifest_raw(&image(), &RegistryAuth::Bearer("supplied".into()), &[])
            .await,
        Err(Error::UnauthorizedError { .. })
    ));
}

#[tokio::test]
async fn expired_or_unusable_lifetimes_do_not_survive_the_operation() {
    for body in [
        r#"{"token":"read","expires_in":0}"#,
        r#"{"token":"read","expires_in":60,"issued_at":"2000-01-01T00:00:00Z"}"#,
        r#"{"token":"read","expires_in":-1}"#,
        r#"{"token":"read","issued_at":"invalid"}"#,
        r#"{"token":"e30.eyJleHAiOjF9.x","expires_in":300}"#,
        r#"{"token":"bad.!!!.jwt"}"#,
    ] {
        let client = registry(move |step, req| match step {
            0 | 3 => {
                assert!(!req.headers().contains_key(AUTHORIZATION));
                challenge(MANIFEST, BEARER)
            }
            1 | 4 => Response::new(Body::from(body)),
            2 | 5 => {
                assert!(req.headers().contains_key(AUTHORIZATION));
                Response::new(Body::from("private"))
            }
            _ => panic!("unexpected request"),
        });
        for _ in 0..2 {
            client
                .pull_manifest_raw(&image(), &credentials(), &[])
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn explicit_registry_auth_accepts_basic_and_provider_service() {
    for operation in [RegistryOperation::Pull, RegistryOperation::Push] {
        let basic = registry(|step, req| {
            assert_eq!(step, 0);
            challenge(&req.uri().to_string(), r#"Basic realm="registry""#)
        });
        assert_eq!(
            basic
                .auth(&image(), &credentials(), operation)
                .await
                .unwrap(),
            None
        );

        let client = registry(move |step, req| match step {
            0 => {
                assert_eq!(req.uri(), "https://registry.example/v2/");
                challenge(&req.uri().to_string(), BEARER)
            }
            1 => {
                assert_eq!(req.headers()[AUTHORIZATION], BASIC);
                assert!(req.headers()[AUTHORIZATION].is_sensitive());
                let actions = match operation {
                    RegistryOperation::Pull => "pull",
                    RegistryOperation::Push => "pull%2Cpush",
                };
                assert_eq!(req.uri().to_string(),
                    format!("https://192.0.2.1/token?scope=repository%3Acache%3A{actions}&service=registry"));
                Response::new(Body::from(r#"{"token":"fixture"}"#))
            }
            _ => panic!("unexpected request"),
        });
        assert_eq!(
            client
                .auth(&image(), &credentials(), operation)
                .await
                .unwrap()
                .as_deref(),
            Some("fixture")
        );
    }
}

#[tokio::test]
async fn restricted_repository_writes_start_at_upload_and_reuse_push_grant() {
    let client = registry(|step, req| match step {
        0 => {
            assert_eq!(req.method(), Method::POST);
            assert_eq!(req.uri().path(), "/v2/cache/blobs/uploads/");
            assert!(!req.headers().contains_key(AUTHORIZATION));
            challenge(&req.uri().to_string(), BEARER)
        }
        1 => {
            assert_eq!(req.headers()[AUTHORIZATION], BASIC);
            assert!(req
                .uri()
                .query()
                .unwrap()
                .contains("scope=repository%3Acache%3Apull%2Cpush"));
            Response::new(Body::from(r#"{"token":"publish"}"#))
        }
        2 => {
            assert_eq!(req.method(), Method::POST);
            assert_eq!(req.headers()[AUTHORIZATION], "Bearer publish");
            Response::builder()
                .status(202)
                .header("Location", "/v2/cache/blobs/uploads/1")
                .body(Body::empty())
                .unwrap()
        }
        3 | 4 => {
            assert_eq!(req.method(), Method::PUT);
            assert_eq!(req.headers()[AUTHORIZATION], "Bearer publish");
            if step == 4 {
                assert_eq!(req.uri(), MANIFEST);
            }
            Response::builder()
                .status(201)
                .header("Location", "/v2/cache/result")
                .body(Body::empty())
                .unwrap()
        }
        _ => panic!("unexpected request"),
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &credentials())
        .await;
    client.push_blob(&image(), Vec::new(), BLOB).await.unwrap();
    client
        .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn manifest_only_write_answers_basic_once() {
    let client = registry(|step, req| match step {
        0 => challenge(MANIFEST, r#"Basic realm="fixture""#),
        1 => {
            assert_eq!(req.headers()[AUTHORIZATION], BASIC);
            assert_eq!(req.uri(), MANIFEST);
            Response::builder()
                .status(201)
                .header("Location", MANIFEST)
                .body(Body::empty())
                .unwrap()
        }
        _ => panic!("unexpected request"),
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &credentials())
        .await;
    client
        .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn token_refusal_preserves_status_without_displaying_the_body() {
    for code in [401, 503] {
        let client = registry(move |step, _| match step {
            0 => challenge(MANIFEST, BEARER),
            1 => Response::builder()
                .status(code)
                .body(Body::from("private fixture detail"))
                .unwrap(),
            _ => panic!("refused exchange must stop before publication"),
        });
        client
            .store_auth_if_needed(image().resolve_registry(), &credentials())
            .await;
        let error = client
            .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(error, Error::AuthenticationFailure { status, .. } if status == code));
        assert!(error.to_string().contains(&code.to_string()));
        assert!(!error.to_string().contains("private fixture detail"));
    }
}

#[tokio::test]
async fn non_cacheable_resource_grant_authorizes_the_immediate_write() {
    let client = registry(|step, req| match step % 3 {
        0 => {
            assert_eq!(req.uri(), MANIFEST);
            challenge(MANIFEST, BEARER)
        }
        1 => Response::new(Body::from(r#"{"token":"fixture","expires_in":0}"#)),
        2 => {
            assert_eq!(req.method(), Method::PUT);
            assert_eq!(req.headers()[AUTHORIZATION], "Bearer fixture");
            Response::builder()
                .status(201)
                .header("Location", MANIFEST)
                .body(Body::empty())
                .unwrap()
        }
        _ => panic!("unexpected write"),
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &credentials())
        .await;
    for _ in 0..2 {
        client
            .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn upload_session_refreshes_non_cacheable_repository_grants_before_each_body() {
    for (monolithic, anonymous) in [(true, true), (false, true), (true, false), (false, false)] {
        let step = Arc::new(AtomicUsize::new(0));
        let count = step.clone();
        let client = Client::new_with_transport(
            oci_client::client::ClientConfig {
                use_monolithic_push: monolithic,
                ..Default::default()
            },
            service_fn(move |req: transport::Request| {
                let reply = |status| {
                    Response::builder()
                        .status(status)
                        .header("Location", "/v2/cache/blobs/uploads/1")
                        .body(Body::empty())
                        .unwrap()
                };
                let n = step.fetch_add(1, Ordering::Relaxed);
                let per_upload = if monolithic { 5 } else { 7 };
                let response = match 1 + n % per_upload {
                    1 => {
                        assert_eq!(req.method(), Method::POST);
                        assert!(!req.headers().contains_key(AUTHORIZATION));
                        challenge(&req.uri().to_string(), BEARER)
                    }
                    2 | 4 | 6 => {
                        assert_eq!(req.uri().path(), "/token");
                        assert!(req
                            .uri()
                            .query()
                            .unwrap()
                            .contains("scope=repository%3Acache%3Apull%2Cpush"));
                        assert_eq!(req.headers().contains_key(AUTHORIZATION), !anonymous);
                        Response::new(Body::from(format!(
                            r#"{{"token":"fixture-{n}","expires_in":0}}"#
                        )))
                    }
                    3 => {
                        assert_eq!(
                            req.headers()[AUTHORIZATION],
                            format!("Bearer fixture-{}", n - 1)
                        );
                        assert_eq!(req.method(), Method::POST);
                        reply(202)
                    }
                    5 if !monolithic => {
                        assert_eq!(
                            req.headers()[AUTHORIZATION],
                            format!("Bearer fixture-{}", n - 1)
                        );
                        assert_eq!(req.method(), Method::PATCH);
                        reply(202)
                    }
                    5 | 7 => {
                        assert_eq!(
                            req.headers()[AUTHORIZATION],
                            format!("Bearer fixture-{}", n - 1)
                        );
                        assert_eq!(req.method(), Method::PUT);
                        Response::builder()
                            .status(201)
                            .header("Location", "/v2/cache/blobs/1")
                            .header("Docker-Content-Digest", BLOB)
                            .body(Body::empty())
                            .unwrap()
                    }
                    _ => panic!("unexpected operation"),
                };
                std::future::ready(Ok::<_, Infallible>(response))
            }),
        );
        let auth = if anonymous { ANON } else { credentials() };
        client
            .store_auth_if_needed(image().resolve_registry(), &auth)
            .await;
        for _ in 0..2 {
            let body = futures_util::stream::iter([Ok(bytes::Bytes::from_static(b"blob content"))]);
            client
                .push_blob_stream(&image(), body, BLOB, Some(12))
                .await
                .unwrap();
        }
        assert_eq!(
            count.load(Ordering::Relaxed),
            if monolithic { 10 } else { 14 }
        );
    }
}

#[tokio::test]
async fn refusal_diagnostics_are_bounded_and_keep_status() {
    for token in [false, true] {
        let client = registry(move |step, _| match (step, token) {
            (0, true) => challenge(MANIFEST, BEARER),
            (0, false) | (1, true) => Response::builder()
                .status(503)
                .body(Body::from("x".repeat(9000)))
                .unwrap(),
            _ => panic!("unexpected request"),
        });
        client
            .store_auth_if_needed(image().resolve_registry(), &credentials())
            .await;
        let err = client
            .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
            .await
            .unwrap_err();
        match err {
            Error::AuthenticationFailure {
                status: 503,
                reason,
            } if token => assert!(reason.len() < 100),
            Error::ServerError {
                code: 503, message, ..
            } if !token => assert!(message.len() < 100),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn oversized_token_document_stops_before_publication() {
    let client = registry(|step, _| match step {
        0 => challenge(MANIFEST, BEARER),
        1 => Response::new(Body::from(format!(
            r#"{{"token":"fixture","extra":"{}"}}"#,
            "x".repeat(1024 * 1024)
        ))),
        _ => panic!("oversized response must stop the exchange"),
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &credentials())
        .await;
    assert!(matches!(
        client
            .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
            .await,
        Err(Error::TransportError(_))
    ));
}

#[tokio::test]
async fn only_buffered_monolithic_upload_rejects_empty_data_before_post() {
    const EMPTY: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let client = Client::new_with_transport(
        oci_client::client::ClientConfig {
            use_monolithic_push: true,
            ..Default::default()
        },
        service_fn(move |req: transport::Request| {
            let status = match (seen.fetch_add(1, Ordering::Relaxed), req.method()) {
                (0, &Method::POST) => StatusCode::ACCEPTED,
                (1, &Method::PUT) => StatusCode::CREATED,
                (2, &Method::GET) => return std::future::ready(Ok(Response::new(Body::empty()))),
                _ => panic!("unexpected request"),
            };
            assert_eq!(req.headers()["content-length"], "0");
            std::future::ready(Ok::<_, Infallible>(
                Response::builder()
                    .status(status)
                    .header("Location", "/upload")
                    .body(Body::empty())
                    .unwrap(),
            ))
        }),
    );
    client
        .store_auth_if_needed(image().resolve_registry(), &ANON)
        .await;
    assert!(matches!(
        client.push_blob(&image(), Vec::new(), EMPTY).await,
        Err(Error::PushNoDataError)
    ));
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    client
        .push_blob_stream(&image(), futures_util::stream::empty(), EMPTY, Some(0))
        .await
        .unwrap();
    let mut bytes = Vec::new();
    client.pull_blob(&image(), EMPTY, &mut bytes).await.unwrap();
    assert!(bytes.is_empty());
    assert_eq!(requests.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn public_uploads_skip_discovery_and_later_challenges_still_apply() {
    let client = registry(|step, req| {
        let response = |status| {
            Response::builder()
                .status(status)
                .header("Location", "/v2/cache/blobs/uploads/1")
                .body(Body::empty())
                .unwrap()
        };
        match step {
            0 | 2 => {
                assert_eq!(req.method(), Method::POST);
                response(202)
            }
            1 | 3 => {
                assert_eq!(req.method(), Method::PUT);
                response(201)
            }
            4 => {
                assert_eq!(req.uri(), MANIFEST);
                challenge(MANIFEST, r#"Basic realm="fixture""#)
            }
            5 => {
                assert_eq!(req.headers()[AUTHORIZATION], BASIC);
                response(201)
            }
            _ => panic!("extra request"),
        }
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &credentials())
        .await;
    for _ in 0..2 {
        client.push_blob(&image(), Vec::new(), BLOB).await.unwrap();
    }
    client
        .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn availability_compares_declared_representation_when_present() {
    for (status, length, digest, ok) in [
        (200, 3, BLOB, true),
        (200, 4, BLOB, false),
        (200, 3, "sha256:other", false),
        (204, 3, BLOB, false),
        (206, 3, BLOB, false),
    ] {
        let client = registry(move |_, req| {
            assert_eq!(req.method(), Method::HEAD);
            Response::builder()
                .status(status)
                .header("Content-Length", length)
                .header("Docker-Content-Digest", digest)
                .body(Body::empty())
                .unwrap()
        });
        assert_eq!(
            client
                .blob_exists_with_size(&image(), BLOB, Some(3))
                .await
                .is_ok(),
            ok
        );
    }
    let client = registry(|_, _| Response::new(Body::empty()));
    assert!(client
        .blob_exists_with_size(&image(), BLOB, Some(3))
        .await
        .unwrap());
}

#[tokio::test]
async fn resource_challenges_apply_to_listing_digest_and_referrers() {
    for kind in 0..3 {
        let client = registry(move |step, req| {
            if kind == 0 && step == 0 {
                assert_eq!(req.uri().path(), "/v2/");
                return Response::new(Body::empty());
            }
            assert_ne!(req.uri().path(), "/v2/");
            if step == usize::from(kind == 0) {
                return challenge(&req.uri().to_string(), r#"Basic realm="fixture""#);
            }
            assert_eq!(req.headers()[AUTHORIZATION], BASIC);
            match kind {
                0 => {
                    assert!(req.uri().query().unwrap().contains("last=a"));
                    Response::new(Body::from(r#"{"name":"cache","tags":["b"]}"#))
                }
                1 => Response::builder()
                    .header("Docker-Content-Digest", BLOB)
                    .body(Body::empty())
                    .unwrap(),
                _ => Response::new(Body::from(r#"{"schemaVersion":2,"manifests":[]}"#)),
            }
        });
        match kind {
            0 => assert_eq!(
                client
                    .list_tags(&image(), &credentials(), Some(1), Some("a"))
                    .await
                    .unwrap()
                    .tags,
                vec!["b"]
            ),
            1 => assert_eq!(
                client
                    .fetch_manifest_digest(&image(), &credentials())
                    .await
                    .unwrap(),
                BLOB
            ),
            _ => {
                client
                    .store_auth_if_needed(image().resolve_registry(), &credentials())
                    .await;
                assert!(client
                    .pull_referrers(&image().clone_with_digest(BLOB.into()), None)
                    .await
                    .unwrap()
                    .manifests
                    .is_empty());
            }
        }
    }
}

#[tokio::test]
async fn fallback_classifies_large_registry_errors_by_code() {
    for code in ["MANIFEST_UNKNOWN", "DENIED"] {
        let client = registry(move |step, _| {
            let body = if step == 0 {
                Body::empty()
            } else {
                Body::from(
                    serde_json::json!({"errors":[{"code":code,"message":"x".repeat(9000)}]})
                        .to_string(),
                )
            };
            Response::builder().status(404).body(body).unwrap()
        });
        let result = client
            .pull_referrers(&image().clone_with_digest(BLOB.into()), None)
            .await;
        if code == "DENIED" {
            let error = result.unwrap_err();
            assert!(matches!(error, Error::RegistryError { code: 404, .. }));
            assert!(error.to_string().len() < 8192);
        } else {
            assert!(result.unwrap().manifests.is_empty());
        }
    }
}

#[tokio::test]
async fn parallel_publications_share_only_live_grants() {
    for lifetime in [None, Some(60), Some(0)] {
        let grants = Arc::new(AtomicUsize::new(0));
        let g = grants.clone();
        let client = Client::new_with_transport(
            Default::default(),
            service_fn(move |req: transport::Request| {
                let g = g.clone();
                async move {
                    let reply = match req.uri().path() {
                        "/v2/" => panic!("unexpected discovery"),
                        _ if req.method() == Method::PUT
                            && lifetime.is_some()
                            && !req.headers().contains_key(AUTHORIZATION) =>
                        {
                            tokio::task::yield_now().await;
                            challenge(MANIFEST, BEARER)
                        }
                        "/token" => {
                            g.fetch_add(1, Ordering::Relaxed);
                            Response::new(Body::from(
                                serde_json::json!({"access_token":"publish","expires_in":lifetime})
                                    .to_string(),
                            ))
                        }
                        _ => {
                            assert_eq!(req.method(), Method::PUT);
                            assert_eq!(
                                req.headers().contains_key(AUTHORIZATION),
                                lifetime.is_some()
                            );
                            Response::builder()
                                .status(201)
                                .header("Location", MANIFEST)
                                .body(Body::empty())
                                .unwrap()
                        }
                    };
                    Ok::<_, Infallible>(reply)
                }
            }),
        );
        let reference = image();
        client
            .store_auth_if_needed(reference.resolve_registry(), &credentials())
            .await;
        let push =
            || client.push_manifest_raw(&reference, "{}", "application/json".parse().unwrap());
        tokio::try_join!(push(), push()).unwrap();
        let expected = if lifetime == Some(0) { 2 } else { 1 };
        assert_eq!(
            grants.load(Ordering::Relaxed),
            if lifetime.is_some() { expected } else { 0 }
        );
    }
}

#[tokio::test]
async fn digest_uses_verified_get_when_head_is_unsupported() {
    for status in [405, 501] {
        let client = registry(move |step, req| match step {
            0 => {
                assert_eq!(req.method(), Method::HEAD);
                Response::builder()
                    .status(status)
                    .body(Body::empty())
                    .unwrap()
            }
            1 => {
                assert_eq!(req.method(), Method::GET);
                Response::new(Body::from("blob content"))
            }
            _ => panic!("unexpected request"),
        });
        assert_eq!(
            client.fetch_manifest_digest(&image(), &ANON).await.unwrap(),
            BLOB
        );
    }
}

#[tokio::test]
async fn mirror_referrers_keep_namespace_with_filter() {
    let client = registry(|_, req| {
        let url = url::Url::parse(&req.uri().to_string()).unwrap();
        assert_eq!(url.host_str(), Some("mirror.example"));
        let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(query["ns"], "registry.example");
        assert_eq!(query["artifactType"], "application/spdx+json");
        Response::new(Body::from(r#"{"schemaVersion":2,"manifests":[]}"#))
    });
    let mut reference = image().clone_with_digest(BLOB.into());
    reference.set_mirror_registry("mirror.example".into());
    client
        .pull_referrers(&reference, Some("application/spdx+json"))
        .await
        .unwrap();
}

#[tokio::test]
async fn transient_read_keeps_status_when_diagnostics_exceed_budget() {
    let client = registry(|_, _| {
        Response::builder()
            .status(503)
            .header("Retry-After", "1")
            .body(Body::from("maintenance".repeat(1024)))
            .unwrap()
    });
    let error = client
        .pull_manifest_raw(&image(), &ANON, &[])
        .await
        .unwrap_err();
    assert!(matches!(error, Error::ServerError { code: 503, .. }));
    assert!(error.to_string().len() < 8192);
}

#[tokio::test]
async fn refused_discovery_replay_leaves_the_next_push_cold() {
    use oci_client::manifest::{OciManifest, OCI_IMAGE_MEDIA_TYPE};

    for upload in [false, true] {
        let client = registry(move |step, req| match step {
            0 => {
                assert_eq!(
                    req.method(),
                    if upload { Method::POST } else { Method::PUT }
                );
                assert!(!req.headers().contains_key(AUTHORIZATION));
                Response::builder()
                    .status(401)
                    .extension(EffectiveUrl(req.uri().clone()))
                    .body(Body::empty())
                    .unwrap()
            }
            1 => {
                assert_eq!(req.uri().path(), "/v2/");
                challenge(&req.uri().to_string(), BEARER)
            }
            2 => {
                assert_eq!(req.uri().path(), "/token");
                Response::new(Body::from(r#"{"token":"publish"}"#))
            }
            3 => {
                assert_eq!(req.headers()[AUTHORIZATION], "Bearer publish");
                // An initiation without a Location cannot start a session.
                Response::builder()
                    .status(if upload { 202 } else { 403 })
                    .body(Body::empty())
                    .unwrap()
            }
            4 => {
                assert_eq!(req.uri(), MANIFEST);
                assert!(!req.headers().contains_key(AUTHORIZATION));
                assert_eq!(req.headers()["content-type"], OCI_IMAGE_MEDIA_TYPE);
                Response::builder().status(201).body(Body::empty()).unwrap()
            }
            _ => panic!("unexpected replay"),
        });
        let reference = image();
        client
            .store_auth_if_needed(reference.resolve_registry(), &credentials())
            .await;
        let manifest = OciManifest::Image(Default::default());
        if upload {
            assert!(matches!(
                client.push_blob(&reference, "data", BLOB).await,
                Err(Error::RegistryNoLocationError)
            ));
        } else {
            assert!(matches!(
                client.push_manifest(&reference, &manifest).await,
                Err(Error::ServerError { code: 403, .. })
            ));
        }
        client.push_manifest(&reference, &manifest).await.unwrap();
    }
}

#[tokio::test]
async fn manifest_starts_at_resource_and_reuses_push_grant() {
    for (auth, ping_only) in [
        (ANON, false),
        (ANON, true),
        (credentials(), false),
        (credentials(), true),
    ] {
        let client = registry(move |step, req| {
            match step {
                0 => {
                    assert_eq!(req.method(), Method::PUT);
                    assert_eq!(req.uri(), MANIFEST);
                    assert!(!req.headers().contains_key(AUTHORIZATION));
                    if ping_only {
                        return Response::builder()
                            .status(401)
                            .extension(EffectiveUrl(req.uri().clone()))
                            .body(Body::empty())
                            .unwrap();
                    }
                    return challenge(MANIFEST, BEARER);
                }
                1 if ping_only => {
                    assert_eq!(req.uri().path(), "/v2/");
                    return challenge(&req.uri().to_string(), BEARER);
                }
                _ => {}
            }
            match step - usize::from(ping_only) {
                1 => {
                    assert_eq!(req.uri().path(), "/token");
                    assert!(req
                        .uri()
                        .query()
                        .unwrap()
                        .contains("scope=repository%3Acache%3Apull%2Cpush"));
                    Response::new(Body::from(r#"{"token":"publish","expires_in":60}"#))
                }
                2 | 3 => {
                    assert_eq!(req.uri(), MANIFEST);
                    assert_eq!(req.headers()[AUTHORIZATION], "Bearer publish");
                    Response::builder()
                        .status(201)
                        .header("Location", MANIFEST)
                        .body(Body::empty())
                        .unwrap()
                }
                _ => panic!("extra request"),
            }
        });
        client
            .store_auth_if_needed(image().resolve_registry(), &auth)
            .await;
        for _ in 0..2 {
            client
                .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn anonymous_upload_and_manifest_need_no_discovery() {
    let client = registry(|step, req| {
        assert!(!req.headers().contains_key(AUTHORIZATION));
        let status = match step {
            0 => {
                assert_eq!(req.method(), Method::POST);
                assert_eq!(req.headers()["content-length"], "0");
                202
            }
            1 | 2 => {
                assert_eq!(req.method(), Method::PUT);
                assert_eq!(req.uri() == MANIFEST, step == 2);
                201
            }
            _ => panic!("extra request"),
        };
        Response::builder()
            .status(status)
            .header("Location", "/v2/cache/blobs/uploads/1")
            .body(Body::empty())
            .unwrap()
    });
    client
        .store_auth_if_needed(image().resolve_registry(), &ANON)
        .await;
    client.push_blob(&image(), Vec::new(), BLOB).await.unwrap();
    client
        .push_manifest_raw(&image(), "{}", "application/json".parse().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn anonymous_body_refusal_is_terminal() {
    for monolithic in [true, false] {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let client = Client::new_with_transport(
            oci_client::client::ClientConfig {
                use_monolithic_push: monolithic,
                ..Default::default()
            },
            service_fn(move |req: transport::Request| {
                let response = match seen.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        assert_eq!(req.method(), Method::POST);
                        Response::builder()
                            .status(202)
                            .header("Location", "/v2/cache/blobs/uploads/1")
                            .body(Body::empty())
                            .unwrap()
                    }
                    1 => {
                        assert_eq!(
                            req.method(),
                            if monolithic {
                                Method::PUT
                            } else {
                                Method::PATCH
                            }
                        );
                        challenge(&req.uri().to_string(), BEARER)
                    }
                    _ => panic!("unexpected request after body refusal"),
                };
                std::future::ready(Ok::<_, Infallible>(response))
            }),
        );
        client
            .store_auth_if_needed(image().resolve_registry(), &ANON)
            .await;
        let body = futures_util::stream::iter([Ok(bytes::Bytes::from_static(b"blob content"))]);
        assert!(matches!(
            client
                .push_blob_stream(&image(), body, BLOB, Some(12))
                .await,
            Err(Error::ServerError { code: 401, .. })
        ));
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }
}
