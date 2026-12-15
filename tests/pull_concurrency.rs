//! Deterministic overlap at the token endpoint exercises the real registry auth path.
use std::{
    convert::Infallible,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};

use http::{
    header::{AUTHORIZATION, WWW_AUTHENTICATE},
    Method, Response,
};
use oci_client::{
    client::ClientConfig,
    errors::OciDistributionError as Error,
    secrets::RegistryAuth,
    token_cache::{RegistryToken, RegistryTokenType},
    transport::{self, Body, EffectiveUrl},
    Client, Reference, RegistryOperation,
};
use tokio::sync::{Barrier, Semaphore};
use tower::service_fn;

fn image(tag: &str) -> Reference {
    format!("registry.example/cache:{tag}").parse().unwrap()
}
fn credentials() -> RegistryAuth {
    RegistryAuth::Basic("fixture-user".into(), "fixture-password".into())
}
fn challenge(request: &transport::Request, realm: &str, service: &str) -> transport::Response {
    Response::builder()
        .status(401)
        .extension(EffectiveUrl(request.uri().clone()))
        .header(
            WWW_AUTHENTICATE,
            format!(r#"Bearer realm="https://registry.example/{realm}",service="{service}""#),
        )
        .body(Body::empty())
        .unwrap()
}
fn token(value: &str) -> transport::Response {
    Response::new(Body::from(serde_json::json!({"token": value}).to_string()))
}
async fn seed(client: &Client, value: &str) {
    client
        .tokens
        .insert(
            &image("latest"),
            RegistryOperation::Pull,
            RegistryTokenType::Bearer(RegistryToken::Token {
                token: value.into(),
            }),
        )
        .await;
}
async fn read(client: &Client, reference: &Reference) -> Result<(), Error> {
    client
        .pull_manifest_raw(reference, &credentials(), &[])
        .await
        .map(|_| ())
}

// The first grant belongs only to its initiator. Poll both operations into
// that exchange before returning it, then require reuse of the live refresh.
fn refresh_client(next_authorization: Option<&'static str>) -> (Client, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let client = Client::new_with_transport(
        ClientConfig {
            use_monolithic_push: true,
            ..Default::default()
        },
        service_fn(move |req: transport::Request| {
            let step = count.fetch_add(1, SeqCst);
            async move {
                let reply = match step {
                    0 | 2 => {
                        assert_ne!(req.uri().path(), "/v2/");
                        assert!(!req.headers().contains_key(AUTHORIZATION));
                        challenge(&req, "token", "fixture")
                    }
                    1 => {
                        assert_eq!(req.uri().path(), "/token");
                        tokio::task::yield_now().await;
                        Response::new(Body::from(r#"{"token":"initial","expires_in":0}"#))
                    }
                    4 => {
                        assert_eq!(req.uri().path(), "/token");
                        if next_authorization.is_none() {
                            // A bound, non-listening loopback socket refuses the connection.
                            let socket = tokio::net::TcpSocket::new_v4().unwrap();
                            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
                            let url = format!("http://{}/token", socket.local_addr().unwrap());
                            let error = reqwest::Client::builder()
                                .no_proxy()
                                .build()
                                .unwrap()
                                .get(url)
                                .send()
                                .await
                                .unwrap_err();
                            return Err(error);
                        }
                        token("fresh")
                    }
                    3 | 5 | 6 => {
                        let expected = match step {
                            3 => "Bearer initial",
                            5 => {
                                tokio::task::yield_now().await;
                                "Bearer fresh"
                            }
                            _ => next_authorization.unwrap(),
                        };
                        assert_eq!(req.headers()[AUTHORIZATION], expected);
                        let status = match *req.method() {
                            Method::GET => 200,
                            Method::POST => 202,
                            Method::PUT => 201,
                            _ => panic!("unexpected method"),
                        };
                        Response::builder()
                            .status(status)
                            .header("Location", "/upload")
                            .body(Body::from("private"))
                            .unwrap()
                    }
                    _ => panic!("unexpected request"),
                };
                Ok(reply)
            }
        }),
    );
    (client, requests)
}

#[tokio::test]
async fn waiter_refresh_is_reused_by_the_next_read() {
    let (client, requests) = refresh_client(Some("Bearer fresh"));
    let reference = image("latest");
    tokio::try_join!(biased; read(&client, &reference), read(&client, &reference)).unwrap();
    read(&client, &reference).await.unwrap();
    assert_eq!(requests.load(SeqCst), 7);
}

#[tokio::test]
async fn waiter_refresh_preserves_a_newer_grant() {
    let (client, requests) = refresh_client(Some("Bearer newer"));
    let reference = image("latest");
    let (first, second, ()) = tokio::join!(biased;
        read(&client, &reference), read(&client, &reference),
        async {
            tokio::task::yield_now().await;
            // The fresh replay is in progress, but its response has not arrived.
            assert_eq!(requests.load(SeqCst), 6);
            seed(&client, "newer").await;
        }
    );
    first.unwrap();
    second.unwrap();
    read(&client, &reference).await.unwrap();
    assert_eq!(requests.load(SeqCst), 7);
}

#[tokio::test]
async fn waiter_refresh_is_reused_by_the_upload_body() {
    let (client, requests) = refresh_client(Some("Bearer fresh"));
    let reference = image("latest");
    client
        .store_auth_if_needed(reference.resolve_registry(), &credentials())
        .await;
    let digest = "sha256:fa2c8cc4f28176bbeed4b736df569a34c79cd3723e9ec42f9674b4d46ac6b8b8";
    tokio::try_join!(biased;
        client.push_manifest_raw(&reference, "{}", "application/json".parse().unwrap()),
        client.push_blob(&reference, "blob", digest)
    )
    .unwrap();
    assert_eq!(requests.load(SeqCst), 7);
}

#[tokio::test]
async fn waiter_refresh_connection_failure_stays_an_exchange_error() {
    let (client, requests) = refresh_client(None);
    let reference = image("latest");
    let (first, second) =
        tokio::join!(biased; read(&client, &reference), read(&client, &reference));
    first.unwrap();
    let Error::TransportError(source) = second.unwrap_err() else {
        panic!("expected an opaque exchange error");
    };
    assert!(
        matches!(source.downcast_ref::<Arc<Error>>().map(Arc::as_ref), Some(Error::RequestError(e)) if e.is_connect())
    );
    assert_eq!(requests.load(SeqCst), 5);
}

#[derive(Default)]
struct Issuer {
    exchanges: AtomicUsize,
    refuse: AtomicBool,
    release: tokio::sync::Notify,
}

impl Issuer {
    fn client(self: &Arc<Self>) -> Client {
        let issuer = self.clone();
        Client::new_with_transport(
            Default::default(),
            service_fn(move |request: transport::Request| {
                let issuer = issuer.clone();
                async move {
                    let response = if request.uri().path() == "/token" {
                        issuer.exchanges.fetch_add(1, SeqCst);
                        issuer.release.notified().await;
                        if issuer.refuse.load(SeqCst) {
                            Response::builder()
                                .status(403)
                                .body(Body::from("fixture refusal"))
                                .unwrap()
                        } else {
                            token("fresh")
                        }
                    } else if request
                        .headers()
                        .get(AUTHORIZATION)
                        .is_some_and(|v| v == "Bearer fresh")
                    {
                        Response::new(Body::from("private"))
                    } else {
                        assert_ne!(request.uri().path(), "/v2/");
                        challenge(&request, "token", "fixture")
                    };
                    Ok::<_, Infallible>(response)
                }
            }),
        )
    }
}

#[tokio::test]
async fn identical_cold_and_refresh_challenges_share_success_or_refusal() {
    for (cached, refuse) in [(false, false), (true, false), (false, true), (true, true)] {
        let issuer = Arc::new(Issuer::default());
        issuer.refuse.store(refuse, SeqCst);
        let client = issuer.client();
        if cached {
            seed(&client, "revoked").await;
        }
        let reference = image("latest");
        // Poll all four operations up to the issuer before allowing a reply.
        let (a, b, c, d, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(biased;
                read(&client,&reference), read(&client,&reference),
                read(&client,&reference), read(&client,&reference),
                async { issuer.release.notify_waiters() })
        })
        .await
        .unwrap();
        for result in [a, b, c, d] {
            if refuse {
                assert!(
                    matches!(result, Err(Error::AuthenticationFailure { reason, .. }) if reason == "fixture refusal")
                );
            } else {
                result.unwrap();
            }
        }
        assert_eq!(issuer.exchanges.load(SeqCst), 1);
        issuer.refuse.store(false, SeqCst);
        issuer.release.notify_one();
        read(&client, &reference).await.unwrap();
        assert_eq!(issuer.exchanges.load(SeqCst), if refuse { 2 } else { 1 });
    }
}

#[tokio::test]
async fn a_cancelled_exchange_does_not_strand_a_waiter() {
    let issuer = Arc::new(Issuer::default());
    let client = issuer.client();
    let reference = image("latest");
    let mut leader = Box::pin(read(&client, &reference));
    let mut waiter = Box::pin(read(&client, &reference));
    tokio::select! {
        biased;
        _ = &mut leader => panic!("issuer still blocked"),
        _ = &mut waiter => panic!("issuer still blocked"),
        _ = std::future::ready(()) => {}
    }
    assert_eq!(issuer.exchanges.load(SeqCst), 1);
    drop(leader);
    issuer.release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(issuer.exchanges.load(SeqCst), 2);
}

#[tokio::test]
async fn a_late_rejected_token_cannot_remove_a_newer_cached_token() {
    let exchanges = Arc::new(AtomicUsize::new(0));
    let old_reads = Arc::new(AtomicUsize::new(0));
    let release_old = Arc::new(Semaphore::new(0));
    let client = Client::new_with_transport(
        Default::default(),
        service_fn({
            let exchanges = exchanges.clone();
            let old_reads = old_reads.clone();
            let release_old = release_old.clone();
            move |request: transport::Request| {
                let exchanges = exchanges.clone();
                let old_reads = old_reads.clone();
                let release_old = release_old.clone();
                async move {
                    let response = if request.uri().path() == "/token" {
                        exchanges.fetch_add(1, SeqCst);
                        token("fresh")
                    } else if request
                        .headers()
                        .get(AUTHORIZATION)
                        .is_some_and(|v| v == "Bearer fresh")
                    {
                        release_old.add_permits(1);
                        Response::new(Body::from("private"))
                    } else {
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer revoked");
                        if old_reads.fetch_add(1, SeqCst) == 0 {
                            release_old.acquire().await.unwrap().forget();
                        }
                        challenge(&request, "token", "fixture")
                    };
                    Ok::<_, Infallible>(response)
                }
            }
        }),
    );
    seed(&client, "revoked").await;
    let reference = image("latest");
    let (slow, fast) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(biased; read(&client, &reference), read(&client, &reference))
    })
    .await
    .unwrap();
    slow.unwrap();
    fast.unwrap();
    read(&client, &reference).await.unwrap();
    assert_eq!(old_reads.load(SeqCst), 2);
    assert_eq!(exchanges.load(SeqCst), 1);
}

#[tokio::test]
async fn concurrent_distinct_realms_and_services_do_not_share_an_exchange() {
    for distinct_realm in [false, true] {
        let exchanges = Arc::new(AtomicUsize::new(0));
        let issued = Arc::new(Barrier::new(2));
        let client = Client::new_with_transport(
            Default::default(),
            service_fn({
                let exchanges = exchanges.clone();
                let issued = issued.clone();
                move |request: transport::Request| {
                    let exchanges = exchanges.clone();
                    let issued = issued.clone();
                    async move {
                        let path = request.uri().path();
                        let response = if path.starts_with("/token") {
                            exchanges.fetch_add(1, SeqCst);
                            let identity = if distinct_realm {
                                path.trim_start_matches("/token-").to_owned()
                            } else {
                                request
                                    .uri()
                                    .query()
                                    .unwrap()
                                    .split('&')
                                    .find_map(|pair| pair.strip_prefix("service="))
                                    .unwrap()
                                    .to_owned()
                            };
                            issued.wait().await;
                            token(&identity)
                        } else {
                            let identity = path.rsplit('/').next().unwrap();
                            let expected = format!("Bearer {identity}");
                            if request
                                .headers()
                                .get(AUTHORIZATION)
                                .is_some_and(|v| v == expected.as_str())
                            {
                                Response::new(Body::from("private"))
                            } else {
                                challenge(
                                    &request,
                                    &if distinct_realm {
                                        format!("token-{identity}")
                                    } else {
                                        "token".into()
                                    },
                                    if distinct_realm { "fixture" } else { identity },
                                )
                            }
                        };
                        Ok::<_, Infallible>(response)
                    }
                }
            }),
        );
        let first = image("first");
        let second = image("second");
        let (a, b) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(read(&client, &first), read(&client, &second))
        })
        .await
        .unwrap();
        a.unwrap();
        b.unwrap();
        assert_eq!(exchanges.load(SeqCst), 2);
    }
}
