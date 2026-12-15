use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use http::{Method, Response, StatusCode};
use oci_client::client::{ClientConfig, Config, ImageLayer};
use oci_client::errors::{DigestError, OciDistributionError as Error};
use oci_client::manifest::{OciImageManifest, IMAGE_LAYER_MEDIA_TYPE};
use oci_client::secrets::RegistryAuth;
use oci_client::transport::{self, Body};
use oci_client::{Client, Reference};
use tower::service_fn;

fn image() -> Reference {
    "registry.example/cache:latest".parse().unwrap()
}

fn registry(
    monolithic: bool,
    respond: impl Fn(usize, transport::Request) -> transport::Response + Clone + Send + Sync + 'static,
) -> (Client, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let client = Client::new_with_transport(
        ClientConfig {
            use_monolithic_push: monolithic,
            ..Default::default()
        },
        service_fn(move |req| {
            let step = seen.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Ok::<_, Infallible>(respond(step, req)))
        }),
    );
    (client, requests)
}

fn upload_response(init: bool) -> transport::Response {
    Response::builder()
        .status(if init {
            StatusCode::ACCEPTED
        } else {
            StatusCode::CREATED
        })
        .header("Location", "/upload")
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn image_pull_admits_layers_before_config_but_standalone_config_read_remains_general() {
    for layers in [vec![], vec![ImageLayer::oci_v1("layer", None)]] {
        let manifest = OciImageManifest::build(&layers, &Config::oci_v1("{}", None), None);
        let body = serde_json::to_vec(&manifest).unwrap();
        let (client, requests) = registry(false, move |step, req| {
            assert_eq!(req.method(), Method::GET);
            let data = match step {
                0 | 1 => {
                    assert_eq!(req.uri().path(), "/v2/cache/manifests/latest");
                    body.clone()
                }
                2 => {
                    assert!(req.uri().path().starts_with("/v2/cache/blobs/"));
                    b"{}".to_vec()
                }
                _ => panic!("unexpected request"),
            };
            Response::new(Body::from(data))
        });
        let result = client
            .pull(&image(), &RegistryAuth::Anonymous, vec![])
            .await;
        if layers.is_empty() {
            assert!(matches!(result, Err(Error::PullNoLayersError)));
        } else {
            assert!(
                matches!(result, Err(Error::IncompatibleLayerMediaTypeError(media_type))
                if media_type == IMAGE_LAYER_MEDIA_TYPE)
            );
        }
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        let (_, _, config) = client
            .pull_manifest_and_config(&image(), &RegistryAuth::Anonymous)
            .await
            .unwrap();
        assert_eq!(config, "{}");
        assert_eq!(requests.load(Ordering::Relaxed), 3);
    }
}

#[tokio::test]
async fn partial_read_rejects_missing_and_unsupported_algorithms_before_retrieval() {
    let (client, _) = registry(false, |_, _| panic!("unexpected registry or alternate GET"));
    for (digest, missing) in [("no-algorithm", true), ("unknown:abc", false)] {
        let descriptor = oci_client::manifest::OciDescriptor {
            digest: digest.into(),
            urls: Some(vec!["https://alternate.example/blob".into()]),
            ..Default::default()
        };
        let result = client
            .pull_blob_stream_partial(&image(), &descriptor, 5, None)
            .await;
        assert!(match result {
            Err(Error::DigestError(DigestError::MissingAlgorithm)) => missing,
            Err(Error::DigestError(DigestError::UnsupportedAlgorithm(_))) => !missing,
            _ => false,
        });
    }
}

#[tokio::test]
async fn empty_monolithic_image_config_is_rejected_before_layer_upload() {
    let (client, _) = registry(true, |_, _| panic!("unexpected layer upload"));
    let layers = [ImageLayer::oci_v1("layer", None)];
    let config = Config::oci_v1(Vec::new(), None);
    let supplied = OciImageManifest::build(&layers, &config, None);
    for manifest in [None, Some(supplied)] {
        assert!(matches!(
            client
                .push(
                    &image(),
                    &layers,
                    config.clone(),
                    &RegistryAuth::Anonymous,
                    manifest
                )
                .await,
            Err(Error::PushNoDataError)
        ));
    }
}

#[tokio::test]
async fn image_push_preserves_supplied_digests_and_mismatched_count_fallback() {
    for matching_count in [true, false] {
        let layers = [ImageLayer::oci_v1("layer", None)];
        let config = Config::oci_v1("{}", None);
        let mut manifest = OciImageManifest::build(&layers, &config, None);
        let expected = if matching_count {
            // Supplied digests remain authoritative, including their original spelling.
            manifest.layers[0].digest = format!("sha512:{}", "1".repeat(128));
            manifest.layers[0].digest.clone()
        } else {
            manifest.layers.clear();
            layers[0].sha256_digest()
        };
        let (client, requests) = registry(true, move |step, req| {
            match step {
                0 | 2 => assert_eq!(req.method(), Method::POST),
                1 => {
                    assert_eq!(req.method(), Method::PUT);
                    let url = url::Url::parse(&req.uri().to_string()).unwrap();
                    assert_eq!(
                        url.query_pairs()
                            .find(|(key, _)| key == "digest")
                            .unwrap()
                            .1,
                        expected
                    );
                }
                3 | 4 => assert_eq!(req.method(), Method::PUT),
                _ => panic!("unexpected request"),
            }
            upload_response(matches!(step, 0 | 2))
        });
        client
            .push(
                &image(),
                &layers,
                config,
                &RegistryAuth::Anonymous,
                Some(manifest),
            )
            .await
            .unwrap();
        assert_eq!(requests.load(Ordering::Relaxed), 5);
    }
}

#[tokio::test]
async fn empty_chunked_image_config_keeps_its_upload_contract() {
    let (client, requests) = registry(false, |step, req| {
        assert_eq!(
            req.method(),
            if step == 0 { Method::POST } else { Method::PUT }
        );
        assert!(step < 3);
        upload_response(step == 0)
    });
    client
        .push(
            &image(),
            &[],
            Config::oci_v1(Vec::new(), None),
            &RegistryAuth::Anonymous,
            None,
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 3);
}
