//! OCI distribution client for fetching oci images from an OCI compliant remote store
use std::borrow::Cow;
use std::collections::{hash_map::Entry, HashMap};
use std::convert::TryFrom;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use futures_util::stream::{self, StreamExt, TryStreamExt};
use futures_util::{future, Stream};
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, LOCATION, RANGE, USER_AGENT, WWW_AUTHENTICATE,
};
use http::{Method, StatusCode};
use http_auth::{parser::ChallengeParser, ChallengeRef};
use http_body::Body as _;
use http_body_util::BodyExt;
use oci_spec::image::{Arch, Os};
use olpc_cjson::CanonicalFormatter;
use serde::Serialize;
use sha2::Digest as _;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;
use tower::{Service, ServiceExt};
use tracing::{debug, warn};
use url::Url;

pub use crate::blob::*;
pub use crate::digest::{ExpectedDigest, Sha256Digest, Sha256Manifest};
pub use crate::types::*;

use crate::digest::{
    checked_digest_headers, digest_headers, verify_manifest_reference, BlobDigests, Digester,
    PartialDigest,
};
use crate::errors::*;
use crate::manifest::{ImageIndexEntry, OciImageIndex, OciImageManifest, OciManifest, Versioned};
use crate::secrets::RegistryAuth;
use crate::sha256_digest;
use crate::token_cache::{
    now_epoch_secs, GrantFlight, GrantSource, RegistryOperation, RegistryToken, RegistryTokenType,
    TokenCache, TokenCacheValue,
};
use crate::transport::{self, Transport};
use crate::Reference;

mod blob_recovery;
mod pull_auth;

pub use blob_recovery::{parse_retry_after, BlobRecovery, BlobRetry};

pub use crate::{
    DEFAULT_MAX_CONCURRENT_DOWNLOAD, DEFAULT_MAX_CONCURRENT_UPLOAD, DEFAULT_TOKEN_EXPIRATION_SECS,
};
use crate::{DEFAULT_USER_AGENT, MIME_TYPES_DISTRIBUTION_MANIFEST, PUSH_CHUNK_MAX_SIZE};

enum ManifestDigest {
    Canonical,
    PreferSha256,
    RequireSha256,
}

// Authentication accepted by the initiation or the last validated chunk.
pub(crate) enum UploadAuth {
    Anonymous,
    Registry,
    Accepted(Arc<TokenCacheValue>),
}

impl UploadAuth {
    // A caller-supplied Bearer without a challenge has no refresh context
    // of its own. It must not erase a previously accepted method on PATCH.
    fn from_grant(value: &Arc<TokenCacheValue>) -> Option<Self> {
        match &value.token {
            RegistryTokenType::Bearer(_) if value.challenge.is_none() => None,
            _ => Some(Self::Accepted(value.clone())),
        }
    }
}

enum Discovery {
    Granted(TokenCacheValue),
    Bearer(BearerChallenge),
}

struct UploadRefresh {
    generation: u64,
    value: Arc<TokenCacheValue>,
    // Waiters can use the accepted grant only after response validation.
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    discovery: Option<tokio::sync::OwnedMutexGuard<Option<u64>>>,
}

impl GrantSource<UploadRefresh> {
    fn value(&self) -> &Arc<TokenCacheValue> {
        match self {
            Self::Cached(value) => value,
            Self::Pending(refresh) => &refresh.value,
        }
    }

    fn into_pending(self) -> Option<PendingGrant> {
        match self {
            Self::Cached(_) => None,
            Self::Pending(refresh) => Some(PendingGrant::Private(refresh)),
        }
    }
}

// A push replay can authenticate successfully without completing its operation.
// Only the caller that validates the response may commit the pending grant.
enum PendingGrant {
    Private(UploadRefresh),
    Bearer {
        flight: Arc<GrantFlight>,
        value: Arc<TokenCacheValue>,
    },
}

impl PendingGrant {
    async fn accept(self, tokens: &TokenCache, image: &Reference) {
        match self {
            Self::Private(refresh) => {
                tokens
                    .accept_upload(image, refresh.generation, refresh.value)
                    .await;
                drop((refresh.guard, refresh.discovery));
            }
            Self::Bearer { flight, value } => {
                tokens
                    .accept_grant(image, RegistryOperation::Push, &flight, value)
                    .await;
            }
        }
    }
}

enum Replay<'a> {
    Resource,
    Listing,
    BeginUpload(&'a mut Option<PendingGrant>),
    Manifest(&'a mut Option<PendingGrant>),
}

impl Replay<'_> {
    fn upload_auth(&self, status: StatusCode, grant: Option<&Arc<TokenCacheValue>>) -> UploadAuth {
        if !matches!(self, Self::BeginUpload(_)) || status != StatusCode::ACCEPTED {
            return UploadAuth::Registry;
        }
        match grant {
            None => UploadAuth::Anonymous,
            Some(value) => UploadAuth::from_grant(value).unwrap_or(UploadAuth::Registry),
        }
    }

    fn push_auth(
        self,
        status: StatusCode,
        grant: Option<GrantSource<UploadRefresh>>,
    ) -> UploadAuth {
        let session = self.upload_auth(status, grant.as_ref().map(GrantSource::value));
        if let Self::BeginUpload(pending) | Self::Manifest(pending) = self {
            *pending = grant.and_then(GrantSource::into_pending);
        }
        session
    }
}

/// The OCI client connects to an OCI registry and fetches OCI images.
///
/// An OCI registry is a container registry that adheres to the OCI Distribution
/// specification. DockerHub is one example, as are ACR and GCR. This client
/// provides a native Rust implementation for pulling OCI images.
///
/// Manifest and blob reads can answer the registry's authentication challenge
/// directly. For a standalone blob read, first supply credentials (including
/// anonymous access) with [`Client::store_auth_if_needed`]. An explicit
/// [`Client::auth`] call still performs registry discovery.
#[derive(Clone)]
pub struct Client {
    config: Arc<ClientConfig>,
    // Registry -> RegistryAuth
    auth_store: Arc<RwLock<HashMap<String, Arc<RegistryAuth>>>>,
    /// Token cache for the client
    pub tokens: TokenCache,
    /// The HTTP transport that the client sends its requests through
    transport: Transport,
    push_chunk_size: usize,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            config: Arc::default(),
            auth_store: Arc::default(),
            tokens: TokenCache::new(DEFAULT_TOKEN_EXPIRATION_SECS),
            transport: transport::default_transport(),
            push_chunk_size: PUSH_CHUNK_MAX_SIZE,
        }
    }
}

/// A source that can provide a `ClientConfig`.
/// If you are using this crate in your own application, you can implement this
/// trait on your configuration type so that it can be passed to `Client::from_source`.
pub trait ClientConfigSource {
    /// Provides a `ClientConfig`.
    fn client_config(&self) -> ClientConfig;
}

impl TryFrom<ClientConfig> for Client {
    type Error = OciDistributionError;

    fn try_from(config: ClientConfig) -> std::result::Result<Self, Self::Error> {
        let default_token_expiration_secs = config.default_token_expiration_secs;
        let transport = transport::configured_transport(&config)?;
        Ok(Self {
            config: Arc::new(config),
            auth_store: Arc::default(),
            tokens: TokenCache::new(default_token_expiration_secs),
            transport,
            push_chunk_size: PUSH_CHUNK_MAX_SIZE,
        })
    }
}

/// How the client sends a blob. [`Client::push_mode`] selects it from
/// the client configuration.
pub(crate) enum PushMode {
    /// One PUT request with a `Content-Length` header of `size`.
    Monolithic { size: u64 },
    /// A series of PATCH requests. The size is not needed up front.
    Chunked,
}

impl Client {
    /// Create a new client with the supplied config
    pub fn new(config: ClientConfig) -> Self {
        let default_token_expiration_secs = config.default_token_expiration_secs;
        Client::try_from(config).unwrap_or_else(|err| {
            warn!("Cannot create OCI client from config: {:?}", err);
            warn!("Creating client with default configuration");
            Self {
                tokens: TokenCache::new(default_token_expiration_secs),
                push_chunk_size: PUSH_CHUNK_MAX_SIZE,
                ..Default::default()
            }
        })
    }

    /// Create a new client with the supplied config
    pub fn from_source(config_source: &impl ClientConfigSource) -> Self {
        Self::new(config_source.client_config())
    }

    /// Creates a client that sends its requests through `transport`, not
    /// through the default reqwest client.
    ///
    /// The transport receives all the requests of the client: the registry
    /// requests and the token requests. Before the client gives a request to
    /// the transport, it sets the URL, the headers, the credentials and the
    /// body. The transport does all the other work, and it must follow
    /// redirects.
    ///
    /// This constructor does not build a reqwest client or a TLS backend. As a
    /// result, it ignores some fields of `config`. The [`crate::transport`]
    /// module gives the contract of the transport, the fields that the client
    /// ignores, and an example with hyper and rustls.
    ///
    /// The example that follows shows a minimal transport. It answers each
    /// request with an empty response.
    ///
    /// ```
    /// use std::convert::Infallible;
    ///
    /// use oci_client::client::ClientConfig;
    /// use oci_client::{transport, Client};
    /// use tower::service_fn;
    ///
    /// let transport = service_fn(|_request: transport::Request| async move {
    ///     Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
    /// });
    /// let _client = Client::new_with_transport(ClientConfig::default(), transport);
    /// ```
    pub fn new_with_transport<T, E>(config: ClientConfig, transport: T) -> Self
    where
        T: Service<transport::Request, Response = transport::Response, Error = E>
            + Clone
            + Send
            + Sync
            + 'static,
        T::Future: Send + 'static,
        E: Into<transport::BoxError> + 'static,
    {
        let default_token_expiration_secs = config.default_token_expiration_secs;
        Self {
            config: Arc::new(config),
            auth_store: Arc::default(),
            tokens: TokenCache::new(default_token_expiration_secs),
            transport: tower::util::BoxCloneSyncService::new(transport.map_err(Into::into)),
            push_chunk_size: PUSH_CHUNK_MAX_SIZE,
        }
    }

    /// Starts a request to `url`. The client sends this request through its transport.
    fn request(&self, method: Method, url: impl AsRef<str>) -> Result<RequestBuilderWrapper<'_>> {
        RequestBuilderWrapper::from_client(self, method, url)
    }

    /// Sets the maximum size of one chunk when the client pushes a blob
    /// in chunks.
    ///
    /// This method is `pub(crate)`. The blocking client and the tests use
    /// it to change the chunk size. Applications do not need a public
    /// setter for this.
    #[cfg(test)]
    pub(crate) fn set_push_chunk_size(&mut self, size: usize) {
        self.push_chunk_size = size;
    }

    #[cfg(test)]
    pub(crate) async fn store_auth(&self, registry: &str, auth: RegistryAuth) {
        self.auth_store
            .write()
            .await
            .insert(registry.to_string(), Arc::new(auth));
    }

    /// Bind a registry to its initial credentials without replacing an existing
    /// binding. Returns false on a mismatch or contention, so callers can
    /// conservatively use a fresh client without retaining another secret.
    pub fn try_bind_auth(&self, registry: &str, auth: &RegistryAuth) -> bool {
        self.try_bind_auth_with(registry, auth, |auth| Arc::new(auth.clone()))
    }

    /// Like [`Self::try_bind_auth`], but move an immutable credential snapshot
    /// into a vacant binding without copying its contents.
    pub fn try_bind_shared_auth(&self, registry: &str, auth: Arc<RegistryAuth>) -> bool {
        self.try_bind_auth_with(registry, auth, std::convert::identity)
    }

    fn try_bind_auth_with<A: std::borrow::Borrow<RegistryAuth>>(
        &self,
        registry: &str,
        auth: A,
        into_shared: impl FnOnce(A) -> Arc<RegistryAuth>,
    ) -> bool {
        if let Ok(store) = self.auth_store.try_read() {
            if let Some(previous) = store.get(registry) {
                return previous.as_ref() == auth.borrow();
            }
        }
        self.auth_store
            .try_write()
            .is_ok_and(|mut store| match store.entry(registry.to_owned()) {
                Entry::Occupied(entry) => entry.get().as_ref() == auth.borrow(),
                Entry::Vacant(entry) => {
                    entry.insert(into_shared(auth));
                    true
                }
            })
    }

    /// Store the authentication information for this registry if it's not already stored in the client.
    ///
    /// Most of the time, you don't need to call this method directly. It's called by other
    /// methods (where you have to provide the authentication information as parameter).
    ///
    /// But if you want to pull/push a blob without calling any of the other methods first, which would
    /// store the authentication information, you can call this method to store the authentication
    /// information manually.
    pub async fn store_auth_if_needed(&self, registry: &str, auth: &RegistryAuth) {
        if !self.auth_store.read().await.contains_key(registry) {
            self.auth_store
                .write()
                .await
                .entry(registry.to_owned())
                .or_insert_with(|| Arc::new(auth.clone()));
        }
    }

    /// Checks if we got a token, if we don't - create it and store it in cache.
    ///
    /// Returns an error if the token cannot be obtained.
    async fn get_auth_token(
        &self,
        reference: &Reference,
        op: RegistryOperation,
    ) -> Result<Option<Arc<TokenCacheValue>>> {
        let registry = reference.resolve_registry();
        let Some(auth) = self.auth_store.read().await.get(registry).cloned() else {
            return Ok(None);
        };
        Ok(self.discover(reference, &auth, op).await?.0)
    }

    async fn discover(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        op: RegistryOperation,
    ) -> Result<(Option<Arc<TokenCacheValue>>, u64)> {
        let snapshot = self.tokens.snapshot_with_generation(image, op).await;
        if snapshot.0.is_some() {
            return Ok(snapshot);
        }
        // Serialize only discovery for this client's immutable binding and
        // repository. A non-cacheable grant belongs to its initiator alone.
        let discovery = self.tokens.discovery(image, op).await;
        let mut public_until = discovery.lock().await;
        if public_until.is_some_and(|end| now_epoch_secs() < end) {
            return Ok(snapshot);
        }
        let snapshot = self.tokens.snapshot_with_generation(image, op).await;
        if snapshot.0.is_some() {
            return Ok(snapshot);
        }
        let grant = self._auth(image, auth, op).await?;
        match grant {
            Some(value) => {
                let (value, generation) = self.tokens.store_discovered(image, op, value).await;
                Ok((Some(value), generation))
            }
            None => {
                *public_until = Some(self.public_discovery_expiration());
                Ok(snapshot)
            }
        }
    }

    // Push discovery, including rediscovery between POST and body, must keep
    // fresh credentials private until the caller validates the operation.
    async fn discover_push(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<Option<GrantSource<UploadRefresh>>> {
        let op = RegistryOperation::Push;
        let discovery = self.tokens.discovery(image, op).await;
        let mut public_until = discovery.lock_owned().await;
        let (current, generation) = self.tokens.snapshot_with_generation(image, op).await;
        if let Some(value) = current {
            return Ok(Some(GrantSource::Cached(value)));
        }
        if public_until.is_some_and(|end| now_epoch_secs() < end) {
            return Ok(None);
        }
        let Some(discovered) = self.discover_registry(image, auth).await? else {
            *public_until = Some(self.public_discovery_expiration());
            return Ok(None);
        };
        let (value, guard) = match discovered {
            Discovery::Granted(value) => (value, None),
            Discovery::Bearer(challenge) => {
                let guard = match self
                    .tokens
                    .lock_push_refresh(image, generation, &challenge)
                    .await
                {
                    Err((Some(value), _)) if value.challenge.as_ref() == Some(&challenge) => {
                        return Ok(Some(GrantSource::Cached(value)));
                    }
                    lock => lock.ok(),
                };
                // The pre-ping generation still governs this private exchange.
                (
                    self.exchange_bearer(image, auth, op, challenge).await?,
                    guard,
                )
            }
        };
        let reusable = value.live();
        Ok(Some(GrantSource::Pending(UploadRefresh {
            generation,
            value: Arc::new(value),
            guard: guard.filter(|_| reusable),
            discovery: reusable.then_some(public_until),
        })))
    }

    fn public_discovery_expiration(&self) -> u64 {
        now_epoch_secs().saturating_add(self.tokens.default_expiration_secs.min(300) as u64)
    }

    /// Send a bodyless manifest or blob read.
    async fn send_pull<'a>(
        &'a self,
        image: &Reference,
        request: impl Fn() -> Result<RequestBuilderWrapper<'a>>,
    ) -> Result<transport::Response> {
        self.send_replayable(image, Replay::Resource, request)
            .await
            .map(|(response, _)| response)
    }

    /// Only retry an explicit 401 on the original resource. Upload chunks,
    /// completion requests and streaming bodies never pass through here.
    async fn send_replayable<'a>(
        &'a self,
        image: &Reference,
        replay: Replay<'_>,
        request: impl Fn() -> Result<RequestBuilderWrapper<'a>>,
    ) -> Result<(transport::Response, UploadAuth)> {
        let op = match replay {
            Replay::Resource | Replay::Listing => RegistryOperation::Pull,
            Replay::BeginUpload(_) | Replay::Manifest(_) => RegistryOperation::Push,
        };
        let first = request()?;
        // Fetch owns DNS and redirects on wasm. Keep discovery first and
        // defer fresh push grants to the same response validators as native.
        if cfg!(target_arch = "wasm32") {
            if op == RegistryOperation::Pull {
                return Ok((
                    first.apply_auth(image, op).await?.send().await?,
                    UploadAuth::Registry,
                ));
            }
            let (request, grant) = first
                .apply_upload_auth(image, &UploadAuth::Registry)
                .await?;
            let result = request.send().await?;
            let session = replay.push_auth(result.status(), grant);
            return Ok((result, session));
        }
        if !first.targets_credential_registry(image)? {
            return Ok((first.send().await?, UploadAuth::Registry));
        }
        let auth = self
            .auth_store
            .read()
            .await
            .get(image.resolve_registry())
            .cloned();
        let Some(auth) = auth else {
            return Ok((first.send().await?, UploadAuth::Registry));
        };
        if matches!(*auth, RegistryAuth::Bearer(_)) {
            return Ok((
                first.apply_credentials(&auth)?.send().await?,
                UploadAuth::Registry,
            ));
        }
        // Only listings discover first. A successful unauthenticated POST
        // also establishes how to send the upload body without a ping.
        let (cached, generation) = if matches!(replay, Replay::Listing) {
            self.discover(image, &auth, op).await?
        } else {
            self.tokens.snapshot_with_generation(image, op).await
        };
        let first = match &cached {
            Some(value) => first.apply_token(&value.token)?,
            None => first,
        };
        let response = first.send().await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            let session = replay.upload_auth(response.status(), cached.as_ref());
            return Ok((response, session));
        }

        let retry = request()?;
        // Some registries advertise the challenge only on the ping. Never
        // fall back after a refused grant or a malformed/redirected challenge.
        if !response.headers().contains_key(WWW_AUTHENTICATE) {
            if op != RegistryOperation::Push
                || cached.is_some()
                || !pull_auth::original_resource(&retry.url, &response)
            {
                return Ok((response, UploadAuth::Registry));
            }
            let Some(grant) = self.discover_push(image, &auth).await? else {
                return Ok((response, UploadAuth::Registry));
            };
            drop(response);
            let result = retry.apply_token(&grant.value().token)?.send().await?;
            let session = replay.push_auth(result.status(), Some(grant));
            return Ok((result, session));
        }
        match pull_auth::challenge(&retry.url, &response).await? {
            Some(pull_auth::Challenge::Basic) if cached.is_none() => {
                let RegistryAuth::Basic(user, password) = auth.as_ref() else {
                    return Ok((response, UploadAuth::Registry));
                };
                drop(response);
                let result = retry.apply_credentials(&auth)?.send().await?;
                let mut session = UploadAuth::Registry;
                if result.status().is_success() {
                    let token = RegistryTokenType::Basic(user.clone(), password.clone());
                    if op == RegistryOperation::Push {
                        let grant = GrantSource::Pending(UploadRefresh {
                            generation,
                            value: Arc::new(TokenCacheValue::new(
                                token,
                                self.tokens.default_expiration_secs,
                            )),
                            guard: None,
                            discovery: None,
                        });
                        session = replay.push_auth(result.status(), Some(grant));
                    } else {
                        self.tokens.insert(image, op, token).await;
                    }
                }
                Ok((result, session))
            }
            Some(pull_auth::Challenge::Bearer(challenge)) => {
                drop(response);
                // Only the exchange is shared. Each waiter validates its own
                // challenge and replays its own resource request at most once.
                let (flight, value) = loop {
                    let flight = match self
                        .tokens
                        .grant_flight(
                            image,
                            op,
                            cached.as_ref().map(|v| (v, generation)),
                            &challenge,
                        )
                        .await
                    {
                        GrantSource::Cached(value) => break (None, value),
                        GrantSource::Pending(flight) => flight,
                    };
                    let mut initiator = false;
                    let grant = flight
                        .result
                        .get_or_init(|| async {
                            initiator = true;
                            self.exchange_bearer(image, &auth, op, challenge.clone())
                                .await
                                .map(Arc::new)
                                .map_err(Arc::new)
                        })
                        .await
                        .as_ref()
                        .map_err(pull_auth::exchange_error)?;
                    let live = grant.live();
                    if !live && op == RegistryOperation::Push {
                        flight.release_push();
                        if !initiator {
                            // A non-reusable grant belongs to the initiating replay.
                            // Compete for the next push exchange like any other waiter.
                            continue;
                        }
                    }
                    let value = if !initiator && !live {
                        Arc::new(
                            self.exchange_bearer(image, &auth, op, challenge.clone())
                                .await
                                .map_err(pull_auth::refresh_error)?,
                        )
                    } else {
                        grant.clone()
                    };
                    break (Some(flight), value);
                };
                let result = retry.apply_token(&value.token)?.send().await?;
                let session = replay.upload_auth(result.status(), Some(&value));
                if let Some(flight) = flight.filter(|_| result.status().is_success()) {
                    match replay {
                        Replay::BeginUpload(pending) | Replay::Manifest(pending) => {
                            *pending = Some(PendingGrant::Bearer { flight, value });
                        }
                        _ => self.tokens.accept_grant(image, op, &flight, value).await,
                    }
                }
                Ok((result, session))
            }
            _ => Ok((response, UploadAuth::Registry)),
        }
    }

    /// Fetches the available Tags for the given Reference
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    pub async fn list_tags(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<TagResponse> {
        let url = self.config.to_list_tags_url(image);
        self.list_page(image, auth, &url, n, last).await
    }

    async fn list_page<T: serde::de::DeserializeOwned>(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        url: &str,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<T> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let (res, _) = self
            .send_replayable(image, Replay::Listing, || {
                let mut request = self.request(Method::GET, url)?;
                if let Some(num) = n {
                    request = request.query("n", num);
                }
                if let Some(last) = last {
                    request = request.query("last", last);
                }
                Ok(request)
            })
            .await?;
        let body = metadata(res, url).await?;
        Ok(serde_json::from_str(std::str::from_utf8(&body)?)?)
    }

    /// Pull an image and return the bytes
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    pub async fn pull(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        accepted_media_types: Vec<&str>,
    ) -> Result<ImageData> {
        debug!("Pulling image: {:?}", image);
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let (manifest, digest) = self._pull_image_manifest(image).await?;
        self.validate_layers(&manifest, accepted_media_types)
            .await?;
        let config = self.pull_config(image, &manifest).await?;

        let layers = stream::iter(&manifest.layers)
            .map(|layer| {
                // This avoids moving `self` which is &Self
                // into the async block. We only want to capture
                // as &Self
                let this = &self;
                async move {
                    let mut out: Vec<u8> = Vec::new();
                    debug!("Pulling image layer");
                    this.pull_blob(image, layer, &mut out).await?;
                    Ok::<_, OciDistributionError>(ImageLayer::new(
                        out,
                        layer.media_type.clone(),
                        layer.annotations.clone(),
                    ))
                }
            })
            .boxed() // Workaround to rustc issue https://github.com/rust-lang/rust/issues/104382
            .buffer_unordered(self.config.max_concurrent_download)
            .try_collect()
            .await?;

        Ok(ImageData {
            layers,
            manifest: Some(manifest),
            config,
            digest: Some(digest),
        })
    }

    /// Checks if a blob exists in the remote registry
    pub async fn blob_exists(&self, image: &Reference, digest: &str) -> Result<bool> {
        self.blob_exists_with_size(image, digest, None).await
    }

    /// Check availability and reject representation headers that contradict the descriptor.
    pub async fn blob_exists_with_size(
        &self,
        image: &Reference,
        digest: &str,
        size: Option<u64>,
    ) -> Result<bool> {
        let url = self.config.to_v2_blob_url(image, digest);
        let res = self
            .send_pull(image, || self.request(Method::HEAD, &url))
            .await?;

        match res.status() {
            StatusCode::OK if !res.headers().contains_key(CONTENT_RANGE) => {
                let _ = digest_headers(res.headers(), Some(digest))?;
                if let Some(size) = size {
                    for header in res.headers().get_all(CONTENT_LENGTH) {
                        if header.to_str()?.parse::<u64>().ok() != Some(size) {
                            return Err(OciDistributionError::SpecViolationError(
                                "blob HEAD length differs from descriptor".into(),
                            ));
                        }
                    }
                }
                Ok(true)
            }
            StatusCode::NOT_FOUND => Ok(false),
            _ => Err(response_error(res, &url).await),
        }
    }

    /// Push an image and return the uploaded URL of the image
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// If a manifest is not provided, the client will attempt to generate
    /// it from the provided image and config data.
    ///
    /// Returns pullable URL for the image
    pub async fn push(
        &self,
        image_ref: &Reference,
        layers: &[ImageLayer],
        config: Config,
        auth: &RegistryAuth,
        manifest: Option<OciImageManifest>,
    ) -> Result<PushResponse> {
        debug!("Pushing image: {:?}", image_ref);
        self.store_auth_if_needed(image_ref.resolve_registry(), auth)
            .await;

        if self.config.use_monolithic_push && config.data.is_empty() {
            return Err(OciDistributionError::PushNoDataError);
        }

        let manifest: OciImageManifest = match manifest {
            Some(m) => m,
            None => OciImageManifest::build(layers, &config, None),
        };

        // A matching manifest supplies the digests in layer order. A mismatched
        // count retains the existing fallback of hashing each supplied layer.
        let matching = manifest.layers.len() == layers.len();
        stream::iter(layers.iter().enumerate())
            .map(|(index, layer)| {
                let digest = if matching {
                    Cow::Borrowed(manifest.layers[index].digest.as_str())
                } else {
                    Cow::Owned(layer.sha256_digest())
                };
                // This avoids moving `self` which is &Self
                // into the async block. We only want to capture
                // as &Self
                let this = &self;
                async move {
                    this.push_blob(image_ref, layer.data.clone(), &digest)
                        .await?;
                    Result::Ok(())
                }
            })
            .boxed() // Workaround to rustc issue https://github.com/rust-lang/rust/issues/104382
            .buffer_unordered(self.config.max_concurrent_upload)
            .try_for_each(future::ok)
            .await?;

        let config_url = self
            .push_blob(image_ref, config.data, &manifest.config.digest)
            .await?;
        let manifest_push_response = self.push_manifest(image_ref, &manifest.into()).await?;

        Ok(PushResponse {
            config_url,
            manifest_url: manifest_push_response.url,
            manifest_digest: manifest_push_response.digest,
        })
    }

    /// Pushes a blob to the registry
    pub async fn push_blob(
        &self,
        image_ref: &Reference,
        data: impl Into<bytes::Bytes>,
        digest: &str,
    ) -> Result<String> {
        let data = data.into();
        // `size` is `Some` here, so `push_mode` is never going to fail.
        match self.push_mode(Some(data.len() as u64))? {
            PushMode::Monolithic { .. } => {
                self.push_blob_monolithically(image_ref, data, digest).await
            }
            PushMode::Chunked => {
                // Cloning the bytes here is cheap (e.g. doesn't allocate anything except some space for
                // some pointers). If any cloning happened, it is because the caller's passed data was not
                // already a `Bytes` type or static data.
                match self
                    .push_blob_chunked(image_ref, data.clone(), digest)
                    .await
                {
                    Ok(url) => Ok(url),
                    Err(OciDistributionError::SpecViolationError(violation)) => {
                        warn!(?violation, "Registry is not respecting the OCI Distribution Specification when doing chunked push operations");
                        warn!("Attempting monolithic push");
                        self.push_blob_monolithically(image_ref, data, digest).await
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Pushes a blob to the registry as a monolith
    ///
    /// Returns the pullable location of the blob
    async fn push_blob_monolithically(
        &self,
        image: &Reference,
        blob_data: bytes::Bytes,
        blob_digest: &str,
    ) -> Result<String> {
        if blob_data.is_empty() {
            return Err(OciDistributionError::PushNoDataError);
        }
        let (location, session) = self.begin_upload(image).await?;
        self.push_monolithically(location, &session, image, blob_data, blob_digest)
            .await
    }

    /// Pushes a blob to the registry as a series of chunks
    ///
    /// Returns the pullable location of the blob
    pub(crate) async fn push_blob_chunked(
        &self,
        image: &Reference,
        blob_data: impl Into<bytes::Bytes>,
        blob_digest: &str,
    ) -> Result<String> {
        let (location, mut session) = self.begin_upload(image).await?;
        let mut location = String::from(location);
        let mut start: usize = 0;

        let mut blob_data: bytes::Bytes = blob_data.into();
        while !blob_data.is_empty() {
            let chunk_size = self.push_chunk_size.min(blob_data.len());
            let chunk = blob_data.split_to(chunk_size);
            (location, start) = self
                .push_chunk(&location, &mut session, image, chunk, start)
                .await?;
        }
        self.end_push_chunked_session(&location, &session, image, blob_digest)
            .await
    }

    /// Selects the push mode from the client configuration and `size`.
    ///
    /// A monolithic push sends the whole blob in one PUT request. That
    /// request needs the `Content-Length` header up front, so the push
    /// needs `size`.
    ///
    /// Returns an error when the client uses monolithic
    /// push and `size` is `None`.
    pub(crate) fn push_mode(&self, size: Option<u64>) -> Result<PushMode> {
        match (self.config.use_monolithic_push, size) {
            (true, Some(size)) => Ok(PushMode::Monolithic { size }),
            (true, None) => Err(OciDistributionError::GenericError(Some(
                "size must be provided when use_monolithic_push is enabled".to_string(),
            ))),
            (false, _) => Ok(PushMode::Chunked),
        }
    }

    /// Pushes a blob to the registry from an input stream.
    ///
    /// If `use_monolithic_push` is set in the client config, a single PUT is used (monolithic
    /// push). In that case `size` must be `Some`, as it is required to set `Content-Length` on the
    /// request. If `size` is `None` and `use_monolithic_push` is true, an error is returned.
    ///
    /// If `use_monolithic_push` is false the blob is sent as a series of chunked PATCH requests
    /// and `size` is ignored.
    ///
    /// Note: unlike [`Self::push_blob`], there is no automatic fallback to monolithic push on a
    /// `SpecViolationError` from the chunked path, because a stream cannot be replayed after
    /// it has been consumed.
    ///
    /// Returns the pullable location of the blob.
    pub async fn push_blob_stream<T: Stream<Item = Result<bytes::Bytes>> + Send + 'static>(
        &self,
        image: &Reference,
        blob_data_stream: T,
        blob_digest: &str,
        size: Option<u64>,
    ) -> Result<String> {
        let mode = self.push_mode(size)?;
        self.push_blob_stream_with_mode(image, blob_data_stream, blob_digest, mode)
            .await
    }

    /// Pushes a blob from a stream in the given `mode`. Callers get `mode`
    /// from [`Self::push_mode`], so this method does not look at the
    /// client configuration again.
    pub(crate) async fn push_blob_stream_with_mode<
        T: Stream<Item = Result<bytes::Bytes>> + Send + 'static,
    >(
        &self,
        image: &Reference,
        blob_data_stream: T,
        blob_digest: &str,
        mode: PushMode,
    ) -> Result<String> {
        if let PushMode::Monolithic { size } = mode {
            let (location, session) = self.begin_upload(image).await?;
            return self
                .push_stream_monolithically(
                    location,
                    &session,
                    image,
                    blob_data_stream,
                    size,
                    blob_digest,
                )
                .await;
        }

        let (location, mut session) = self.begin_upload(image).await?;
        let (location, _size) = self
            .push_stream_chunks(
                location.into(),
                &mut session,
                image,
                blob_data_stream,
                |_| {},
            )
            .await?;
        self.end_push_chunked_session(&location, &session, image, blob_digest)
            .await
    }

    /// Pushes a blob to the registry from an input stream using chunked transfer, computing
    /// the SHA256 digest on-the-fly.
    ///
    /// Unlike [`Self::push_blob_stream`], the caller does not need to know the digest upfront.
    /// The digest is computed incrementally as each chunk is sent, then supplied to the
    /// registry in the final commit request.
    ///
    /// Monolithic push is not supported by this method; the blob is always sent as a series
    /// of chunked PATCH requests regardless of the `use_monolithic_push` setting.
    ///
    /// Returns the pullable location of the blob, the computed digest, and the blob size.
    pub async fn push_blob_stream_chunked<
        T: Stream<Item = Result<bytes::Bytes>> + Send + 'static,
    >(
        &self,
        image: &Reference,
        blob_data_stream: T,
    ) -> Result<PushBlobStreamChunkedResponse> {
        if self.config.use_monolithic_push {
            debug!(
                "use_monolithic_push is enabled, but push_blob_stream_chunked always uses chunked PATCH requests; ignoring"
            );
        }

        let (location, mut session) = self.begin_upload(image).await?;

        let mut digester = Digester::Sha256(sha2::Sha256::new());
        let (location, size) = self
            .push_stream_chunks(
                location.into(),
                &mut session,
                image,
                blob_data_stream,
                |chunk| digester.update(chunk),
            )
            .await?;

        if size == 0 {
            return Err(OciDistributionError::PushNoDataError);
        }

        let blob_digest = digester.finalize();
        let location = self
            .end_push_chunked_session(&location, &session, image, &blob_digest)
            .await?;

        Ok(PushBlobStreamChunkedResponse {
            blob_url: location,
            blob_digest,
            size,
        })
    }

    /// Perform an OAuth v2 auth request if necessary.
    ///
    /// This performs authorization and then stores the token internally to be used
    /// on other requests.
    pub async fn auth(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<Option<String>> {
        self.store_auth_if_needed(image.resolve_registry(), authentication)
            .await;
        let Some(value) = self._auth(image, authentication, operation).await? else {
            return Ok(None);
        };
        let token = match &value.token {
            RegistryTokenType::Bearer(token) => Some(token.token().to_owned()),
            RegistryTokenType::Basic(..) => None,
        };
        self.tokens.store_discovered(image, operation, value).await;
        Ok(token)
    }

    /// Internal auth that retrieves token.
    async fn _auth(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<Option<TokenCacheValue>> {
        match self.discover_registry(image, authentication).await? {
            Some(Discovery::Granted(value)) => Ok(Some(value)),
            Some(Discovery::Bearer(challenge)) => self
                .exchange_bearer(image, authentication, operation, challenge)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    // Reactive push discovery joins the matching push lock only after
    // validating the ping's challenge. Explicit authentication stays separate.
    async fn discover_registry(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
    ) -> Result<Option<Discovery>> {
        debug!("Authorizing for image: {:?}", image);
        // The version request will tell us where to go.
        let url = format!(
            "{}://{}/v2/",
            self.config.protocol.scheme_for(image.resolve_registry()),
            image.resolve_registry()
        );
        debug!(?url);

        if let RegistryAuth::Bearer(token) = authentication {
            return Ok(Some(Discovery::Granted(TokenCacheValue::new(
                RegistryTokenType::Bearer(RegistryToken::Token {
                    token: token.clone(),
                }),
                self.tokens.default_expiration_secs,
            ))));
        }

        let request = self.request(Method::GET, &url)?;
        let requested = request.url.clone();
        let res = request.send().await?;
        if !res.headers().contains_key(WWW_AUTHENTICATE) {
            if res.status() != StatusCode::OK {
                return Err(OciDistributionError::AuthenticationFailure {
                    status: res.status().as_u16(),
                    reason: "registry discovery failed".into(),
                });
            }
            return Ok(None);
        }
        let challenge = match pull_auth::challenge(&requested, &res).await? {
            Some(pull_auth::Challenge::Bearer(challenge)) => challenge,
            Some(pull_auth::Challenge::Basic) => {
                if let RegistryAuth::Basic(username, password) = authentication {
                    return Ok(Some(Discovery::Granted(TokenCacheValue::new(
                        RegistryTokenType::Basic(username.to_string(), password.to_string()),
                        self.tokens.default_expiration_secs,
                    ))));
                }
                return Err(OciDistributionError::AuthenticationFailure {
                    status: res.status().as_u16(),
                    reason: "registry requires Basic credentials".into(),
                });
            }
            None => {
                return Err(OciDistributionError::AuthenticationFailure {
                    status: res.status().as_u16(),
                    reason: "invalid registry authentication challenge".into(),
                })
            }
        };
        Ok(Some(Discovery::Bearer(challenge)))
    }

    async fn exchange_bearer(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
        challenge: BearerChallenge,
    ) -> Result<TokenCacheValue> {
        // Keep the requested scope aligned with the cache key, regardless of
        // additional permissions advertised by a resource challenge.
        let scope = match operation {
            RegistryOperation::Pull => format!("repository:{}:pull", image.repository()),
            RegistryOperation::Push => format!("repository:{}:pull,push", image.repository()),
        };

        let realm = challenge.realm.as_ref();
        let service = challenge.service.as_ref();

        debug!(?scope, "Making authentication call");

        let mut request = self.request(Method::GET, realm)?.query("scope", &scope);
        if let Some(service) = service {
            request = request.query("service", service);
        }
        let started = now_epoch_secs();
        let auth_res = request.apply_credentials(authentication)?.send().await?;

        match auth_res.status() {
            StatusCode::OK => {
                let bytes = transport::collect_limited(auth_res.into_body(), TOKEN_BYTES).await?;
                TokenCacheValue::grant(
                    &bytes,
                    self.tokens.default_expiration_secs,
                    started,
                    challenge,
                )
            }
            status => {
                let reason = response_diagnostic(auth_res).await;
                debug!(%status, "Token request failed");
                Err(OciDistributionError::AuthenticationFailure {
                    status: status.as_u16(),
                    reason,
                })
            }
        }
    }

    /// Fetch a manifest's digest from the remote OCI Distribution service.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    ///
    /// Will first attempt to read the `Docker-Content-Digest` header using a
    /// HEAD request. If this header is not present, will make a second GET
    /// request and return the SHA256 of the response body.
    pub async fn fetch_manifest_digest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<String> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let url = self.config.to_v2_manifest_url(image);
        debug!("HEAD image manifest from {}", url);
        let res = self
            .send_pull(image, || {
                Ok(self
                    .request(Method::HEAD, &url)?
                    .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST))
            })
            .await?;

        let digest = match res.status() {
            StatusCode::OK => digest_headers(res.headers(), image.digest())?.next(),
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED => None,
            _ => return Err(response_error(res, &url).await),
        };
        if let Some(digest) = digest {
            Ok(digest.to_owned())
        } else {
            drop(res);
            self.pull_manifest_raw_with_stored_auth(image, MIME_TYPES_DISTRIBUTION_MANIFEST)
                .await
                .map(|(_, digest)| digest)
        }
    }

    async fn validate_layers(
        &self,
        manifest: &OciImageManifest,
        accepted_media_types: Vec<&str>,
    ) -> Result<()> {
        if manifest.layers.is_empty() {
            return Err(OciDistributionError::PullNoLayersError);
        }

        for layer in &manifest.layers {
            if !accepted_media_types.iter().any(|i| i.eq(&layer.media_type)) {
                return Err(OciDistributionError::IncompatibleLayerMediaTypeError(
                    layer.media_type.clone(),
                ));
            }
        }

        Ok(())
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing the [OciImageManifest]
    /// and the manifest content digest hash.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub async fn pull_image_manifest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_image_manifest(image).await
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// Returns `(image_manifest, manifest_digest, Option<manifest_list_digest>)`.
    /// The manifest list digest is `Some` when the original reference pointed to
    /// an image index / manifest list; `None` when it pointed directly to a
    /// single-platform image manifest.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub async fn pull_image_manifest_and_list_digest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String, Option<String>)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_image_manifest_and_list_digest(image).await
    }

    /// Pull a manifest from the remote OCI Distribution service without parsing it.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing raw byte representation of the manifest
    /// and the manifest content digest.
    pub async fn pull_manifest_raw(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self.pull_manifest_raw_with_stored_auth(image, accepted_media_types)
            .await
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing the [Manifest](crate::manifest::OciImageManifest)
    /// and the manifest content digest hash.
    pub async fn pull_manifest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciManifest, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest(image).await
    }

    /// Pull an image manifest from the remote OCI Distribution service.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub(crate) async fn _pull_image_manifest(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String)> {
        let (manifest, digest, _list_digest) =
            self._pull_image_manifest_and_list_digest(image).await?;
        Ok((manifest, digest))
    }

    /// Pull an image manifest from the remote OCI Distribution service,
    /// also returning the manifest list digest if the image is multi-arch.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    ///
    /// Returns `(image_manifest, manifest_digest, Option<manifest_list_digest>)`.
    /// The manifest list digest is `Some` when the original reference pointed to
    /// an image index / manifest list; `None` when it pointed directly to a
    /// single-platform image manifest.
    async fn _pull_image_manifest_and_list_digest(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String, Option<String>)> {
        let (manifest, digest) = self._pull_manifest(image).await?;
        match manifest {
            OciManifest::Image(image_manifest) => Ok((image_manifest, digest, None)),
            OciManifest::ImageIndex(image_index_manifest) => {
                let list_digest = digest;
                debug!("Inspecting Image Index Manifest");
                let platform_digest = if let Some(resolver) = &self.config.platform_resolver {
                    resolver(&image_index_manifest.manifests)
                } else {
                    return Err(OciDistributionError::ImageIndexParsingNoPlatformResolverError);
                };

                match platform_digest {
                    Some(platform_digest) => {
                        debug!("Selected manifest entry with digest: {}", platform_digest);
                        let manifest_entry_reference =
                            image.clone_with_digest(platform_digest.clone());
                        self._pull_manifest(&manifest_entry_reference)
                            .await
                            .and_then(|(manifest, _digest)| match manifest {
                                OciManifest::Image(manifest) => {
                                    Ok((manifest, platform_digest, Some(list_digest)))
                                }
                                OciManifest::ImageIndex(_) => {
                                    Err(OciDistributionError::ImageManifestNotFoundError(
                                        "received Image Index manifest instead".to_string(),
                                    ))
                                }
                            })
                    }
                    None => Err(OciDistributionError::ImageManifestNotFoundError(
                        "no entry found in image index manifest matching client's default platform"
                            .to_string(),
                    )),
                }
            }
        }
    }

    /// Pull a manifest from the remote OCI Distribution service without parsing it.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    pub async fn pull_manifest_raw_with_stored_auth(
        &self,
        image: &Reference,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String)> {
        self.pull_raw_manifest(image, accepted_media_types, ManifestDigest::Canonical)
            .await
    }

    /// Like [Self::pull_manifest_raw_with_stored_auth], but return a verified
    /// SHA-256 reference or header when available. Otherwise keep the canonical
    /// digest. All advertised digests are still checked.
    pub async fn pull_manifest_raw_preferring_sha256(
        &self,
        image: &Reference,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String)> {
        self.pull_raw_manifest(image, accepted_media_types, ManifestDigest::PreferSha256)
            .await
    }

    /// Like [Self::pull_manifest_raw_preferring_sha256], but reject claims
    /// without SHA-256 before reading the body. With no reference digest or
    /// digest headers, compute SHA-256 as usual.
    pub async fn pull_manifest_raw_requiring_sha256(
        &self,
        image: &Reference,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String)> {
        self.pull_raw_manifest(image, accepted_media_types, ManifestDigest::RequireSha256)
            .await
    }

    async fn pull_raw_manifest(
        &self,
        image: &Reference,
        accepted_media_types: &[&str],
        selection: ManifestDigest,
    ) -> Result<(bytes::Bytes, String)> {
        let url = self.config.to_v2_manifest_url(image);
        debug!("Pulling image manifest from {}", url);

        let res = self
            .send_pull(image, || {
                Ok(self
                    .request(Method::GET, &url)?
                    .apply_accept(accepted_media_types))
            })
            .await?;
        if res.status() != StatusCode::OK {
            return Err(response_error(res, &url).await);
        }
        let (parts, body) = res.into_parts();
        let mut headers = checked_digest_headers(&parts.headers, image.digest())?;
        if matches!(selection, ManifestDigest::RequireSha256) {
            let mut claims = image
                .digest()
                .into_iter()
                .chain(headers.clone().map(ExpectedDigest::as_str))
                .peekable();
            if claims.peek().is_some() && !claims.any(|d| d.starts_with("sha256:")) {
                return Err(DigestError::MissingSha256.into());
            }
        }
        let prefer_sha256 = !matches!(selection, ManifestDigest::Canonical);
        let body = transport::collect_metadata(body).await?;
        let mut digest = match headers.next() {
            Some(first) => {
                // Verify a distinct pin first, retaining the registry's canonical claim.
                if let Some(pin) = image.digest().filter(|pin| *pin != first.as_str()) {
                    verify_manifest_reference(&body, Some(pin))?;
                }
                first.verify(&body)?
            }
            None => verify_manifest_reference(&body, image.digest())?,
        };
        if prefer_sha256 && !digest.starts_with("sha256:") {
            if let Some(pin) = image.digest().filter(|d| d.starts_with("sha256:")) {
                digest = pin.to_owned();
            }
        }
        for value in headers {
            if Some(value.as_str()) != image.digest() {
                let verified = value.verify(&body)?;
                if prefer_sha256 && verified.starts_with("sha256:") {
                    digest = verified;
                }
            }
        }
        Ok((body, digest))
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    async fn _pull_manifest(&self, image: &Reference) -> Result<(OciManifest, String)> {
        let (body, digest) = self
            .pull_manifest_raw_with_stored_auth(image, MIME_TYPES_DISTRIBUTION_MANIFEST)
            .await?;

        Ok((Self::parse_manifest(&body)?, digest))
    }

    fn parse_manifest(body: &[u8]) -> Result<OciManifest> {
        let parsed = serde_json::from_slice::<OciManifest>(body);
        // A typed object already contains both version fields. On failure keep
        // Versioned's wider schema range and error precedence. Serde also accepts
        // positional structs, whose lengths differ from Versioned's.
        let fallback;
        let (version, media_type) = match &parsed {
            Ok(manifest) if body.trim_ascii_start().starts_with(b"{") => match manifest {
                OciManifest::Image(m) => (i32::from(m.schema_version), m.media_type.as_deref()),
                OciManifest::ImageIndex(m) => {
                    (i32::from(m.schema_version), m.media_type.as_deref())
                }
            },
            _ => {
                fallback = serde_json::from_slice::<Versioned>(body)
                    .map_err(|e| OciDistributionError::VersionedParsingError(e.to_string()))?;
                (fallback.schema_version, fallback.media_type.as_deref())
            }
        };
        if version != 2 {
            return Err(OciDistributionError::UnsupportedSchemaVersionError(version));
        }
        if let Some(media_type) = media_type {
            if !MIME_TYPES_DISTRIBUTION_MANIFEST.contains(&media_type) {
                return Err(OciDistributionError::UnsupportedMediaTypeError(
                    media_type.to_owned(),
                ));
            }
        }
        parsed.map_err(|e| OciDistributionError::ManifestParsingError(e.to_string()))
    }

    /// Pull a manifest and its config from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing the [OciImageManifest],
    /// the manifest content digest hash and the contents of the manifests config layer
    /// as a String.
    pub async fn pull_manifest_and_config(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest_and_config(image)
            .await
            .and_then(|(manifest, digest, config)| {
                Ok((
                    manifest,
                    digest,
                    String::from_utf8(config.data.into()).map_err(|e| {
                        OciDistributionError::GenericError(Some(format!(
                            "Cannot parse config as UTF-8 string: {e}"
                        )))
                    })?,
                ))
            })
    }

    /// Pull a manifest and its config from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// Returns `(image_manifest, manifest_digest, config_json, Option<manifest_list_digest>)`.
    /// The manifest list digest is `Some` when the original reference pointed to
    /// an image index / manifest list; `None` when it pointed directly to a
    /// single-platform image manifest.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub async fn pull_manifest_and_config_and_list_digest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String, String, Option<String>)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest_and_config_and_list_digest(image)
            .await
            .and_then(|(manifest, digest, config, list_digest)| {
                Ok((
                    manifest,
                    digest,
                    String::from_utf8(config.data.into()).map_err(|e| {
                        OciDistributionError::GenericError(Some(format!(
                            "Cannot parse config as UTF-8 string: {e}"
                        )))
                    })?,
                    list_digest,
                ))
            })
    }

    async fn _pull_manifest_and_config(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String, Config)> {
        let (manifest, digest, config, _list_digest) = self
            ._pull_manifest_and_config_and_list_digest(image)
            .await?;
        Ok((manifest, digest, config))
    }

    async fn _pull_manifest_and_config_and_list_digest(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String, Config, Option<String>)> {
        let (manifest, digest, list_digest) =
            self._pull_image_manifest_and_list_digest(image).await?;

        let config = self.pull_config(image, &manifest).await?;
        Ok((manifest, digest, config, list_digest))
    }

    async fn pull_config(&self, image: &Reference, manifest: &OciImageManifest) -> Result<Config> {
        let mut out: Vec<u8> = Vec::new();
        debug!("Pulling config layer");
        self.pull_blob(image, &manifest.config, &mut out).await?;
        Ok(Config::new(
            out,
            manifest.config.media_type.clone(),
            manifest.annotations.clone(),
        ))
    }

    /// Push a manifest list to an OCI registry.
    ///
    /// This pushes a manifest list to an OCI registry.
    pub async fn push_manifest_list(
        &self,
        reference: &Reference,
        auth: &RegistryAuth,
        manifest: OciImageIndex,
    ) -> Result<ManifestPushResponse> {
        self.store_auth_if_needed(reference.resolve_registry(), auth)
            .await;
        self.push_manifest(reference, &OciManifest::ImageIndex(manifest))
            .await
    }

    /// Pull a single layer from an OCI registry.
    ///
    /// This pulls the layer for a particular image that is identified by the given layer
    /// descriptor. The layer descriptor can be anything that can be referenced as a layer
    /// descriptor. The image reference is used to find the repository and the registry, but it is
    /// not used to verify that the digest is a layer inside of the image. (The manifest is used for
    /// that.)
    pub async fn pull_blob<T: AsyncWrite>(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
        out: T,
    ) -> Result<()> {
        let (response, mut digests) = self
            .pull_full_blob(image, layer.as_layer_descriptor())
            .await?;
        let mut stream = response.into_body().into_data_stream();

        let mut out = pin!(out);

        while let Some(bytes) = stream.next().await {
            let bytes = bytes.map_err(transport::into_oci_error)?;
            digests.update(&bytes);
            out.write_all(&bytes).await?;
        }

        // Ensure all buffered writes are flushed before returning.
        out.flush().await?;

        digests.verify()?;
        Ok(())
    }

    /// Stream a single layer from an OCI registry.
    ///
    /// This is a streaming version of [`Client::pull_blob`]. Returns [`SizedStream`], which
    /// implements [`Stream`] or can be used directly to get the content
    /// length of the response
    ///
    /// # Example
    /// ```rust
    /// use std::future::Future;
    /// use std::io::Error;
    ///
    /// use futures_util::TryStreamExt;
    /// use oci_client::{Client, Reference};
    /// use oci_client::client::ClientConfig;
    /// use oci_client::manifest::OciDescriptor;
    ///
    /// async {
    ///   let client = Client::new(Default::default());
    ///   let imgRef: Reference = "busybox:latest".parse().unwrap();
    ///   let desc = OciDescriptor { digest: "sha256:deadbeef".to_owned(), ..Default::default() };
    ///   let mut stream = client.pull_blob_stream(&imgRef, &desc).await.unwrap();
    ///   // Check the optional content length
    ///   let content_length = stream.content_length.unwrap_or_default();
    ///   // Use as a stream
    ///   stream.try_next().await.unwrap().unwrap();
    ///   // Use the underlying stream
    ///   let mut stream = stream.stream;
    /// };
    /// ```
    pub async fn pull_blob_stream(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
    ) -> Result<SizedStream> {
        let (response, digests) = self
            .pull_full_blob(image, layer.as_layer_descriptor())
            .await?;
        Ok(verified_blob_stream(response, digests))
    }

    async fn pull_full_blob(
        &self,
        image: &Reference,
        layer: LayerDescriptor<'_>,
    ) -> Result<(transport::Response, BlobDigests)> {
        let expected = ExpectedDigest::new(layer.digest)?;
        let (response, url) = self.pull_blob_response(image, layer, None, None).await?;
        if !response.status().is_success() {
            return Err(response_error(response, &url).await);
        }
        let digests = BlobDigests::new(response.headers(), expected)?;
        Ok((response, digests))
    }

    /// Stream a single layer from an OCI registry starting with a byte offset. This can be used to
    /// continue downloading a layer after a network error. Please note that when doing a partial
    /// download (meaning it returns the [`BlobResponse::Partial`] variant), the layer digest is not
    /// verified as all the bytes are not available. The returned blob response will contain the
    /// header from the request digest, if it was set, that can be used (in addition to the digest
    /// from the layer) to verify the blob once all the bytes have been downloaded. Failure to do
    /// this means your content will not be verified.
    ///
    /// Returns [`BlobResponse`] which indicates if the response was a full or partial response.
    pub async fn pull_blob_stream_partial(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
        offset: u64,
        length: Option<u64>,
    ) -> Result<BlobResponse> {
        let layer = layer.as_layer_descriptor();
        let digest = layer.digest;
        let partial = PartialDigest::new(digest)?;
        let (response, url) = self
            .pull_blob_response(image, layer, Some(offset), length)
            .await?;
        match response.status() {
            StatusCode::OK => {
                let digests = BlobDigests::new(response.headers(), partial.expected()?)?;
                Ok(BlobResponse::Full(verified_blob_stream(response, digests)))
            }
            StatusCode::PARTIAL_CONTENT => {
                let header = partial.header(response.headers())?;
                Ok(BlobResponse::Partial(blob_stream(response, header)))
            }
            _ => Err(response_error(response, &url).await),
        }
    }

    /// Retrieve the descriptor from the registry or one of its alternate URLs.
    async fn pull_blob_response(
        &self,
        image: &Reference,
        layer: LayerDescriptor<'_>,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> Result<(transport::Response, String)> {
        let range = match (offset, length) {
            (Some(offset), Some(length)) => {
                let end = (offset + length).saturating_sub(1);
                Some(format!("bytes={offset}-{end}"))
            }
            (Some(offset), None) => Some(format!("bytes={offset}-")),
            (None, _) => None,
        };

        let mut url = self.config.to_v2_blob_url(image, layer.digest);
        let mut response = self
            .send_blob_get(image, &url, range.as_deref(), false)
            .await?;

        if let Some(urls) = &layer.urls {
            for alternate_url in urls {
                if response.status().is_success() {
                    break;
                }

                let alternate_url = Url::parse(alternate_url)
                    .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;

                if alternate_url.scheme() == "http" || alternate_url.scheme() == "https" {
                    // NOTE: we must not authenticate on additional URLs as those
                    // can be abused to leak credentials or tokens.  Please
                    // refer to CVE-2020-15157 for more information.
                    let mut request = self
                        .request(Method::GET, &alternate_url)?
                        .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST);
                    if let Some(range) = &range {
                        request = request.header(RANGE, range);
                    }
                    response = request.send().await?;
                    url = alternate_url.into();
                }
            }
        }

        Ok((response, url))
    }

    async fn send_blob_get(
        &self,
        image: &Reference,
        url: &str,
        range: Option<&str>,
        identity_encoding: bool,
    ) -> Result<transport::Response> {
        self.send_pull(image, || {
            let mut request = self
                .request(Method::GET, url)?
                .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST);
            if let Some(range) = range {
                request = request.header(RANGE, range);
            }
            if identity_encoding {
                request = request.header(http::header::ACCEPT_ENCODING, "identity");
            }
            Ok(request)
        })
        .await
    }

    /// Begin either kind of upload with an empty, replayable POST.
    pub(crate) async fn begin_upload(&self, image: &Reference) -> Result<(Url, UploadAuth)> {
        let url = &self.config.to_v2_blob_upload_url(image);
        let mut pending = None;
        let (res, session) = self
            .send_replayable(image, Replay::BeginUpload(&mut pending), || {
                Ok(self.request(Method::POST, url)?.header(CONTENT_LENGTH, 0))
            })
            .await?;

        // OCI spec requires the status code be 202 Accepted to successfully begin the push process
        let location = self
            .extract_location_header(image, res, url, &StatusCode::ACCEPTED)
            .await?;
        let location = upload_url(&location)?;
        if let UploadAuth::Accepted(value) = &session {
            value.allow_upload();
        }
        if let Some(grant) = pending {
            grant.accept(&self.tokens, image).await;
        }
        Ok((location, session))
    }

    /// Closes the chunked push session
    ///
    /// Returns the pullable URL for the image
    pub(crate) async fn end_push_chunked_session(
        &self,
        location: &str,
        session: &UploadAuth,
        image: &Reference,
        digest: &str,
    ) -> Result<String> {
        let url = Url::parse_with_params(location, &[("digest", digest)])
            .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))?;
        self.request(Method::PUT, &url)?
            .header(CONTENT_LENGTH, 0)
            .send_upload(image, session, url.as_str(), Some(digest))
            .await
            .map(|(location, _)| location)
    }

    /// Pushes a layer to a registry as a monolithical blob.
    ///
    /// Returns the URL location for the next layer
    async fn push_stream_monolithically(
        &self,
        mut url: Url,
        session: &UploadAuth,
        image: &Reference,
        layer: impl Stream<Item = Result<bytes::Bytes>> + Send + 'static,
        size: u64,
        blob_digest: &str,
    ) -> Result<String> {
        url.query_pairs_mut().append_pair("digest", blob_digest);

        debug!(size, location = ?url, "Pushing monolithically");
        self.request(Method::PUT, &url)?
            .header(CONTENT_LENGTH, size)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(transport::stream_body(layer))
            .send_upload(image, session, url.as_str(), Some(blob_digest))
            .await
            .map(|(location, _)| location)
    }

    /// Pushes a layer to a registry as a monolithical blob.
    ///
    /// Returns the URL location for the next layer
    async fn push_monolithically(
        &self,
        mut url: Url,
        session: &UploadAuth,
        image: &Reference,
        layer: bytes::Bytes,
        blob_digest: &str,
    ) -> Result<String> {
        url.query_pairs_mut().append_pair("digest", blob_digest);

        debug!(size = layer.len(), location = ?url, "Pushing monolithically");

        self.request(Method::PUT, &url)?
            .header(CONTENT_LENGTH, layer.len())
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(layer)
            .send_upload(image, session, url.as_str(), Some(blob_digest))
            .await
            .map(|(location, _)| location)
    }

    /// Pushes a single chunk of a blob to a registry, as part of a chunked blob upload.
    /// The caller is responsible for chunking the blob data into smaller parts, if needed.
    ///
    /// Returns the URL location for the next chunk, alongside the start of the next range to upload.
    pub(crate) async fn push_chunk(
        &self,
        location: &str,
        session: &mut UploadAuth,
        image: &Reference,
        blob_chunk: bytes::Bytes,
        range_start: usize,
    ) -> Result<(String, usize)> {
        if blob_chunk.is_empty() {
            return Err(OciDistributionError::PushNoDataError);
        };

        let chunk_size = blob_chunk.len();
        let end_range_inclusive = range_start + chunk_size - 1;
        let content_range = format!("{range_start}-{end_range_inclusive}");

        debug!(
            ?range_start,
            ?end_range_inclusive,
            chunk_size,
            ?location,
            ?content_range,
            "Pushing chunk"
        );

        let (next, accepted) = self
            .request(Method::PATCH, location)?
            .header(CONTENT_RANGE, content_range)
            .header(CONTENT_LENGTH, chunk_size)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(blob_chunk)
            .send_upload(image, session, location, None)
            .await?;
        if let Some(accepted) = accepted {
            *session = accepted;
        }
        Ok((next, end_range_inclusive + 1))
    }

    /// Sends `stream` to an already-open chunked upload session as a series of PATCH requests.
    ///
    /// `on_chunk` is invoked with each chunk right before it is sent, allowing callers to
    /// incrementally compute a digest or otherwise observe the data without buffering it.
    ///
    /// `stream` can hand this function chunks of any size, for example the small, uneven
    /// pieces a [`std::io::Read`] with short reads produces. This function combines them
    /// into `self.push_chunk_size` batches before it sends each one, so the number of PATCH
    /// requests tracks the blob size, not how finely the input arrived. It still splits a
    /// stream item bigger than `self.push_chunk_size` into more than one PATCH. At most one
    /// batch's worth of bytes sits in memory beyond what `stream` itself buffers.
    ///
    /// Returns the upload location to use for the final commit request, alongside the total
    /// number of bytes sent.
    async fn push_stream_chunks(
        &self,
        location: String,
        session: &mut UploadAuth,
        image: &Reference,
        blob_data_stream: impl Stream<Item = Result<bytes::Bytes>> + Send + 'static,
        mut on_chunk: impl FnMut(&bytes::Bytes),
    ) -> Result<(String, u64)> {
        let mut location = location;
        let mut range_start = 0;
        let mut size = 0u64;
        // Bytes carried over from an earlier, smaller stream item,
        // until there are enough of them for a full chunk. Usually
        // stays empty: most callers already hand this function items
        // of `push_chunk_size` or more.
        let mut pending = bytes::BytesMut::new();

        let mut blob_data_stream = pin!(blob_data_stream);

        while let Some(blob_data) = blob_data_stream.next().await {
            let mut blob_data = blob_data?;
            if blob_data.is_empty() {
                continue;
            }

            // Send leftovers from the previous stream item first, if any. This is the only place
            // where `pending` is used, so it never grows beyond `push_chunk_size`.
            if !pending.is_empty() {
                let take = (self.push_chunk_size - pending.len()).min(blob_data.len());
                pending.extend_from_slice(&blob_data.split_to(take));
                if pending.len() < self.push_chunk_size {
                    continue;
                }
                let chunk = pending.split().freeze();
                size += chunk.len() as u64;
                on_chunk(&chunk);
                (location, range_start) = self
                    .push_chunk(&location, session, image, chunk, range_start)
                    .await?;
            }

            // Now send as many full chunks as we can from the current stream item. If the stream item is
            // larger than `push_chunk_size`, this will send multiple PATCH requests, each with a full chunk.
            // If the stream item is smaller than `push_chunk_size`, it will be carried over to the next iteration.
            while blob_data.len() >= self.push_chunk_size {
                let chunk = blob_data.split_to(self.push_chunk_size);
                size += chunk.len() as u64;
                on_chunk(&chunk);
                (location, range_start) = self
                    .push_chunk(&location, session, image, chunk, range_start)
                    .await?;
            }
            if !blob_data.is_empty() {
                pending.extend_from_slice(&blob_data);
            }
        }

        if !pending.is_empty() {
            let chunk = pending.freeze();
            size += chunk.len() as u64;
            on_chunk(&chunk);
            (location, _) = self
                .push_chunk(&location, session, image, chunk, range_start)
                .await?;
        }

        Ok((location, size))
    }

    /// Mounts a blob to the provided reference, from the given source
    pub async fn mount_blob(
        &self,
        image: &Reference,
        source: &Reference,
        digest: &str,
    ) -> Result<()> {
        let base_url = self.config.to_v2_blob_upload_url(image);
        let url = Url::parse_with_params(
            &base_url,
            &[("mount", digest), ("from", source.repository())],
        )
        .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;

        self.request(Method::POST, &url)?
            .send_upload(image, &UploadAuth::Registry, url.as_str(), Some(digest))
            .await?;

        Ok(())
    }

    /// Pushes the manifest for a specified image
    ///
    /// Returns the pullable manifest URL and the locally computed digest of
    /// the manifest that was sent.
    pub async fn push_manifest(
        &self,
        image: &Reference,
        manifest: &OciManifest,
    ) -> Result<ManifestPushResponse> {
        let content_type = manifest.content_type().parse().unwrap();

        // Serialize the manifest with a canonical json formatter, as described at
        // https://github.com/opencontainers/image-spec/blob/main/considerations.md#json
        let mut body = Vec::new();
        let mut ser = serde_json::Serializer::with_formatter(&mut body, CanonicalFormatter::new());
        manifest.serialize(&mut ser).unwrap();

        self.push_manifest_raw(image, body, content_type).await
    }

    /// Pushes the manifest, provided as raw bytes, for a specified image
    ///
    /// Returns the pullable manifest URL and the locally computed digest of
    /// the manifest that was sent.
    pub async fn push_manifest_raw(
        &self,
        image: &Reference,
        body: impl Into<bytes::Bytes>,
        content_type: HeaderValue,
    ) -> Result<ManifestPushResponse> {
        let url = self.config.to_v2_manifest_url(image);
        debug!(?url, ?content_type, "push manifest");

        let body = body.into();

        // Calculate the digest of the manifest ourselves rather than trusting
        // any digest the registry hands back. The distribution spec requires
        // the registry to store the manifest byte-for-byte and requires
        // `Docker-Content-Digest` to equal the client-provided digest, so this
        // is also useful as a fallback if the remote registry is violating the
        // OCI Distribution Specification and omits the `Location` header.
        // See below for more details.
        let manifest_hash = sha256_digest(&body);

        let mut pending = None;
        let (res, _) = self
            .send_replayable(image, Replay::Manifest(&mut pending), || {
                Ok(self
                    .request(Method::PUT, &url)?
                    .header(CONTENT_TYPE, content_type.clone())
                    .body(body.clone()))
            })
            .await?;

        if res.status() == StatusCode::CREATED {
            for value in checked_digest_headers(res.headers(), Some(&manifest_hash))? {
                if value.as_str() != manifest_hash {
                    value.verify(&body)?;
                }
            }
        }
        let ret = self
            .extract_location_header(image, res, &url, &StatusCode::CREATED)
            .await;

        let url = if matches!(ret, Err(OciDistributionError::RegistryNoLocationError)) {
            // The registry is violating the OCI Distribution Spec, BUT the OCI
            // image/artifact has been uploaded successfully.
            // The `Location` header contains the sha256 digest of the manifest,
            // we can reuse the value we calculated before.
            // The workaround is there because repositories such as
            // AWS ECR are violating this aspect of the spec. This at least let the
            // oci-distribution users interact with these registries.
            warn!("Registry is not respecting the OCI Distribution Specification: it didn't return the Location of the uploaded Manifest inside of the response headers. Working around this issue...");

            self.config
                .to_v2_manifest_url(&image.clone_with_digest(manifest_hash.clone()))
        } else {
            ret?
        };
        if let Some(grant) = pending {
            grant.accept(&self.tokens, image).await;
        }

        Ok(ManifestPushResponse {
            url,
            digest: manifest_hash,
        })
    }

    /// Pulls the referrers for the given image filtering by the optionally provided artifact type.
    ///
    /// The referrers API is defined on the digest of a manifest, so `image` must be a
    /// reference by digest. For a reference by tag, this function returns
    /// [`OciDistributionError::DigestRequired`] and sends no request. To get the
    /// referrers of a tag, resolve the tag with [`Client::fetch_manifest_digest`] and
    /// build the reference by digest with [`Reference::clone_with_digest`].
    ///
    /// Implements the [OCI Distribution Spec referrers API][oci-referrers] with an automatic
    /// fallback to the [referrers tag schema][oci-tag-schema] when the registry returns a
    /// `404 Not Found` for the native endpoint (as required by the spec).
    ///
    /// Many registries (e.g. ghcr.io) do not implement the native
    /// `/v2/<name>/referrers/<digest>` endpoint and return 404 instead. The OCI spec
    /// defines a fallback: the referrers index is stored as a regular OCI Image Index
    /// under a tag derived from the subject digest by replacing `:` with `-`
    /// (e.g. `sha256:abc…` → tag `sha256-abc…`).
    ///
    /// A registry may ignore the `artifact_type` filter. It reports a filter that it
    /// applied in the `OCI-Filters-Applied` header of the response. When the registry
    /// does not report the filter, it is applied client-side.
    ///
    /// When the fallback is used, `artifact_type` filtering is applied client-side,
    /// since the tag schema stores a single unfiltered index with no query-parameter
    /// support.
    ///
    /// An absent fallback tag yields an empty index. Other request failures propagate.
    ///
    /// [oci-referrers]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers
    /// [oci-tag-schema]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#referrers-tag-schema
    pub async fn pull_referrers(
        &self,
        image: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<OciImageIndex> {
        let url = self.config.to_v2_referrers_url(image, artifact_type)?;
        debug!("Pulling referrers from {}", url);

        let res = self
            .send_pull(image, || {
                Ok(self
                    .request(Method::GET, &url)?
                    .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST))
            })
            .await?;
        // Only a complete 404 can select the legacy tag endpoint.
        if res.status() == StatusCode::NOT_FOUND {
            error_body(res, &url).await?;
            debug!(
                url = %url,
                "Native referrers API returned 404; falling back to OCI referrers tag schema"
            );
            return self
                .pull_referrers_via_tag_schema(image, artifact_type)
                .await;
        }

        let filter_applied = artifact_type.is_some()
            && is_referrers_filter_applied(
                res.headers()
                    .get(OCI_FILTERS_APPLIED_HEADER)
                    .and_then(|value| value.to_str().ok()),
                ARTIFACT_TYPE_FILTER,
            );
        let body = metadata(res, &url).await?;
        let mut index: OciImageIndex = serde_json::from_slice(&body)
            .map_err(|e| OciDistributionError::ManifestParsingError(e.to_string()))?;

        // The registry may ignore the filter. It reports a filter that it applied in a
        // header (spec v1.1.1), or in an annotation of the index (spec v1.1.0-rc1).
        if let Some(at) = artifact_type {
            let filters_annotation = index
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.get(REFERRERS_FILTERS_APPLIED_ANNOTATION))
                .map(String::as_str);
            if !filter_applied
                && !is_referrers_filter_applied(filters_annotation, ARTIFACT_TYPE_FILTER)
            {
                index
                    .manifests
                    .retain(|entry| entry.artifact_type.as_deref() == Some(at));
            }
        }

        Ok(index)
    }

    /// Pulls the referrers index using the OCI referrers tag schema fallback.
    ///
    /// The tag is the subject digest with `:` replaced by `-`
    /// (e.g. `sha256:abc…` → `sha256-abc…`).
    ///
    /// If `artifact_type` is provided, the returned index is filtered client-side
    /// to include only entries whose `artifact_type` matches.
    ///
    /// If the tag does not exist or does not contain a valid image index, an empty
    /// `OciImageIndex` is returned as per the OCI spec recommendation.
    async fn pull_referrers_via_tag_schema(
        &self,
        image: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<OciImageIndex> {
        let digest = image
            .digest()
            .ok_or_else(|| OciDistributionError::DigestRequired(image.whole()))?;

        let fallback_tag = digest.replace(':', "-");
        let mut fallback_ref = Reference::with_tag(
            image.registry().to_string(),
            image.repository().to_string(),
            fallback_tag.clone(),
        );

        if image.namespace().is_some() {
            fallback_ref.set_mirror_registry(image.resolve_registry().into());
        }
        debug!(
            tag = %fallback_tag,
            "Pulling referrers via tag schema"
        );

        let manifest = match self._pull_manifest(&fallback_ref).await {
            Ok((manifest, _digest)) => manifest,
            Err(e) => match &e {
                OciDistributionError::ImageManifestNotFoundError(_)
                | OciDistributionError::ServerError { code: 404, .. } => {
                    debug!(
                        error = ?e,
                        "Referrers tag schema not found; assuming no referrers"
                    );
                    return Ok(empty_image_index());
                }
                OciDistributionError::RegistryError {
                    code: 404,
                    envelope,
                    ..
                } if !envelope.errors.is_empty()
                    && envelope.errors.iter().all(|e| {
                        matches!(
                            e.code,
                            OciErrorCode::ManifestUnknown
                                | OciErrorCode::NameUnknown
                                | OciErrorCode::NotFound
                        )
                    }) =>
                {
                    return Ok(empty_image_index())
                }
                _ => return Err(e),
            },
        };

        let mut index = match manifest {
            OciManifest::ImageIndex(idx) => idx,
            OciManifest::Image(_) => {
                return Err(OciDistributionError::SpecViolationError(format!(
                    "referrers tag schema: tag '{fallback_tag}' contains an Image manifest; \
                     expected an OCI Image Index"
                )));
            }
        };

        // Apply client-side artifact_type filtering when requested, since the tag
        // schema stores a single unfiltered index.
        if let Some(at) = artifact_type {
            index.manifests.retain(|entry| {
                entry
                    .artifact_type
                    .as_deref()
                    .map(|t| t == at)
                    .unwrap_or(false)
            });
        }

        Ok(index)
    }

    /// Lists available repositories in the registry.
    ///
    /// Implements the OCI Distribution Spec catalog endpoint (`/v2/_catalog`).
    /// Supports pagination via `n` (page size) and `last` (last repo from
    /// previous page).
    pub async fn catalog(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<CatalogResponse> {
        let url = self.config.to_catalog_url(image);
        self.list_page(image, auth, &url, n, last).await
    }

    async fn blob_location(
        &self,
        image: &Reference,
        res: transport::Response,
        url: &str,
        digest: &str,
    ) -> Result<String> {
        if res.status() == StatusCode::CREATED {
            let _ = digest_headers(res.headers(), Some(digest))?;
        }
        self.extract_location_header(image, res, url, &StatusCode::CREATED)
            .await
    }

    /// Returns the `Location` header of a response that has the expected status.
    ///
    /// `url` is the URL that the response came from. The function uses it only
    /// in error messages.
    async fn extract_location_header(
        &self,
        image: &Reference,
        res: transport::Response,
        url: &str,
        expected_status: &StatusCode,
    ) -> Result<String> {
        debug!(expected_status_code=?expected_status.as_u16(),
            status_code=?res.status().as_u16(),
            "extract location header");
        if res.status().eq(expected_status) {
            let location_header = res.headers().get(LOCATION);
            debug!(location=?location_header, "Location header");
            match location_header {
                None => Err(OciDistributionError::RegistryNoLocationError),
                Some(lh) => self.config.location_header_to_url(image, lh),
            }
        } else if res.status().is_success() && expected_status.is_success() {
            Err(OciDistributionError::SpecViolationError(format!(
                "Expected HTTP Status {}, got {} instead",
                expected_status,
                res.status(),
            )))
        } else {
            let code = res.status().as_u16();
            let effective_url = response_url(&res, url);
            let message = response_diagnostic(res).await;
            Err(OciDistributionError::ServerError {
                url: effective_url,
                code,
                message,
            })
        }
    }
}

// Upload sessions need a usable HTTP target before their grant can be shared.
// A manifest's optional result location has a different contract.
fn upload_url(location: &str) -> Result<Url> {
    let url =
        Url::parse(location).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OciDistributionError::UrlParseError(
            "expected HTTP upload URL".into(),
        ));
    }
    Ok(url)
}

async fn metadata(res: transport::Response, url: &str) -> Result<bytes::Bytes> {
    if res.status() != StatusCode::OK {
        return Err(response_error(res, url).await);
    }
    transport::collect_metadata(res.into_body()).await
}

// Retain the observed HTTP status even if the diagnostic stream fails.
// A plain 404/410 denotes absence to callers. An incomplete envelope
// must never be treated as a plain missing-object response.
async fn error_body(res: transport::Response, url: &str) -> Result<bytes::Bytes> {
    let status = res.status();
    let absence = matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE);
    // Allow some room for verbose messages around the typed absence codes.
    let limit = if absence {
        ABSENCE_BYTES
    } else {
        DIAGNOSTIC_BYTES
    };
    transport::collect_limited(res.into_body(), limit)
        .await
        .map_err(|_| {
            if absence {
                OciDistributionError::RegistryError {
                    code: status.as_u16(),
                    url: url.into(),
                    envelope: OciEnvelope { errors: vec![] },
                }
            } else {
                registry_error(status, b"response body unavailable or too large", url)
            }
        })
}

async fn response_error(res: transport::Response, url: &str) -> OciDistributionError {
    let status = res.status();
    let url = response_url(&res, url);
    match error_body(res, &url).await {
        Ok(body) => registry_error(status, &body, &url),
        Err(error) => error,
    }
}

/// Builds the error that corresponds to a non-`200 OK` registry response.
///
/// The OCI spec technically does not allow any codes but 200, 500, 401, and 404.
/// Obviously, HTTP servers are going to send other codes. This tries to catch the
/// obvious ones (4XX, 5XX). Anything else is just treated as an error.
pub(crate) fn registry_error(status: StatusCode, body: &[u8], url: &str) -> OciDistributionError {
    match status {
        StatusCode::UNAUTHORIZED => OciDistributionError::UnauthorizedError {
            url: url.to_string(),
        },
        s if s.is_success() => OciDistributionError::SpecViolationError(format!(
            "Expected HTTP Status {}, got {} instead",
            StatusCode::OK,
            status,
        )),
        // The HTTP transport must follow redirects. If a redirect gets to
        // this point, the transport did not follow it.
        s if s.is_redirection() => OciDistributionError::ServerError {
            code: s.as_u16(),
            url: url.to_string(),
            message: "the registry redirected the request, but the HTTP transport of the client \
                      did not follow the redirect"
                .to_string(),
        },
        s if s.is_client_error() => {
            match serde_json::from_slice::<OciEnvelope>(body) {
                // According to the OCI spec, we should see an error in the message body.
                Ok(mut envelope) => {
                    // Keep the complete set of codes or none. A prefix could
                    // incorrectly classify a mixed response as absence.
                    let bytes = envelope
                        .errors
                        .iter()
                        .map(|e| {
                            std::mem::size_of::<OciError>()
                                + match &e.code {
                                    OciErrorCode::Other(code) => code.len(),
                                    _ => 0,
                                }
                        })
                        .sum::<usize>();
                    if bytes > DIAGNOSTIC_BYTES {
                        envelope.errors = Vec::new();
                    }
                    if bytes + body.len() > DIAGNOSTIC_BYTES {
                        for error in &mut envelope.errors {
                            error.message = String::new();
                            error.detail = serde_json::Value::Null;
                        }
                    }
                    envelope.errors.shrink_to_fit();
                    OciDistributionError::RegistryError {
                        code: s.as_u16(),
                        envelope,
                        url: url.to_string(),
                    }
                }
                // A malformed OCI envelope is inconclusive, never plain absence.
                Err(_)
                    if matches!(s, StatusCode::NOT_FOUND | StatusCode::GONE)
                        && body.trim_ascii_start().starts_with(b"{")
                        && serde_json::from_slice::<serde_json::Value>(body)
                            .map_or(true, |object| object.get("errors").is_some()) =>
                {
                    OciDistributionError::RegistryError {
                        code: s.as_u16(),
                        url: url.into(),
                        envelope: OciEnvelope { errors: vec![] },
                    }
                }
                Err(_) => OciDistributionError::ServerError {
                    code: s.as_u16(),
                    url: url.to_string(),
                    message: diagnostic(body),
                },
            }
        }
        // All the other status codes: mostly 5xx, but also 1xx and non-standard codes.
        // Use a lossy conversion so a non UTF-8 body doesn't hide the status code
        s => OciDistributionError::ServerError {
            code: s.as_u16(),
            url: url.to_string(),
            message: diagnostic(body),
        },
    }
}

// Token responses are small JSON documents. Refusals are copied to all
// exchange waiters, so keep diagnostics much smaller and retain the status
// even if the response body is unavailable or exceeds the budget.
const TOKEN_BYTES: usize = 1024 * 1024;
const DIAGNOSTIC_BYTES: usize = 8 * 1024;
const ABSENCE_BYTES: usize = 2 * DIAGNOSTIC_BYTES;

fn diagnostic(body: &[u8]) -> String {
    if body.len() <= DIAGNOSTIC_BYTES {
        let text = String::from_utf8_lossy(body);
        if text.len() <= DIAGNOSTIC_BYTES {
            return text.into_owned();
        }
    }
    "response body too large".into()
}

async fn response_diagnostic(response: transport::Response) -> String {
    match transport::collect_limited(response.into_body(), DIAGNOSTIC_BYTES).await {
        Ok(bytes) => diagnostic(&bytes),
        Err(_) => "response body unavailable or too large".into(),
    }
}

/// Returns the URL that produced `response`.
///
/// A transport that follows a redirect can record the URL it ended on in an
/// [`transport::EffectiveUrl`] extension of the response. If the response
/// carries no such record, the function returns `requested`, the URL of the
/// request.
fn response_url(response: &transport::Response, requested: &str) -> String {
    response
        .extensions()
        .get::<transport::EffectiveUrl>()
        .map(|uri| uri.0.to_string())
        .unwrap_or_else(|| requested.to_string())
}

/// Returns the value of the `Content-Length` header of `headers`.
fn content_length_header(headers: &HeaderMap) -> Option<u64> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// The header in which a registry lists the filters it applied to a referrers response.
const OCI_FILTERS_APPLIED_HEADER: &str = "OCI-Filters-Applied";
/// The index annotation which had the role of [`OCI_FILTERS_APPLIED_HEADER`] in version
/// 1.1.0-rc1 of the distribution specification.
const REFERRERS_FILTERS_APPLIED_ANNOTATION: &str = "org.opencontainers.referrers.filtersApplied";
/// The name of the `artifactType` filter in the list of applied filters.
const ARTIFACT_TYPE_FILTER: &str = "artifactType";

/// Returns whether `requested` is in `applied`, the comma-separated list of the filters
/// that a registry applied to a referrers response.
fn is_referrers_filter_applied(applied: Option<&str>, requested: &str) -> bool {
    applied.is_some_and(|applied| applied.split(',').any(|filter| filter == requested))
}

/// Returns an empty OCI Image Index, as used when no referrers exist.
fn empty_image_index() -> OciImageIndex {
    OciImageIndex {
        schema_version: 2,
        media_type: Some(crate::manifest::OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
        artifact_type: None,
        annotations: None,
        manifests: vec![],
    }
}

fn verified_blob_stream(response: transport::Response, digests: BlobDigests) -> SizedStream {
    let mut blob = blob_stream(response, digests.first_header().map(str::to_owned));
    blob.stream = VerifyingStream::new(blob.stream, digests).boxed();
    blob
}

fn blob_stream(response: transport::Response, digest_header_value: Option<String>) -> SizedStream {
    let headers = response.headers();
    let content_length = response
        .body()
        .size_hint()
        .exact()
        .or_else(|| content_length_header(headers));
    let stream = response
        .into_body()
        .into_data_stream()
        .map_err(std::io::Error::other)
        .boxed();
    SizedStream {
        content_length,
        digest_header_value,
        stream,
    }
}

/// Builds a request that a [`Client`] sends through its transport.
///
/// This type adds to [`http::request::Builder`] the operations that the
/// client needs: query parameters, registry credentials and a transport body.
struct RequestBuilderWrapper<'a> {
    client: &'a Client,
    url: Url,
    builder: http::request::Builder,
    body: transport::Body,
}

impl<'a> RequestBuilderWrapper<'a> {
    /// Creates a builder for a `method` request to `url`.
    ///
    /// The request has the `User-Agent` header from the client configuration.
    fn from_client(client: &'a Client, method: Method, url: impl AsRef<str>) -> Result<Self> {
        let url = Url::parse(url.as_ref())
            .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        let builder = http::Request::builder()
            .method(method)
            .header(USER_AGENT, client.config.user_agent);
        Ok(Self {
            client,
            url,
            builder,
            body: transport::Body::empty(),
        })
    }

    /// Appends a query parameter to the URL of the request.
    fn query(mut self, name: &str, value: impl std::fmt::Display) -> Self {
        self.url
            .query_pairs_mut()
            .append_pair(name, &value.to_string());
        self
    }

    /// Sets a header of the request.
    ///
    /// If the name or the value is not valid, [`Self::build`] returns an error.
    /// [`http::request::Builder::header`] works in the same way.
    fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.builder = self.builder.header(key, value);
        self
    }

    /// Sets the body of the request.
    fn body(mut self, body: impl Into<transport::Body>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets the `Accept` header of the request.
    fn apply_accept(self, accept: &[&str]) -> Self {
        self.header(ACCEPT, accept.join(", "))
    }

    /// Returns whether the request being built is addressed to the registry the
    /// credentials of `image` belong to.
    ///
    /// The upload `Location` returned by a registry may be absolute and point at
    /// another host (e.g. a signed URL of a cloud storage provider), which the
    /// distribution specification permits. Sending the `Authorization` header
    /// there is what it does not permit: clients "MUST NOT forward Authorization
    /// headers across host boundaries unless explicitly configured to do so".
    /// See also CVE-2020-15157.
    ///
    /// A same-host location that drops back from https to http is treated the
    /// same way, since the credentials would otherwise go out in the clear.
    fn targets_credential_registry(&self, image: &Reference) -> Result<bool> {
        self.client
            .config
            .targets_credential_registry(&self.url, image)
    }

    /// Adds the credentials that the caller gives to the request.
    fn apply_credentials(self, auth: &RegistryAuth) -> Result<Self> {
        let authorization = match auth {
            RegistryAuth::Anonymous => return Ok(self),
            RegistryAuth::Basic(username, password) => basic_authorization(username, password)?,
            RegistryAuth::Bearer(token) => bearer_authorization(token)?,
        };
        Ok(self.header(AUTHORIZATION, authorization))
    }

    /// Updates request as necessary for authentication.
    ///
    /// If the client has a bearer token for `image` and `op`, this function
    /// puts the token in an `Authorization` header. If the client has HTTP
    /// Basic Auth credentials, this function puts them in that header.
    ///
    /// If the request goes to a host that is not the registry of the
    /// credentials, this function does not add credentials. Refer to
    /// [`Self::targets_credential_registry`].
    async fn apply_auth(self, image: &Reference, op: RegistryOperation) -> Result<Self> {
        // NOTE: we must not authenticate requests addressed outside of the
        // registry, as those can be abused to leak credentials or tokens.
        // Please refer to CVE-2020-15157 for more information.
        if !self.targets_credential_registry(image)? {
            debug!(
                registry = image.resolve_registry(),
                "Not authenticating a request addressed outside of the registry"
            );
            return Ok(self);
        }

        let Some(grant) = self.client.get_auth_token(image, op).await? else {
            return Ok(self);
        };
        self.apply_token(&grant.token)
    }

    // A shared grant can change between chunks. Keep the accepted method
    // for an empty slot and recheck compatibility whenever a waiter wakes.
    async fn apply_upload_auth(
        self,
        image: &Reference,
        session: &UploadAuth,
    ) -> Result<(Self, Option<GrantSource<UploadRefresh>>)> {
        if matches!(session, UploadAuth::Anonymous) || !self.targets_credential_registry(image)? {
            return Ok((self, None));
        }
        let op = RegistryOperation::Push;
        let tokens = &self.client.tokens;
        let UploadAuth::Accepted(accepted) = session else {
            let Some(auth) = self
                .client
                .auth_store
                .read()
                .await
                .get(image.resolve_registry())
                .cloned()
            else {
                return Ok((self, None));
            };
            if let Some(value) = tokens.snapshot(image, op).await {
                return Ok((
                    self.apply_token(&value.token)?,
                    Some(GrantSource::Cached(value)),
                ));
            }
            let Some(grant) = self.client.discover_push(image, &auth).await? else {
                return Ok((self, None));
            };
            return Ok((self.apply_token(&grant.value().token)?, Some(grant)));
        };
        let mut snapshot = tokens.snapshot_with_generation(image, op).await;
        let (challenge, generation, guard) = loop {
            let (cached, generation) = snapshot;
            let occupied = cached.is_some();
            if let Some(current) = cached {
                if Arc::ptr_eq(&current, accepted) {
                    return Ok((self.apply_token(&current.token)?, None));
                }
                // A manifest can establish a matching Bearer challenge, but
                // cannot by itself change the method accepted by this upload.
                let compatible = match (&accepted.token, &current.token) {
                    (RegistryTokenType::Bearer(_), RegistryTokenType::Bearer(_)) => {
                        current.challenge == accepted.challenge
                    }
                    _ => current.upload_compatible(),
                };
                if compatible {
                    return Ok((
                        self.apply_token(&current.token)?,
                        Some(GrantSource::Cached(current)),
                    ));
                }
            }
            let Some(challenge) = &accepted.challenge else {
                let request = self.apply_token(&accepted.token)?;
                let restore = (!occupied).then(|| {
                    GrantSource::Pending(UploadRefresh {
                        generation,
                        value: accepted.clone(),
                        guard: None,
                        discovery: None,
                    })
                });
                return Ok((request, restore));
            };
            if accepted.reusable_bearer() {
                return Ok((self.apply_token(&accepted.token)?, None));
            }
            if occupied {
                // Refresh privately without displacing an incompatible grant.
                break (challenge, generation, None);
            }
            match tokens.lock_push_refresh(image, generation, challenge).await {
                Ok(guard) => break (challenge, generation, Some(guard)),
                Err(observed) => snapshot = observed,
            }
        };
        let auth = self
            .client
            .auth_store
            .read()
            .await
            .get(image.resolve_registry())
            .cloned()
            .ok_or_else(|| OciDistributionError::UnauthorizedError {
                url: self.url.to_string(),
            })?;
        let value = self
            .client
            .exchange_bearer(image, &auth, op, challenge.clone())
            .await?;
        let request = self.apply_token(&value.token)?;
        let refresh = UploadRefresh {
            generation,
            guard: guard.filter(|_| value.live()),
            discovery: None,
            value: Arc::new(value),
        };
        Ok((request, Some(GrantSource::Pending(refresh))))
    }

    // Send once. Only a validated PATCH, final PUT or mount may publish a refresh.
    async fn send_upload(
        self,
        image: &Reference,
        session: &UploadAuth,
        url: &str,
        digest: Option<&str>,
    ) -> Result<(String, Option<UploadAuth>)> {
        let client = self.client;
        let (request, grant) = self.apply_upload_auth(image, session).await?;
        let response = request.send().await?;
        let location = match digest {
            Some(digest) => client.blob_location(image, response, url, digest).await?,
            None => {
                client
                    .extract_location_header(image, response, url, &StatusCode::ACCEPTED)
                    .await?
            }
        };
        let mut accepted = None;
        if let Some(grant) = grant {
            if digest.is_none() {
                upload_url(&location)?;
                accepted = UploadAuth::from_grant(grant.value());
            }
            // A mount uses Registry with a digest and proves no upload method.
            if !matches!(session, UploadAuth::Registry) || digest.is_none() {
                grant.value().allow_upload();
            }
            if let Some(refresh) = grant.into_pending() {
                refresh.accept(&client.tokens, image).await;
            }
        }
        Ok((location, accepted))
    }

    fn apply_token(self, token: &RegistryTokenType) -> Result<Self> {
        let authorization = match token {
            RegistryTokenType::Bearer(token) => {
                debug!("Using bearer token authentication.");
                bearer_authorization(token.token())?
            }
            RegistryTokenType::Basic(username, password) => {
                debug!("Using HTTP basic authentication.");
                basic_authorization(username, password)?
            }
        };
        Ok(self.header(AUTHORIZATION, authorization))
    }

    /// Builds the request.
    fn build(self) -> Result<transport::Request> {
        self.builder
            .uri(self.url.as_str())
            .body(self.body)
            .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))
    }

    /// Sends the request through the transport of the client.
    async fn send(self) -> Result<transport::Response> {
        let client = self.client;
        let request = self.build()?;
        client
            .transport
            .clone()
            .oneshot(request)
            .await
            .map_err(transport::into_oci_error)
    }
}

/// Builds the value of an `Authorization` header for HTTP Basic Auth.
fn basic_authorization(username: &str, password: &str) -> Result<HeaderValue> {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    authorization_header_value(format!("Basic {credentials}"))
}

/// Builds the value of an `Authorization` header for a bearer token.
fn bearer_authorization(token: &str) -> Result<HeaderValue> {
    authorization_header_value(format!("Bearer {token}"))
}

/// Builds the value of an `Authorization` header. The function marks the value
/// as sensitive, so the debug output does not show the credentials.
fn authorization_header_value(value: String) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(&value)
        .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))?;
    value.set_sensitive(true);
    Ok(value)
}

/// The encoding of the certificate
#[derive(Debug, Clone)]
pub enum CertificateEncoding {
    #[allow(missing_docs)]
    Der,
    #[allow(missing_docs)]
    Pem,
}

/// A x509 certificate
#[derive(Debug, Clone)]
pub struct Certificate {
    /// Which encoding is used by the certificate
    pub encoding: CertificateEncoding,

    /// Actual certificate
    pub data: Vec<u8>,
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        feature = "native-tls",
        feature = "rustls-tls",
        feature = "rustls-tls-no-provider"
    )
))]
impl TryFrom<&Certificate> for reqwest::Certificate {
    type Error = OciDistributionError;

    fn try_from(cert: &Certificate) -> Result<Self> {
        match cert.encoding {
            CertificateEncoding::Der => Ok(reqwest::Certificate::from_der(cert.data.as_slice())?),
            CertificateEncoding::Pem => Ok(reqwest::Certificate::from_pem(cert.data.as_slice())?),
        }
    }
}

/// A client configuration
pub struct ClientConfig {
    /// Which protocol the client should use
    pub protocol: ClientProtocol,

    /// Accept invalid hostname. Defaults to false
    #[cfg(feature = "native-tls")]
    pub accept_invalid_hostnames: bool,

    /// Accept invalid certificates. Defaults to false
    pub accept_invalid_certificates: bool,

    /// Use monolithic push for pushing blobs. Defaults to false
    pub use_monolithic_push: bool,

    /// Use only the provided certificate roots.
    ///
    /// This option disables any native or built-in roots, and **only** uses
    /// the roots provided to this method.
    pub tls_certs_only: Vec<Certificate>,

    /// A list of extra root certificate to trust. This can be used to connect
    /// to servers using self-signed certificates
    pub extra_root_certificates: Vec<Certificate>,

    /// A function that defines the client's behaviour if an Image Index Manifest
    /// (i.e Manifest List) is encountered when pulling an image.
    /// Defaults to [current_platform_resolver],
    /// which attempts to choose an image matching the running OS and Arch.
    ///
    /// If set to None, an error is raised if an Image Index manifest is received
    /// during an image pull.
    pub platform_resolver: Option<Box<PlatformResolverFn>>,

    /// Maximum number of concurrent uploads to perform during a `push`
    /// operation.
    ///
    /// This defaults to [`DEFAULT_MAX_CONCURRENT_UPLOAD`].
    pub max_concurrent_upload: usize,

    /// Maximum number of concurrent downloads to perform during a `pull`
    /// operation.
    ///
    /// This defaults to [`DEFAULT_MAX_CONCURRENT_DOWNLOAD`].
    pub max_concurrent_download: usize,

    /// Default token expiration in seconds, to use when the token claim
    /// doesn't provide a value.
    ///
    /// This defaults to [`DEFAULT_TOKEN_EXPIRATION_SECS`].
    pub default_token_expiration_secs: usize,

    /// Enables a read timeout for the client.
    ///
    /// See [`reqwest::ClientBuilder::read_timeout`] for more information.
    pub read_timeout: Option<Duration>,

    /// Set a timeout for the connect phase for the client.
    ///
    /// See [`reqwest::ClientBuilder::connect_timeout`] for more information.
    pub connect_timeout: Option<Duration>,

    /// Set the `User-Agent` used by the client.
    ///
    /// This defaults to `oci-client/<version>` where `<version>` is the crate version.
    pub user_agent: &'static str,

    /// Set the `HTTPS PROXY` used by the client.
    ///
    /// This defaults to `None`.
    pub https_proxy: Option<String>,

    /// Set the `HTTP PROXY` used by the client.
    ///
    /// This defaults to `None`.
    pub http_proxy: Option<String>,

    /// Set the `NO PROXY` used by the client.
    ///
    /// This defaults to `None`.
    pub no_proxy: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            protocol: ClientProtocol::default(),
            #[cfg(feature = "native-tls")]
            accept_invalid_hostnames: false,
            accept_invalid_certificates: false,
            use_monolithic_push: false,
            tls_certs_only: Vec::new(),
            extra_root_certificates: Vec::new(),
            platform_resolver: Some(Box::new(current_platform_resolver)),
            max_concurrent_upload: DEFAULT_MAX_CONCURRENT_UPLOAD,
            max_concurrent_download: DEFAULT_MAX_CONCURRENT_DOWNLOAD,
            default_token_expiration_secs: DEFAULT_TOKEN_EXPIRATION_SECS,
            read_timeout: None,
            connect_timeout: None,
            user_agent: DEFAULT_USER_AGENT,
            https_proxy: None,
            http_proxy: None,
            no_proxy: None,
        }
    }
}

// URL construction helpers shared by the asynchronous and blocking clients.
impl ClientConfig {
    /// Returns whether a request to `target` is addressed to the registry the
    /// credentials of `image` belong to.
    ///
    /// The upload `Location` returned by a registry may be absolute and point at
    /// another host (e.g. a signed URL of a cloud storage provider), which the
    /// distribution specification permits. Sending the `Authorization` header
    /// there is what it does not permit: clients "MUST NOT forward Authorization
    /// headers across host boundaries unless explicitly configured to do so".
    /// See also CVE-2020-15157.
    ///
    /// A same-host location that drops back from https to http is treated the
    /// same way, since the credentials would otherwise go out in the clear.
    pub(crate) fn targets_credential_registry(
        &self,
        target: &Url,
        image: &Reference,
    ) -> Result<bool> {
        let registry = image.resolve_registry();
        let registry_url = Url::parse(&format!(
            "{scheme}://{registry}",
            scheme = self.protocol.scheme_for(registry)
        ))
        .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;

        if target.host_str() != registry_url.host_str() {
            return Ok(false);
        }
        if target.port_or_known_default() != registry_url.port_or_known_default() {
            return Ok(false);
        }
        // The registry is reached over https, the credentials must not go out
        // in the clear.
        if registry_url.scheme() == "https" && target.scheme() != "https" {
            return Ok(false);
        }

        Ok(true)
    }

    /// Helper function to convert location header to URL
    ///
    /// Location may be absolute (containing the protocol and/or hostname), or relative (containing just the URL path)
    /// Returns a properly formatted absolute URL
    ///
    /// An absolute location pointing at a different host is returned as is and
    /// will be followed, but requests to it are never authenticated (see
    /// `RequestBuilderWrapper::apply_auth`).
    pub(crate) fn location_header_to_url(
        &self,
        image: &Reference,
        location_header: &HeaderValue,
    ) -> Result<String> {
        let lh = location_header.to_str()?;
        if lh.starts_with("/") {
            let registry = image.resolve_registry();
            Ok(format!(
                "{scheme}://{registry}{lh}",
                scheme = self.protocol.scheme_for(registry)
            ))
        } else {
            Ok(lh.to_string())
        }
    }

    /// Convert a Reference to a v2 manifest URL.
    pub(crate) fn to_v2_manifest_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/{repository}/manifests/{reference}{ns}",
            scheme = self.protocol.scheme_for(registry),
            repository = reference.repository(),
            reference = if let Some(digest) = reference.digest() {
                digest
            } else {
                reference.tag().unwrap_or("latest")
            },
            ns = reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
        )
    }

    /// Convert a Reference to a v2 blob (layer) URL.
    pub(crate) fn to_v2_blob_url(&self, reference: &Reference, digest: &str) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/{repository}/blobs/{digest}{ns}",
            scheme = self.protocol.scheme_for(registry),
            repository = reference.repository(),
            ns = reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
        )
    }

    /// Convert a Reference to a v2 blob upload URL.
    pub(crate) fn to_v2_blob_upload_url(&self, reference: &Reference) -> String {
        self.to_v2_blob_url(reference, "uploads/")
    }

    pub(crate) fn to_list_tags_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/{repository}/tags/list{ns}",
            scheme = self.protocol.scheme_for(registry),
            repository = reference.repository(),
            ns = reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
        )
    }

    pub(crate) fn to_catalog_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/_catalog",
            scheme = self.protocol.scheme_for(registry),
        )
    }

    /// Convert a Reference to a v2 referrers URL.
    pub(crate) fn to_v2_referrers_url(
        &self,
        reference: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<String> {
        let digest = reference
            .digest()
            .ok_or_else(|| OciDistributionError::DigestRequired(reference.whole()))?;

        let registry = reference.resolve_registry();
        let base = format!(
            "{scheme}://{registry}",
            scheme = self.protocol.scheme_for(registry),
        );
        let mut url =
            Url::parse(&base).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| {
                OciDistributionError::GenericError(Some(
                    "cannot build referrers URL: base URL is cannot-be-a-base".into(),
                ))
            })?
            .push("v2")
            .extend(reference.repository().split('/'))
            .push("referrers")
            .push(digest);
        if let Some(ns) = reference.namespace() {
            url.query_pairs_mut().append_pair("ns", ns);
        }
        if let Some(at) = artifact_type {
            url.query_pairs_mut().append_pair("artifactType", at);
        }
        Ok(url.into())
    }
}

// Be explicit about the traits supported by this type. This is needed to use
// the Client behind a dynamic reference.
// Something similar to what is described here: https://users.rust-lang.org/t/how-to-send-function-closure-to-another-thread/43549
type PlatformResolverFn = dyn Fn(&[ImageIndexEntry]) -> Option<String> + Send + Sync;

/// A platform resolver that chooses the first linux/amd64 variant, if present
pub fn linux_amd64_resolver(manifests: &[ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_some_and(|platform| {
                platform.os == Os::Linux && platform.architecture == Arch::Amd64
            })
        })
        .map(|entry| entry.digest.clone())
}

/// A platform resolver that chooses the first windows/amd64 variant, if present
pub fn windows_amd64_resolver(manifests: &[ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_some_and(|platform| {
                platform.os == Os::Windows && platform.architecture == Arch::Amd64
            })
        })
        .map(|entry| entry.digest.clone())
}

/// A platform resolver that chooses the first variant matching the running OS/Arch, if present.
/// Doesn't currently handle platform.variants.
pub fn current_platform_resolver(manifests: &[ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_some_and(|platform| {
                platform.os == Os::default() && platform.architecture == Arch::default()
            })
        })
        .map(|entry| entry.digest.clone())
}

/// The protocol that the client should use to connect
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ClientProtocol {
    #[allow(missing_docs)]
    Http,
    #[allow(missing_docs)]
    #[default]
    Https,
    #[allow(missing_docs)]
    HttpsExcept(Vec<String>),
}

impl ClientProtocol {
    pub(crate) fn scheme_for(&self, registry: &str) -> &str {
        match self {
            ClientProtocol::Https => "https",
            ClientProtocol::Http => "http",
            ClientProtocol::HttpsExcept(exceptions) => {
                if exceptions.contains(&registry.to_owned()) {
                    "http"
                } else {
                    "https"
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BearerChallenge {
    pub realm: Box<str>,
    pub service: Option<String>,
}

impl TryFrom<&HeaderValue> for BearerChallenge {
    type Error = String;

    fn try_from(value: &HeaderValue) -> std::result::Result<Self, Self::Error> {
        let parser = ChallengeParser::new(
            value
                .to_str()
                .map_err(|e| format!("cannot convert header value to string: {e:?}"))?,
        );
        parser
            .filter_map(|parser_res| {
                if let Ok(chalenge_ref) = parser_res {
                    let bearer_challenge = BearerChallenge::try_from(&chalenge_ref);
                    bearer_challenge.ok()
                } else {
                    None
                }
            })
            .next()
            .ok_or_else(|| "Cannot find Bearer challenge".to_string())
    }
}

impl TryFrom<&ChallengeRef<'_>> for BearerChallenge {
    type Error = String;

    fn try_from(value: &ChallengeRef<'_>) -> std::result::Result<Self, Self::Error> {
        if !value.scheme.eq_ignore_ascii_case("Bearer") {
            return Err(format!(
                "BearerChallenge doesn't support challenge scheme {:?}",
                value.scheme
            ));
        }
        let mut realm = None;
        let mut service = None;
        for (k, v) in &value.params {
            if k.eq_ignore_ascii_case("realm") {
                realm = Some(v.to_unescaped());
            }

            if k.eq_ignore_ascii_case("service") {
                service = Some(v.to_unescaped());
            }
        }

        let realm = realm.ok_or("missing required parameter realm")?;

        Ok(BearerChallenge {
            realm: realm.into_boxed_str(),
            service,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::convert::{Infallible, TryFrom};
    use std::result::Result;

    use bytes::Bytes;
    use rstest::rstest;
    use tokio::io::AsyncReadExt;
    use tokio_util::io::StreamReader;

    use crate::errors::OciErrorCode;
    use crate::manifest::{self, OciDescriptor, IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE};

    #[test]
    fn shared_auth_binding_keeps_the_first_snapshot_and_fails_on_contention() {
        let client = Client::default();
        let registry = "registry.example";
        let auth = Arc::new(RegistryAuth::Basic("reader".into(), "first".into()));
        let same = Arc::new((*auth).clone());
        let changed = Arc::new(RegistryAuth::Basic("reader".into(), "second".into()));

        let read = client.auth_store.try_read().unwrap();
        assert!(!client.try_bind_shared_auth(registry, auth.clone()));
        drop(read);
        assert!(client.try_bind_shared_auth(registry, auth.clone()));
        let read = client.auth_store.try_read().unwrap();
        assert!(client.try_bind_shared_auth(registry, same));
        assert!(!client.try_bind_shared_auth(registry, changed));
        assert!(client.try_bind_auth(registry, &auth));
        assert!(Arc::ptr_eq(&read[registry], &auth));
        drop(read);

        let _write = client.auth_store.try_write().unwrap();
        assert!(!client.try_bind_shared_auth(registry, auth));
    }

    #[test]
    fn typed_manifest_fields_and_parse_error_precedence_are_preserved() {
        use OciDistributionError::*;
        let parse = Client::parse_manifest;
        let image = serde_json::to_vec(&OciImageManifest::default()).unwrap();
        assert!(matches!(parse(&image), Ok(OciManifest::Image(_))));
        assert!(matches!(
            parse(br#" {"schemaVersion":2,"manifests":[]}"#),
            Ok(OciManifest::ImageIndex(_))
        ));
        for version in [-1, 1, 256] {
            let body =
                format!(r#"{{"schemaVersion":{version},"mediaType":"other","manifests":[]}}"#);
            assert!(
                matches!(parse(body.as_bytes()), Err(UnsupportedSchemaVersionError(n)) if n == version)
            );
        }
        for body in [
            r#"{"schemaVersion":2,"mediaType":"other","manifests":[]}"#,
            r#"{"schemaVersion":2,"mediaType":"other"}"#,
        ] {
            assert!(
                matches!(parse(body.as_bytes()), Err(UnsupportedMediaTypeError(t)) if t == "other")
            );
        }
        assert!(matches!(
            parse(br#"{"schemaVersion":2}"#),
            Err(ManifestParsingError(_))
        ));
        for body in [
            r#"{"schemaVersion":2,"schemaVersion":2,"manifests":[]}"#,
            r#"{"schemaVersion":"2"}"#,
            r#"[2,null,[],null,null]"#,
            "{",
        ] {
            assert!(matches!(
                parse(body.as_bytes()),
                Err(VersionedParsingError(_))
            ));
        }
    }

    #[rstest]
    #[case::missing(None, false)]
    #[case::empty(Some(""), false)]
    #[case::single_match(Some("artifactType"), true)]
    #[case::match_in_list(Some("digest,artifactType,mediaType"), true)]
    #[case::unrelated_filter(Some("digest"), false)]
    #[case::partial_match(Some("artifactTypeSuffix"), false)]
    #[case::wrong_case(Some("artifacttype"), false)]
    fn test_is_referrers_filter_applied(#[case] applied: Option<&str>, #[case] expected: bool) {
        assert_eq!(
            is_referrers_filter_applied(applied, ARTIFACT_TYPE_FILTER),
            expected
        );
    }

    #[test]
    fn test_validate_registry_response_server_error_non_utf8_body() {
        let err = registry_error(
            StatusCode::BAD_GATEWAY,
            &[0xff, 0xfe, b'o', b'k'],
            "https://example.com",
        );
        match err {
            OciDistributionError::ServerError { code, message, .. } => {
                assert_eq!(502, code);
                assert_eq!("\u{fffd}\u{fffd}ok", message);
            }
            e => panic!("expected ServerError, got {e:?}"),
        }
    }

    #[test]
    fn absence_requires_a_plain_response_or_complete_error_codes() {
        for status in [StatusCode::NOT_FOUND, StatusCode::GONE] {
            assert!(matches!(
                registry_error(status, b"missing", "fixture"),
                OciDistributionError::ServerError { .. }
            ));
            for body in [
                r#"{"errors":[{"code":"DENIED","message":null}]}"#,
                r#"{"errors":[{"code":"MANIFEST_UNKNOWN"},{}]}"#,
            ] {
                assert!(matches!(registry_error(status, body.as_bytes(), "fixture"),
                    OciDistributionError::RegistryError { envelope, .. } if envelope.errors.is_empty()));
            }
        }
    }

    #[test]
    fn test_validate_registry_response_unknown_error_code() {
        let err = registry_error(
            StatusCode::CONFLICT,
            br#"{"errors":[{"code":"ARTIFACT_LOCKED","message":"artifact is locked"}]}"#,
            "https://example.com",
        );
        match err {
            OciDistributionError::RegistryError {
                code,
                envelope,
                url,
            } => {
                assert_eq!(code, StatusCode::CONFLICT.as_u16());
                assert_eq!(url, "https://example.com");
                assert_eq!(
                    OciErrorCode::Other("ARTIFACT_LOCKED".to_string()),
                    envelope.errors[0].code
                );
                assert_eq!("artifact is locked", envelope.errors[0].message);
            }
            e => panic!("expected RegistryError, got {e:?}"),
        }
    }

    #[cfg(feature = "test-registry")]
    use testcontainers::{
        core::WaitFor, runners::AsyncRunner, ContainerRequest, CopyTargetOptions, GenericImage,
        ImageExt,
    };

    const HELLO_IMAGE_NO_TAG: &str = "webassembly.azurecr.io/hello-wasm";
    const HELLO_IMAGE_TAG: &str = "webassembly.azurecr.io/hello-wasm:v1";
    const HELLO_IMAGE_DIGEST: &str = "webassembly.azurecr.io/hello-wasm@sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7";
    const HELLO_IMAGE_TAG_AND_DIGEST: &str = "webassembly.azurecr.io/hello-wasm:v1@sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7";
    const TEST_IMAGES: &[&str] = &[
        // TODO(jlegrone): this image cannot be pulled currently because no `latest`
        //                 tag exists on the image repository. Re-enable this image
        //                 in tests once `latest` is published.
        // HELLO_IMAGE_NO_TAG,
        HELLO_IMAGE_TAG,
        HELLO_IMAGE_DIGEST,
        HELLO_IMAGE_TAG_AND_DIGEST,
    ];
    const GHCR_IO_IMAGE: &str = "ghcr.io/krustlet/oci-distribution/hello-wasm:v1";
    const DOCKER_IO_IMAGE: &str = "docker.io/library/hello-world@sha256:37a0b92b08d4919615c3ee023f7ddb068d12b8387475d64c622ac30f45c29c51";
    const HTPASSWD: &str = "testuser:$2y$05$8/q2bfRcX74EuxGf0qOcSuhWDQJXrgWiy6Fi73/JM2tKC66qSrLve";
    const HTPASSWD_USERNAME: &str = "testuser";
    const HTPASSWD_PASSWORD: &str = "testpassword";

    const EMPTY_JSON_BLOB: &str = "{}";
    const EMPTY_JSON_DIGEST: &str =
        "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

    #[test]
    fn requests_carry_the_configured_user_agent() -> anyhow::Result<()> {
        let client = Client::new_with_transport(
            ClientConfig {
                user_agent: "configured-agent",
                ..Default::default()
            },
            tower::service_fn(|_: transport::Request| async {
                Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
            }),
        );

        let request = client
            .request(Method::GET, "https://registry.example/v2/")?
            .build()?;

        assert_eq!(request.headers()[USER_AGENT], "configured-agent");
        Ok(())
    }

    #[test]
    fn only_upload_initiation_retains_the_cached_challenge() {
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: Some("registry".into()),
        };
        let grant = Arc::new(
            TokenCacheValue::grant(
                br#"{"token":"fixture"}"#,
                60,
                now_epoch_secs(),
                challenge.clone(),
            )
            .unwrap(),
        );
        for replay in [Replay::Resource, Replay::Listing] {
            assert!(matches!(
                replay.upload_auth(StatusCode::ACCEPTED, Some(&grant)),
                UploadAuth::Registry
            ));
        }
        assert!(
            matches!(Replay::BeginUpload(&mut None).upload_auth(StatusCode::ACCEPTED, Some(&grant)),
            UploadAuth::Accepted(retained) if Arc::ptr_eq(&retained, &grant))
        );
    }

    #[tokio::test]
    async fn push_discovery_requires_the_original_resource() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let client = Client::new_with_transport(
            ClientConfig::default(),
            tower::service_fn(|req: transport::Request| async move {
                assert_eq!(req.method(), Method::POST);
                let effective = "https://registry.example/other".parse().unwrap();
                Ok::<_, Infallible>(
                    http::Response::builder()
                        .status(401)
                        .extension(transport::EffectiveUrl(effective))
                        .body(transport::Body::empty())
                        .unwrap(),
                )
            }),
        );
        assert!(client.try_bind_auth(image.resolve_registry(), &RegistryAuth::Anonymous));
        assert!(matches!(
            client.begin_upload(&image).await,
            Err(OciDistributionError::ServerError { code: 401, .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn push_grants_require_an_accepted_operation() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        for (ping_only, challenge) in [
            (false, r#"Basic realm="registry""#),
            (false, r#"Bearer realm="https://registry.example/token""#),
            (true, r#"Bearer realm="https://registry.example/token""#),
        ] {
            let client = Client::new_with_transport(
                ClientConfig::default(),
                tower::service_fn(move |req: transport::Request| async move {
                    let reply = http::Response::builder()
                        .extension(transport::EffectiveUrl(req.uri().clone()));
                    let response = match req.uri().path() {
                        "/token" => reply.body(transport::Body::from(r#"{"token":"publish"}"#)),
                        "/v2/" => {
                            assert!(ping_only);
                            reply
                                .status(401)
                                .header(WWW_AUTHENTICATE, challenge)
                                .body(transport::Body::empty())
                        }
                        _ if !req.headers().contains_key(AUTHORIZATION) => {
                            let mut reply = reply.status(401);
                            if !ping_only {
                                reply = reply.header(WWW_AUTHENTICATE, challenge);
                            }
                            reply.body(transport::Body::empty())
                        }
                        _ if req.method() == Method::POST => reply
                            .status(202)
                            .header(LOCATION, "")
                            .body(transport::Body::empty()),
                        _ => reply
                            .status(201)
                            .header("Docker-Content-Digest", sha256_digest(b"other"))
                            .body(transport::Body::empty()),
                    };
                    Ok::<_, Infallible>(response.unwrap())
                }),
            );
            let auth = RegistryAuth::Basic("user".into(), "pass".into());
            assert!(client.try_bind_auth(image.resolve_registry(), &auth));
            assert!(matches!(
                client.begin_upload(&image).await,
                Err(OciDistributionError::UrlParseError(_))
            ));
            assert!(client.tokens.snapshot(&image, op).await.is_none());
            assert!(matches!(
                client
                    .push_manifest_raw(&image, "{}", "application/json".parse()?)
                    .await,
                Err(OciDistributionError::DigestError(
                    DigestError::VerificationError { .. }
                ))
            ));
            assert!(client.tokens.snapshot(&image, op).await.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn push_discovery_waits_for_acceptance_or_cancellation() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        for cancel in [false, true] {
            let pings = Arc::new(AtomicUsize::new(0));
            let exchanges = Arc::new(AtomicUsize::new(0));
            let client = Client::new_with_transport(ClientConfig::default(), {
                let pings = pings.clone();
                let exchanges = exchanges.clone();
                tower::service_fn(move |req: transport::Request| {
                    let pings = pings.clone();
                    let exchanges = exchanges.clone();
                    async move {
                        let response = http::Response::builder()
                            .extension(transport::EffectiveUrl(req.uri().clone()));
                        let response = match req.uri().path() {
                            "/v2/" => {
                                pings.fetch_add(1, Relaxed);
                                response.status(401).header(
                                    WWW_AUTHENTICATE,
                                    r#"Bearer realm="https://registry.example/token""#,
                                )
                            }
                            "/token" => {
                                exchanges.fetch_add(1, Relaxed);
                                return Ok::<_, Infallible>(
                                    response
                                        .body(transport::Body::from(r#"{"token":"publish"}"#))
                                        .unwrap(),
                                );
                            }
                            _ if !req.headers().contains_key(AUTHORIZATION) => response.status(401),
                            _ => {
                                assert_eq!(req.headers()[AUTHORIZATION], "Bearer publish");
                                if req.method() == Method::POST {
                                    tokio::task::yield_now().await;
                                    response.status(202).header(LOCATION, "/upload?state=1")
                                } else {
                                    assert_eq!(req.method(), Method::PUT);
                                    response.status(201)
                                }
                            }
                        };
                        Ok(response.body(transport::Body::empty()).unwrap())
                    }
                })
            });
            assert!(client.try_bind_auth(image.resolve_registry(), &RegistryAuth::Anonymous));
            let mut first = Box::pin(client.begin_upload(&image));
            assert!(futures_util::poll!(&mut first).is_pending());
            let mut second =
                pin!(client.push_manifest_raw(&image, "{}", "application/json".parse()?));
            assert!(futures_util::poll!(&mut second).is_pending());
            assert_eq!(pings.load(Relaxed), 1);
            assert_eq!(exchanges.load(Relaxed), 1);
            assert!(client.tokens.snapshot(&image, op).await.is_none());
            if cancel {
                drop(first);
            } else {
                assert_eq!(
                    first.await?.0.as_str(),
                    "https://registry.example/upload?state=1"
                );
            }
            second.await?;
            assert_eq!(pings.load(Relaxed), 1 + usize::from(cancel));
            assert_eq!(exchanges.load(Relaxed), pings.load(Relaxed));
            assert!(client.tokens.snapshot(&image, op).await.is_some());
        }
        Ok(())
    }

    #[tokio::test]
    async fn push_discovery_preserves_a_concurrent_grant() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        let client = Client::new_with_transport(
            ClientConfig::default(),
            tower::service_fn(|req: transport::Request| async move {
                let mut response = http::Response::builder();
                if req.uri().path() == "/v2/" {
                    tokio::task::yield_now().await;
                    response = response
                        .status(StatusCode::UNAUTHORIZED)
                        .header(WWW_AUTHENTICATE, r#"Basic realm="fixture""#);
                } else {
                    assert_eq!(req.method(), Method::POST);
                    if req.headers().contains_key(AUTHORIZATION) {
                        assert_eq!(req.headers()[AUTHORIZATION], "Basic dXNlcjpwYXNz");
                        response = response
                            .status(StatusCode::ACCEPTED)
                            .header(LOCATION, "/upload");
                    } else {
                        response = response.status(StatusCode::UNAUTHORIZED);
                    }
                }
                Ok::<_, Infallible>(
                    response
                        .extension(transport::EffectiveUrl(req.uri().clone()))
                        .body(transport::Body::empty())
                        .unwrap(),
                )
            }),
        );
        let auth = RegistryAuth::Basic("user".into(), "pass".into());
        assert!(client.try_bind_auth(image.resolve_registry(), &auth));
        let mut upload = pin!(client.begin_upload(&image));
        assert!(futures_util::poll!(&mut upload).is_pending());
        let newer = RegistryTokenType::Bearer(RegistryToken::Token {
            token: "newer".into(),
        });
        client.tokens.insert(&image, op, newer).await;
        let current = client.tokens.snapshot(&image, op).await.unwrap();
        upload.await?;
        assert!(Arc::ptr_eq(
            &current,
            &client.tokens.snapshot(&image, op).await.unwrap()
        ));
        Ok(())
    }

    #[tokio::test]
    async fn matching_push_paths_wait_only_for_a_reusable_exchange() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        for (ttl, cancel) in [(60, false), (60, true), (0, false)] {
            for first in 0..3 {
                let exchanges = Arc::new(AtomicUsize::new(0));
                let sends = Arc::new(AtomicUsize::new(0));
                let client = Client::new_with_transport(ClientConfig::default(), {
                    let exchanges = exchanges.clone();
                    let sends = sends.clone();
                    tower::service_fn(move |req: transport::Request| {
                        let exchanges = exchanges.clone();
                        let sends = sends.clone();
                        async move {
                            let reply = http::Response::builder()
                                .extension(transport::EffectiveUrl(req.uri().clone()));
                            let bearer = r#"Bearer realm="https://registry.example/token""#;
                            let response = match req.uri().path() {
                                "/token" => {
                                    let n = exchanges.fetch_add(1, Relaxed);
                                    reply.body(transport::Body::from(format!(
                                        r#"{{"token":"fresh-{n}","expires_in":{ttl}}}"#
                                    )))
                                }
                                "/v2/" => reply
                                    .status(401)
                                    .header(WWW_AUTHENTICATE, bearer)
                                    .body(transport::Body::empty()),
                                _ if !req.headers().contains_key(AUTHORIZATION) => {
                                    let mut reply = reply.status(401);
                                    if req.method() == Method::POST {
                                        reply = reply.header(WWW_AUTHENTICATE, bearer);
                                    }
                                    reply.body(transport::Body::empty())
                                }
                                path => {
                                    let n = sends.fetch_add(1, Relaxed);
                                    let id = if ttl == 0 {
                                        n
                                    } else {
                                        usize::from(cancel && n != 0)
                                    };
                                    assert_eq!(
                                        req.headers()[AUTHORIZATION],
                                        format!("Bearer fresh-{id}")
                                    );
                                    let status = if req.method() == Method::POST {
                                        202
                                    } else {
                                        201
                                    };
                                    if path == "/upload" {
                                        assert_eq!(
                                            transport::collect(req.into_body()).await.unwrap(),
                                            "{}"
                                        );
                                    }
                                    tokio::task::yield_now().await;
                                    reply
                                        .status(status)
                                        .header(LOCATION, "/blob")
                                        .body(transport::Body::empty())
                                }
                            };
                            Ok::<_, Infallible>(response.unwrap())
                        }
                    })
                });
                assert!(client.try_bind_auth(image.resolve_registry(), &RegistryAuth::Anonymous));
                let session = UploadAuth::Accepted(Arc::new(upload_bearer(0)));
                let publish = |route| {
                    let client = &client;
                    let image = &image;
                    let session = &session;
                    async move {
                        match route {
                            0 => {
                                client.begin_upload(image).await?;
                            }
                            1 => {
                                client
                                    .push_manifest_raw(image, "{}", "application/json".parse()?)
                                    .await?;
                            }
                            _ => {
                                let body = stream::once(async { Ok(Bytes::from_static(b"{}")) });
                                client
                                    .push_stream_monolithically(
                                        "https://registry.example/upload".parse()?,
                                        session,
                                        image,
                                        body,
                                        2,
                                        EMPTY_JSON_DIGEST,
                                    )
                                    .await?;
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    }
                };
                let mut a = Box::pin(publish(first));
                let mut b = pin!(publish((first + 1) % 3));
                let mut c = pin!(publish((first + 2) % 3));
                assert!(futures_util::poll!(&mut a).is_pending());
                assert!(futures_util::poll!(&mut b).is_pending());
                assert!(futures_util::poll!(&mut c).is_pending());
                assert!(client.tokens.snapshot(&image, op).await.is_none());
                let initial = if ttl == 0 { 3 } else { 1 };
                assert_eq!(exchanges.load(Relaxed), initial);
                assert_eq!(sends.load(Relaxed), initial);
                if cancel {
                    drop(a);
                } else {
                    a.await?;
                }
                tokio::try_join!(b, c)?;
                assert_eq!(exchanges.load(Relaxed), initial + usize::from(cancel));
                assert_eq!(sends.load(Relaxed), 3);
                assert_eq!(client.tokens.snapshot(&image, op).await.is_some(), ttl > 0);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_upload_refresh_waits_only_for_a_reusable_grant() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        for (ttl, cancel) in [(60, false), (60, true), (0, false)] {
            let exchanges = Arc::new(AtomicUsize::new(0));
            let bodies = Arc::new(AtomicUsize::new(0));
            let client = Client::new_with_transport(ClientConfig::default(), {
                let exchanges = exchanges.clone();
                let bodies = bodies.clone();
                tower::service_fn(move |req: transport::Request| {
                    let exchanges = exchanges.clone();
                    let bodies = bodies.clone();
                    async move {
                        let response = match *req.method() {
                            Method::POST => {
                                assert_eq!(req.headers()[AUTHORIZATION], "Bearer initial");
                                http::Response::builder()
                                    .status(StatusCode::ACCEPTED)
                                    .header(LOCATION, "/upload")
                                    .body(transport::Body::empty())
                                    .unwrap()
                            }
                            Method::GET => {
                                assert_eq!(req.uri().path(), "/token");
                                let n = exchanges.fetch_add(1, Relaxed);
                                http::Response::new(transport::Body::from(format!(
                                    r#"{{"token":"fresh-{n}","expires_in":{ttl}}}"#
                                )))
                            }
                            Method::PUT => {
                                let n = bodies.fetch_add(1, Relaxed);
                                let id = if ttl == 0 || cancel { n } else { 0 };
                                assert_eq!(
                                    req.headers()[AUTHORIZATION],
                                    format!("Bearer fresh-{id}")
                                );
                                assert_eq!(
                                    transport::collect(req.into_body()).await.unwrap(),
                                    "{}"
                                );
                                tokio::task::yield_now().await;
                                http::Response::builder()
                                    .status(StatusCode::CREATED)
                                    .header(LOCATION, "/blob")
                                    .body(transport::Body::empty())
                                    .unwrap()
                            }
                            _ => panic!("unexpected request"),
                        };
                        Ok::<_, Infallible>(response)
                    }
                })
            });
            assert!(client.try_bind_auth(image.resolve_registry(), &RegistryAuth::Anonymous));
            let initial = |seconds| {
                TokenCacheValue::grant(
                    br#"{"token":"initial"}"#,
                    seconds,
                    now_epoch_secs(),
                    BearerChallenge {
                        realm: "https://registry.example/token".into(),
                        service: None,
                    },
                )
            };
            client.tokens.store(&image, op, initial(60)?).await;
            let (url_a, auth_a) = client.begin_upload(&image).await?;
            let (url_b, auth_b) = client.begin_upload(&image).await?;
            // Put both accepted sessions at the same empty generation without sleeping.
            client.tokens.store(&image, op, initial(0)?).await;
            let upload = |url, auth| {
                let body = stream::once(async { Ok(Bytes::from_static(b"{}")) });
                client.push_stream_monolithically(url, auth, &image, body, 2, EMPTY_JSON_DIGEST)
            };
            let mut a = Box::pin(upload(url_a, &auth_a));
            let mut b = pin!(upload(url_b, &auth_b));
            assert!(futures_util::poll!(&mut a).is_pending());
            assert!(futures_util::poll!(&mut b).is_pending());
            assert!(client.tokens.snapshot(&image, op).await.is_none());
            assert_eq!(exchanges.load(Relaxed), if ttl == 0 { 2 } else { 1 });
            assert_eq!(bodies.load(Relaxed), exchanges.load(Relaxed));
            if cancel {
                drop(a);
            } else {
                a.await?;
            }
            b.await?;
            assert_eq!(
                exchanges.load(Relaxed),
                if ttl == 0 || cancel { 2 } else { 1 }
            );
            assert_eq!(bodies.load(Relaxed), 2);
            assert_eq!(client.tokens.snapshot(&image, op).await.is_some(), ttl > 0);
        }
        Ok(())
    }

    const BASIC_UPLOAD: &str = "Basic dXNlcjpwYXNz";

    fn upload_basic() -> TokenCacheValue {
        TokenCacheValue::new(RegistryTokenType::Basic("user".into(), "pass".into()), 60)
    }

    fn upload_bearer(ttl: usize) -> TokenCacheValue {
        TokenCacheValue::grant(
            br#"{"token":"current"}"#,
            ttl,
            now_epoch_secs(),
            BearerChallenge {
                realm: "https://registry.example/token".into(),
                service: None,
            },
        )
        .unwrap()
    }

    fn accepted_upload_client(
        post: &'static str,
        patch: Option<&'static str>,
        put: &'static str,
    ) -> Client {
        let exchanged = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client = Client::new_with_transport(
            ClientConfig {
                use_monolithic_push: patch.is_none(),
                ..Default::default()
            },
            tower::service_fn(move |req: transport::Request| {
                if req.method() == Method::GET {
                    assert!(!exchanged.swap(true, std::sync::atomic::Ordering::Relaxed));
                }
                async move {
                    let (expected, status, location) = match *req.method() {
                        Method::POST => (post, 202, "/upload"),
                        Method::PATCH => (patch.unwrap(), 202, "/next"),
                        Method::PUT => {
                            assert_eq!(
                                req.uri().path(),
                                if patch.is_some() { "/next" } else { "/upload" }
                            );
                            (put, 201, "/blob")
                        }
                        Method::GET => {
                            assert_eq!(put, "Bearer fresh");
                            assert_eq!(req.uri().path(), "/token");
                            return Ok::<_, Infallible>(http::Response::new(
                                transport::Body::from(r#"{"token":"fresh"}"#),
                            ));
                        }
                        _ => panic!("unexpected request"),
                    };
                    assert_eq!(req.headers()[AUTHORIZATION], expected);
                    if req.method() == Method::PATCH
                        || (req.method() == Method::PUT && patch.is_none())
                    {
                        assert_eq!(transport::collect(req.into_body()).await.unwrap(), "{}");
                    }
                    tokio::task::yield_now().await;
                    Ok(http::Response::builder()
                        .status(status)
                        .header(LOCATION, location)
                        .body(transport::Body::empty())
                        .unwrap())
                }
            }),
        );
        let auth = RegistryAuth::Basic("user".into(), "pass".into());
        assert!(client.try_bind_auth("registry.example", &auth));
        client
    }

    #[rstest]
    #[case::bearer_to_basic(upload_bearer(60), upload_basic(), "Bearer current", BASIC_UPLOAD)]
    #[case::basic_to_bearer(upload_basic(), upload_bearer(60), BASIC_UPLOAD, "Bearer current")]
    #[tokio::test]
    async fn upload_method_changes_require_upload_acceptance(
        #[case] accepted: TokenCacheValue,
        #[case] other: TokenCacheValue,
        #[case] own: &'static str,
        #[case] post: &'static str,
        #[values(false, true)] streamed: bool,
        #[values(false, true)] verified: bool,
    ) -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        let client = accepted_upload_client(post, None, if verified { post } else { own });
        // The manifest owns the slot. The upload has a private
        // accepted grant, and a second POST can validate the peer.
        let peer = Arc::new(other);
        client.tokens.accept_upload(&image, 0, peer.clone()).await;
        let value = Arc::new(accepted);
        let session =
            Replay::BeginUpload(&mut None).upload_auth(StatusCode::ACCEPTED, Some(&value));
        client.tokens.accept_upload(&image, 0, value).await;
        let mut begin = Box::pin(client.begin_upload(&image));
        assert!(futures_util::poll!(&mut begin).is_pending());
        assert!(!peer.upload_compatible());
        if verified {
            begin.await?;
        } else {
            drop(begin);
        }
        assert_eq!(peer.upload_compatible(), verified);
        let url = "https://registry.example/upload".parse()?;
        let bytes = Bytes::from_static(b"{}");
        let location = if streamed {
            let body = stream::once(async move { Ok(bytes) });
            client
                .push_stream_monolithically(url, &session, &image, body, 2, EMPTY_JSON_DIGEST)
                .await?
        } else {
            client
                .push_monolithically(url, &session, &image, bytes, EMPTY_JSON_DIGEST)
                .await?
        };
        assert_eq!(location, "https://registry.example/blob");
        let (current, generation) = client.tokens.snapshot_with_generation(&image, op).await;
        assert_eq!(generation, 1);
        assert!(Arc::ptr_eq(&current.unwrap(), &peer));
        Ok(())
    }

    #[tokio::test]
    async fn upload_reuses_only_matching_discovered_bearers() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let client = accepted_upload_client(BASIC_UPLOAD, None, BASIC_UPLOAD);
        let session = UploadAuth::Accepted(Arc::new(upload_bearer(60)));
        let mut other = upload_bearer(60);
        other.challenge.as_mut().unwrap().service = Some("other".into());
        for (value, matching) in [
            (upload_basic(), false),
            (other, false),
            (upload_bearer(60), true),
        ] {
            let (current, _) = client
                .tokens
                .store_discovered(&image, RegistryOperation::Push, value)
                .await;
            let (_, selected) = client
                .request(Method::PUT, "https://registry.example/upload")?
                .apply_upload_auth(&image, &session)
                .await?;
            if matching {
                assert!(
                    matches!(selected, Some(GrantSource::Cached(value)) if Arc::ptr_eq(&value, &current))
                );
            } else {
                assert!(selected.is_none());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn upload_private_refresh_is_reused_after_patch() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let client = accepted_upload_client(BASIC_UPLOAD, Some("Bearer fresh"), "Bearer fresh");
        let peer = Arc::new(upload_basic());
        client.tokens.accept_upload(&image, 0, peer.clone()).await;
        let mut session = UploadAuth::Accepted(Arc::new(upload_bearer(0)));
        let (next, _) = client
            .push_chunk(
                "https://registry.example/upload",
                &mut session,
                &image,
                Bytes::from_static(b"{}"),
                0,
            )
            .await?;
        let UploadAuth::Accepted(fresh) = &session else {
            panic!("expected a private grant")
        };
        assert!(fresh.reusable_bearer());
        assert!(fresh.upload_compatible());
        let location = client
            .end_push_chunked_session(&next, &session, &image, EMPTY_JSON_DIGEST)
            .await?;
        assert_eq!(location, "https://registry.example/blob");
        let current = client
            .tokens
            .snapshot(&image, RegistryOperation::Push)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&current, &peer));
        Ok(())
    }

    #[tokio::test]
    async fn basic_streamed_put_keeps_accepted_context_across_expiry() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        for (cancel, replacement) in [
            (true, None),
            (false, None),
            (false, Some(60)),
            (false, Some(0)),
        ] {
            let client = accepted_upload_client(BASIC_UPLOAD, None, BASIC_UPLOAD);
            let (original, _) = client.tokens.store(&image, op, upload_basic()).await;
            let body = stream::once(async { Ok(Bytes::from_static(b"{}")) });
            let mut upload =
                Box::pin(client.push_blob_stream(&image, body, EMPTY_JSON_DIGEST, Some(2)));
            assert!(futures_util::poll!(&mut upload).is_pending()); // POST
            client.tokens.store(&image, op, upload_bearer(0)).await;
            assert!(futures_util::poll!(&mut upload).is_pending()); // PUT
            let (current, generation) = client.tokens.snapshot_with_generation(&image, op).await;
            assert!(current.is_none());
            if let Some(ttl) = replacement {
                client.tokens.store(&image, op, upload_bearer(ttl)).await;
            }
            if cancel {
                drop(upload);
            } else {
                assert_eq!(upload.await?, "https://registry.example/blob");
            }
            let (current, after) = client.tokens.snapshot_with_generation(&image, op).await;
            assert_eq!(after, generation + u64::from(!cancel));
            match replacement {
                None if !cancel => assert!(Arc::ptr_eq(&original, &current.unwrap())),
                Some(60) => assert!(matches!(
                    current.unwrap().token,
                    RegistryTokenType::Bearer(_)
                )),
                _ => assert!(current.is_none()),
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn final_put_follows_the_method_accepted_on_patch() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        for (post, patch, put) in [
            (BASIC_UPLOAD, BASIC_UPLOAD, BASIC_UPLOAD),
            (BASIC_UPLOAD, "Bearer current", "Bearer fresh"),
            ("Bearer current", BASIC_UPLOAD, BASIC_UPLOAD),
        ] {
            let client = accepted_upload_client(post, Some(patch), put);
            let initial = if post == BASIC_UPLOAD {
                upload_basic()
            } else {
                upload_bearer(60)
            };
            client.tokens.store(&image, op, initial).await;
            let (url, mut session) = client.begin_upload(&image).await?;
            let body = Bytes::from_static(b"{}");
            let mut chunk =
                Box::pin(client.push_chunk(url.as_str(), &mut session, &image, body, 0));
            if patch != BASIC_UPLOAD {
                client.tokens.store(&image, op, upload_bearer(60)).await;
            } else if post == BASIC_UPLOAD {
                client.tokens.store(&image, op, upload_bearer(0)).await;
            } else {
                // A waiting Bearer refresh observes a newer accepted Basic grant.
                let (expired, generation) = client.tokens.store(&image, op, upload_bearer(0)).await;
                let guard = client
                    .tokens
                    .lock_push_refresh(&image, generation, expired.challenge.as_ref().unwrap())
                    .await
                    .ok()
                    .unwrap();
                assert!(futures_util::poll!(&mut chunk).is_pending());
                client.tokens.store(&image, op, upload_basic()).await;
                drop(guard);
            }
            let (next, offset) = chunk.await?;
            assert_eq!(offset, 2);
            client.tokens.store(&image, op, upload_bearer(0)).await;
            let location = client
                .end_push_chunked_session(&next, &session, &image, EMPTY_JSON_DIGEST)
                .await?;
            assert_eq!(location, "https://registry.example/blob");
        }
        Ok(())
    }

    #[tokio::test]
    async fn upload_refresh_is_private_until_acceptance() -> anyhow::Result<()> {
        let image: Reference = "registry.example/cache:latest".parse()?;
        let op = RegistryOperation::Push;
        let url = "https://registry.example/upload";
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: None,
        };
        for (discover, replace) in [(false, false), (false, true), (true, false), (true, true)] {
            let client = Client::new_with_transport(
                ClientConfig::default(),
                tower::service_fn(|req: transport::Request| async move {
                    let response = match *req.method() {
                        Method::GET if req.uri().path() == "/v2/" => http::Response::builder()
                            .extension(transport::EffectiveUrl(req.uri().clone()))
                            .header(
                                WWW_AUTHENTICATE,
                                r#"Bearer realm="https://registry.example/token""#,
                            )
                            .body(transport::Body::empty())
                            .unwrap(),
                        Method::GET => {
                            assert_eq!(req.uri().path(), "/token");
                            http::Response::new(transport::Body::from(r#"{"token":"fresh"}"#))
                        }
                        Method::PATCH => {
                            assert_eq!(req.headers()[AUTHORIZATION], "Bearer fresh");
                            assert_eq!(transport::collect(req.into_body()).await.unwrap(), "{}");
                            tokio::task::yield_now().await;
                            http::Response::builder()
                                .status(StatusCode::ACCEPTED)
                                .header(LOCATION, "/next")
                                .body(transport::Body::empty())
                                .unwrap()
                        }
                        _ => panic!("unexpected request"),
                    };
                    Ok::<_, Infallible>(response)
                }),
            );
            assert!(client.try_bind_auth(image.resolve_registry(), &RegistryAuth::Anonymous));
            let session = if discover {
                UploadAuth::Registry
            } else {
                UploadAuth::Accepted(Arc::new(upload_bearer(0)))
            };
            let mut upload = pin!(client
                .request(Method::PATCH, url)?
                .body("{}")
                .send_upload(&image, &session, url, None));
            assert!(futures_util::poll!(&mut upload).is_pending());
            assert!(client.tokens.snapshot(&image, op).await.is_none());
            if replace {
                client
                    .tokens
                    .insert(
                        &image,
                        op,
                        RegistryTokenType::Bearer(RegistryToken::Token {
                            token: "newer".into(),
                        }),
                    )
                    .await;
            }
            let (location, accepted) = upload.await?;
            assert_eq!(location, "https://registry.example/next");
            assert!(
                matches!(accepted.as_ref().unwrap_or(&session), UploadAuth::Accepted(value) if value.challenge.as_ref() == Some(&challenge))
            );
            let Some(RegistryTokenType::Bearer(token)) = client.tokens.get(&image, op).await else {
                panic!("expected a cached push grant");
            };
            assert_eq!(token.token(), if replace { "newer" } else { "fresh" });
        }
        Ok(())
    }

    #[tokio::test]
    async fn requests_are_sent_through_the_transport() -> anyhow::Result<()> {
        let client = Client::new_with_transport(
            ClientConfig::default(),
            tower::service_fn(|request: transport::Request| async move {
                let body = format!("{} {}", request.method(), request.uri());
                Ok::<_, Infallible>(http::Response::new(transport::Body::from(body)))
            }),
        );

        let response = client
            .request(Method::GET, "https://registry.example/v2/")?
            .query("n", 10)
            .send()
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            transport::collect(response.into_body()).await?,
            "GET https://registry.example/v2/?n=10"
        );
        Ok(())
    }

    #[test]
    fn unfollowed_redirects_are_reported_as_a_transport_problem() {
        let err = registry_error(
            StatusCode::TEMPORARY_REDIRECT,
            b"",
            "https://registry.example/v2/repo/blobs/sha256:abc",
        );
        match err {
            OciDistributionError::ServerError { code, message, .. } => {
                assert_eq!(307, code);
                assert!(message.contains("did not follow the redirect"), "{message}");
            }
            e => panic!("expected ServerError, got {e:?}"),
        }
    }

    /// The blocking client takes a custom transport the same way the
    /// async client does. It runs each request through that transport
    /// on its background thread.
    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_client_sends_requests_through_a_custom_transport() -> anyhow::Result<()> {
        let client = crate::blocking::Client::new_with_transport(
            ClientConfig {
                user_agent: "configured-agent",
                ..Default::default()
            },
            tower::service_fn(|request: transport::Request| async move {
                assert_eq!(request.headers()[USER_AGENT], "configured-agent");
                let body = br#"{"name":"hello-wasm","tags":["v1","v2"]}"#;
                Ok::<_, Infallible>(http::Response::new(transport::Body::from(body.to_vec())))
            }),
        );

        let image = Reference::try_from(HELLO_IMAGE_TAG)?;
        let response = client.list_tags(&image, &RegistryAuth::Anonymous, None, None)?;

        assert_eq!(response.name, "hello-wasm");
        assert_eq!(response.tags, vec!["v1", "v2"]);
        Ok(())
    }

    /// Which client implementation a test runs against.
    ///
    /// Tests exercising behaviour common to the asynchronous and the blocking
    /// client are parametrized over this enum, so a single test body covers
    /// both implementations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ClientKind {
        Async,
        #[cfg(feature = "blocking")]
        Blocking,
    }

    /// The `RequestBuilderWrapper` operation exercised by
    /// [`TestClient::request_headers`].
    enum Apply {
        Accept(&'static [&'static str]),
        Auth(Reference, RegistryOperation),
    }

    /// Test-only adapter exposing the API shared by both clients through a
    /// single asynchronous interface.
    ///
    /// The blocking client runs each call on its own background thread.
    /// See `blocking::background_runtime` for the details.
    ///
    /// The blocking client is `Clone + Send + Sync`, like the async
    /// client. As a result, the adapter can hold it directly, with no
    /// lock.
    ///
    /// Calls still run inside `spawn_blocking`. This keeps a slow request
    /// off the test's own async worker thread.
    enum TestClient {
        Async(Client),
        #[cfg(feature = "blocking")]
        Blocking(crate::blocking::Client),
    }

    /// Dispatches a call to the wrapped client. The async arm is awaited in
    /// place; the blocking arm runs in `spawn_blocking`, so everything it
    /// captures must be owned.
    macro_rules! dispatch {
        ($self:expr, |$c:ident| $async_call:expr, |$b:ident| $blocking_call:expr) => {
            match $self {
                TestClient::Async($c) => $async_call.await,
                #[cfg(feature = "blocking")]
                TestClient::Blocking(client) => {
                    let $b = client.clone();
                    tokio::task::spawn_blocking(move || $blocking_call)
                        .await
                        .expect("blocking client task panicked")
                }
            }
        };
    }

    /// A [`std::io::Read`] that yields the elements of `pieces` one at
    /// a time, each from its own `read` call. Used to send the
    /// blocking client's push methods an input of a chosen shape, for
    /// example many pieces smaller than a configured chunk size.
    #[cfg(feature = "blocking")]
    struct PieceReader {
        pieces: VecDeque<Vec<u8>>,
    }

    #[cfg(feature = "blocking")]
    impl PieceReader {
        fn new(pieces: Vec<Vec<u8>>) -> Self {
            Self {
                pieces: pieces.into_iter().collect(),
            }
        }
    }

    #[cfg(feature = "blocking")]
    impl std::io::Read for PieceReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(piece) = self.pieces.pop_front() else {
                return Ok(0);
            };
            assert!(
                piece.len() <= buf.len(),
                "test piece of {} bytes does not fit the {}-byte read buffer",
                piece.len(),
                buf.len(),
            );
            buf[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }

    // Some methods are only exercised by the `test-registry` tests.
    #[cfg_attr(not(feature = "test-registry"), allow(dead_code))]
    impl TestClient {
        async fn new(kind: ClientKind, config: ClientConfig) -> Self {
            match kind {
                ClientKind::Async => TestClient::Async(Client::new(config)),
                #[cfg(feature = "blocking")]
                ClientKind::Blocking => {
                    let client =
                        tokio::task::spawn_blocking(move || crate::blocking::Client::new(config))
                            .await
                            .expect("cannot build blocking client");
                    TestClient::Blocking(client)
                }
            }
        }

        /// Builds a client that sends its requests through `transport`,
        /// instead of the default reqwest-based one.
        async fn new_with_transport<T, E>(
            kind: ClientKind,
            config: ClientConfig,
            transport: T,
        ) -> Self
        where
            T: Service<transport::Request, Response = transport::Response, Error = E>
                + Clone
                + Send
                + Sync
                + 'static,
            T::Future: Send + 'static,
            E: Into<transport::BoxError> + 'static,
        {
            match kind {
                ClientKind::Async => {
                    TestClient::Async(Client::new_with_transport(config, transport))
                }
                #[cfg(feature = "blocking")]
                ClientKind::Blocking => {
                    let client = tokio::task::spawn_blocking(move || {
                        crate::blocking::Client::new_with_transport(config, transport)
                    })
                    .await
                    .expect("cannot build blocking client");
                    TestClient::Blocking(client)
                }
            }
        }

        async fn with_default_config(kind: ClientKind) -> Self {
            Self::new(kind, ClientConfig::default()).await
        }

        fn set_push_chunk_size(&mut self, size: usize) {
            match self {
                TestClient::Async(c) => c.push_chunk_size = size,
                #[cfg(feature = "blocking")]
                TestClient::Blocking(client) => client.set_push_chunk_size(size),
            }
        }

        async fn store_auth(&self, registry: &str, auth: RegistryAuth) {
            let registry = registry.to_string();
            dispatch!(self, |c| c.store_auth(&registry, auth.clone()), |b| b
                .store_auth(&registry, auth))
        }

        async fn insert_token(
            &self,
            image: &Reference,
            op: RegistryOperation,
            token: RegistryTokenType,
        ) {
            let image = image.clone();
            dispatch!(self, |c| c.tokens.insert(&image, op, token.clone()), |b| b
                .insert_token(&image, op, token))
        }

        async fn cached_token(
            &self,
            image: &Reference,
            op: RegistryOperation,
        ) -> Option<RegistryTokenType> {
            let image = image.clone();
            dispatch!(self, |c| c.tokens.get(&image, op), |b| b
                .cached_token(&image, op))
        }

        async fn auth(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            op: RegistryOperation,
        ) -> crate::errors::Result<Option<String>> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.auth(&image, &auth, op), |b| b
                .auth(&image, &auth, op))
        }

        async fn pull_image_manifest(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
        ) -> crate::errors::Result<(OciImageManifest, String)> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.pull_image_manifest(&image, &auth), |b| b
                .pull_image_manifest(&image, &auth))
        }

        /// Pulls an image manifest relying on previously stored credentials
        /// (`Client::_pull_image_manifest`).
        async fn pull_image_manifest_stored_auth(
            &self,
            image: &Reference,
        ) -> crate::errors::Result<(OciImageManifest, String)> {
            let image = image.clone();
            dispatch!(self, |c| c._pull_image_manifest(&image), |b| b
                ._pull_image_manifest(&image))
        }

        async fn pull_manifest_and_config(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
        ) -> crate::errors::Result<(OciImageManifest, String, String)> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.pull_manifest_and_config(&image, &auth), |b| b
                .pull_manifest_and_config(&image, &auth))
        }

        async fn pull_manifest_raw(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            accepted_media_types: &'static [&'static str],
        ) -> crate::errors::Result<(Vec<u8>, String)> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(
                self,
                |c| async {
                    c.pull_manifest_raw(&image, &auth, accepted_media_types)
                        .await
                        .map(|(body, digest)| (body.to_vec(), digest))
                },
                |b| b.pull_manifest_raw(&image, &auth, accepted_media_types)
            )
        }

        async fn fetch_manifest_digest(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
        ) -> crate::errors::Result<String> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.fetch_manifest_digest(&image, &auth), |b| b
                .fetch_manifest_digest(&image, &auth))
        }

        async fn blob_exists(
            &self,
            image: &Reference,
            digest: &str,
        ) -> crate::errors::Result<bool> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(self, |c| c.blob_exists(&image, &digest), |b| b
                .blob_exists(&image, &digest))
        }

        async fn catalog(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            n: Option<usize>,
            last: Option<&str>,
        ) -> crate::errors::Result<CatalogResponse> {
            let (image, auth, last) = (image.clone(), auth.clone(), last.map(str::to_owned));
            dispatch!(
                self,
                |c| c.catalog(&image, &auth, n, last.as_deref()),
                |b| b.catalog(&image, &auth, n, last.as_deref())
            )
        }

        async fn pull_blob(
            &self,
            image: &Reference,
            layer: &OciDescriptor,
        ) -> crate::errors::Result<Vec<u8>> {
            let (image, layer) = (image.clone(), layer.clone());
            dispatch!(
                self,
                |c| async {
                    let mut out = Vec::new();
                    c.pull_blob(&image, &layer, &mut out).await.map(|()| out)
                },
                |b| {
                    let mut out = Vec::new();
                    b.pull_blob(&image, &layer, &mut out).map(|()| out)
                }
            )
        }

        /// Pulls a layer through the streaming API of each client, and
        /// reads it to the end.
        ///
        /// The async arm calls [`Client::pull_blob_stream`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::pull_blob_read`]. Returns the
        /// bytes and the content length that each API reports before the
        /// first byte of the body.
        async fn pull_blob_stream(
            &self,
            image: &Reference,
            layer: &OciDescriptor,
        ) -> crate::errors::Result<(Vec<u8>, Option<u64>)> {
            let (image, layer) = (image.clone(), layer.clone());
            dispatch!(
                self,
                |c| async {
                    let stream = c.pull_blob_stream(&image, &layer).await?;
                    let content_length = stream.content_length;
                    let mut out = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(
                        &mut tokio_util::io::StreamReader::new(stream.stream),
                        &mut out,
                    )
                    .await?;
                    Ok((out, content_length))
                },
                |b| {
                    let mut reader = b.pull_blob_read(&image, &layer)?;
                    let content_length = reader.content_length;
                    let mut out = Vec::new();
                    std::io::Read::read_to_end(&mut reader, &mut out)?;
                    Ok((out, content_length))
                }
            )
        }

        async fn pull(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            accepted_media_types: Vec<&'static str>,
        ) -> crate::errors::Result<ImageData> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(
                self,
                |c| c.pull(&image, &auth, accepted_media_types.clone()),
                |b| b.pull(&image, &auth, accepted_media_types)
            )
        }

        async fn push(
            &self,
            image: &Reference,
            layers: &[ImageLayer],
            config: Config,
            auth: &RegistryAuth,
            manifest: Option<OciImageManifest>,
        ) -> crate::errors::Result<PushResponse> {
            let (image, layers, auth) = (image.clone(), layers.to_vec(), auth.clone());
            dispatch!(
                self,
                |c| c.push(&image, &layers, config.clone(), &auth, manifest.clone()),
                |b| b.push(&image, &layers, config, &auth, manifest)
            )
        }

        async fn push_blob(
            &self,
            image: &Reference,
            data: Vec<u8>,
            digest: &str,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(self, |c| c.push_blob(&image, data.clone(), &digest), |b| b
                .push_blob(&image, data, &digest))
        }

        async fn push_blob_chunked(
            &self,
            image: &Reference,
            data: Vec<u8>,
            digest: &str,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| c.push_blob_chunked(&image, data.clone(), &digest),
                |b| b.push_blob_chunked(&image, data, &digest)
            )
        }

        /// Pushes `data` as a single-chunk stream.
        ///
        /// The async arm calls [`Client::push_blob_stream`]. The blocking
        /// arm calls [`crate::blocking::Client::push_blob_from_read`]. The
        /// blocking arm uses a [`std::io::Cursor`] as the blocking
        /// [`std::io::Read`] for that method.
        async fn push_blob_stream(
            &self,
            image: &Reference,
            data: Vec<u8>,
            digest: &str,
            size: Option<u64>,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| async {
                    let bytes = Bytes::from(data.clone());
                    c.push_blob_stream(
                        &image,
                        futures_util::stream::once(async move { Ok(bytes) }),
                        &digest,
                        size,
                    )
                    .await
                },
                |b| b.push_blob_from_read(&image, std::io::Cursor::new(data), &digest, size)
            )
        }

        /// Pushes `data` as a single-chunk stream. This method computes
        /// the digest while it sends the data, instead of needing the
        /// digest up front.
        ///
        /// The async arm calls [`Client::push_blob_stream_chunked`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::push_blob_from_read_chunked`].
        async fn push_blob_stream_chunked(
            &self,
            image: &Reference,
            data: Vec<u8>,
        ) -> crate::errors::Result<PushBlobStreamChunkedResponse> {
            let image = image.clone();
            dispatch!(
                self,
                |c| async {
                    let bytes = Bytes::from(data.clone());
                    c.push_blob_stream_chunked(
                        &image,
                        futures_util::stream::once(async move { Ok(bytes) }),
                    )
                    .await
                },
                |b| b.push_blob_from_read_chunked(&image, std::io::Cursor::new(data))
            )
        }

        /// Pushes `pieces`, each as its own stream item (async arm) or
        /// its own [`std::io::Read::read`] call (blocking arm, through
        /// [`PieceReader`]). This exercises `push_stream_chunks`'s
        /// aggregation with input arriving in whatever sizes `pieces`
        /// names, for example many pieces smaller than the configured
        /// `push_chunk_size`.
        ///
        /// The async arm calls [`Client::push_blob_stream`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::push_blob_from_read`].
        async fn push_blob_stream_from_pieces(
            &self,
            image: &Reference,
            pieces: Vec<Vec<u8>>,
            digest: &str,
            size: Option<u64>,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| {
                    let stream = futures_util::stream::iter(
                        pieces
                            .clone()
                            .into_iter()
                            .map(|piece| Ok(Bytes::from(piece))),
                    );
                    c.push_blob_stream(&image, stream, &digest, size)
                },
                |b| b.push_blob_from_read(&image, PieceReader::new(pieces), &digest, size)
            )
        }

        /// The same as [`Self::push_blob_stream_from_pieces`], but
        /// through the digest-computing API.
        ///
        /// The async arm calls [`Client::push_blob_stream_chunked`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::push_blob_from_read_chunked`].
        async fn push_blob_stream_chunked_from_pieces(
            &self,
            image: &Reference,
            pieces: Vec<Vec<u8>>,
        ) -> crate::errors::Result<PushBlobStreamChunkedResponse> {
            let image = image.clone();
            dispatch!(
                self,
                |c| {
                    let stream = futures_util::stream::iter(
                        pieces
                            .clone()
                            .into_iter()
                            .map(|piece| Ok(Bytes::from(piece))),
                    );
                    c.push_blob_stream_chunked(&image, stream)
                },
                |b| b.push_blob_from_read_chunked(&image, PieceReader::new(pieces))
            )
        }

        async fn mount_blob(
            &self,
            image: &Reference,
            source: &Reference,
            digest: &str,
        ) -> crate::errors::Result<()> {
            let (image, source, digest) = (image.clone(), source.clone(), digest.to_string());
            dispatch!(self, |c| c.mount_blob(&image, &source, &digest), |b| b
                .mount_blob(&image, &source, &digest))
        }

        async fn list_tags(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            n: Option<usize>,
            last: Option<&str>,
        ) -> crate::errors::Result<TagResponse> {
            let (image, auth, last) = (image.clone(), auth.clone(), last.map(str::to_owned));
            dispatch!(
                self,
                |c| c.list_tags(&image, &auth, n, last.as_deref()),
                |b| b.list_tags(&image, &auth, n, last.as_deref())
            )
        }

        /// Builds a request through the client's `RequestBuilderWrapper`,
        /// applies `apply` to it and returns the resulting headers.
        async fn request_headers(
            &self,
            method: Method,
            url: &str,
            apply: Apply,
        ) -> anyhow::Result<HeaderMap> {
            match self {
                TestClient::Async(c) => {
                    let wrapper = RequestBuilderWrapper::from_client(c, method, url)?;
                    let wrapper = match &apply {
                        Apply::Accept(accept) => wrapper.apply_accept(accept),
                        Apply::Auth(image, op) => wrapper.apply_auth(image, *op).await?,
                    };
                    Ok(wrapper.build()?.headers().clone())
                }
                #[cfg(feature = "blocking")]
                TestClient::Blocking(client) => {
                    let inner = client.inner.clone();
                    let block_on = client.clone();
                    let url = url.to_string();
                    tokio::task::spawn_blocking(move || -> anyhow::Result<HeaderMap> {
                        block_on.block_on_for_test(async move {
                            let wrapper = RequestBuilderWrapper::from_client(&inner, method, url)?;
                            let wrapper = match &apply {
                                Apply::Accept(accept) => wrapper.apply_accept(accept),
                                Apply::Auth(image, op) => wrapper.apply_auth(image, *op).await?,
                            };
                            Ok(wrapper.build()?.headers().clone())
                        })
                    })
                    .await
                    .expect("blocking client task panicked")
                }
            }
        }
    }

    /// A `202 Accepted` response with a `Location` header, the shape a
    /// registry answers `POST` (begin upload) and `PATCH` (chunk
    /// accepted) with.
    fn chunk_accepted_response() -> http::Response<transport::Body> {
        http::Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(
                LOCATION,
                "http://registry.example/v2/repo/blobs/uploads/session",
            )
            .body(transport::Body::empty())
            .unwrap()
    }

    /// A custom transport for the chunked-push tests below. It answers
    /// `POST` and `PATCH` with `202 Accepted`, and `PUT` with
    /// `201 Created`, so a push through it reaches completion. It
    /// records the body size of every `PATCH` request it receives, in
    /// order, in the returned list.
    fn push_chunk_recording_transport() -> (
        impl Service<
                transport::Request,
                Response = transport::Response,
                Error = Infallible,
                Future: Send,
            > + Clone
            + Send
            + Sync
            + 'static,
        Arc<std::sync::Mutex<Vec<usize>>>,
    ) {
        let patch_sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&patch_sizes);
        let service = tower::service_fn(move |request: transport::Request| {
            let recorded = Arc::clone(&recorded);
            async move {
                let response = match *request.method() {
                    Method::PATCH => {
                        let body = transport::collect(request.into_body())
                            .await
                            .expect("failed to collect the PATCH body");
                        recorded.lock().unwrap().push(body.len());
                        chunk_accepted_response()
                    }
                    Method::POST => chunk_accepted_response(),
                    Method::PUT => http::Response::builder()
                        .status(StatusCode::CREATED)
                        .header(
                            LOCATION,
                            "http://registry.example/v2/repo/blobs/sha256:final",
                        )
                        .body(transport::Body::empty())
                        .unwrap(),
                    _ => http::Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(transport::Body::empty())
                        .unwrap(),
                };
                Ok::<_, Infallible>(response)
            }
        });
        (service, patch_sizes)
    }

    /// `push_stream_chunks` combines small or uneven input chunks into
    /// batches of `push_chunk_size` bytes, instead of sending one PATCH
    /// request per input chunk. A caller can hand it chunks this
    /// small, for example a [`std::io::Read`] with short reads, on the
    /// blocking client.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn push_stream_chunks_combines_small_input_chunks(#[case] kind: ClientKind) {
        // Ten 1-byte pieces. With a chunk size of 3, that is three
        // full 3-byte chunks, then a final 1-byte chunk, not ten
        // 1-byte PATCH requests.
        let pieces: Vec<Vec<u8>> = (0u8..10).map(|byte| vec![byte]).collect();
        let data: Vec<u8> = pieces.iter().flatten().copied().collect();
        let digest = sha256_digest(&data);

        let (service, patch_sizes) = push_chunk_recording_transport();
        let mut client = TestClient::new_with_transport(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
            service,
        )
        .await;
        client.set_push_chunk_size(3);
        let reference = Reference::try_from("registry.example/repo:latest").unwrap();

        client
            .push_blob_stream_from_pieces(&reference, pieces, &digest, None)
            .await
            .expect("failed to push the blob");

        assert_eq!(*patch_sizes.lock().unwrap(), vec![3, 3, 3, 1]);
    }

    /// The digest-computing push API gets the same aggregation as
    /// [`push_stream_chunks_combines_small_input_chunks`]. Combining
    /// small pieces into bigger PATCH bodies must not change the
    /// digest or the reported size: `on_chunk` still sees every byte,
    /// in order, just grouped differently.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn push_stream_chunks_chunked_api_combines_small_input_chunks(#[case] kind: ClientKind) {
        // Uneven pieces. With a chunk size of 4, that is two full
        // 4-byte chunks, then a final 2-byte chunk.
        let pieces: Vec<Vec<u8>> = vec![vec![0, 1], vec![2], vec![3, 4, 5, 6], vec![7, 8, 9]];
        let data: Vec<u8> = pieces.iter().flatten().copied().collect();
        let expected_digest = sha256_digest(&data);

        let (service, patch_sizes) = push_chunk_recording_transport();
        let mut client = TestClient::new_with_transport(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
            service,
        )
        .await;
        client.set_push_chunk_size(4);
        let reference = Reference::try_from("registry.example/repo:latest").unwrap();

        let response = client
            .push_blob_stream_chunked_from_pieces(&reference, pieces)
            .await
            .expect("failed to push the blob");

        assert_eq!(*patch_sizes.lock().unwrap(), vec![4, 4, 2]);
        assert_eq!(response.blob_digest, expected_digest);
        assert_eq!(response.size, data.len() as u64);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_accept(#[case] kind: ClientKind) -> anyhow::Result<()> {
        let client = TestClient::with_default_config(kind).await;
        let url = "https://example.com/some/module.wasm";

        assert_eq!(
            client
                .request_headers(Method::GET, url, Apply::Accept(&["*/*"]))
                .await?["Accept"],
            "*/*"
        );

        assert_eq!(
            client
                .request_headers(
                    Method::GET,
                    url,
                    Apply::Accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
                )
                .await?["Accept"],
            MIME_TYPES_DISTRIBUTION_MANIFEST.join(", ")
        );

        Ok(())
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_auth_no_token(#[case] kind: ClientKind) -> anyhow::Result<()> {
        let client = TestClient::with_default_config(kind).await;
        let headers = client
            .request_headers(
                Method::GET,
                "https://example.com/some/module.wasm",
                Apply::Auth(
                    Reference::try_from(HELLO_IMAGE_TAG)?,
                    RegistryOperation::Pull,
                ),
            )
            .await?;
        assert!(!headers.contains_key("Authorization"));

        Ok(())
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_auth_bearer_token(#[case] kind: ClientKind) -> anyhow::Result<()> {
        let _ = tracing_subscriber::fmt::try_init();
        let client = TestClient::with_default_config(kind).await;
        let image = Reference::try_from(HELLO_IMAGE_TAG)?;
        // The token cache only reads the JWT payload; it never verifies signatures.
        let token = "e30.e30.signature".to_string();

        // we have to have it in the stored auth so we'll get to the token cache check.
        client
            .store_auth(image.resolve_registry(), RegistryAuth::Anonymous)
            .await;

        client
            .insert_token(
                &image,
                RegistryOperation::Pull,
                RegistryTokenType::Bearer(RegistryToken::Token {
                    token: token.clone(),
                }),
            )
            .await;

        let authorization = client
            .request_headers(
                Method::GET,
                "https://webassembly.azurecr.io/v2/hello-wasm/blobs/sha256:deadbeef",
                Apply::Auth(image.clone(), RegistryOperation::Pull),
            )
            .await?[AUTHORIZATION]
            .clone();
        assert_eq!(authorization, format!("Bearer {token}"));
        assert!(authorization.is_sensitive());
        assert!(!format!("{authorization:?}").contains(&token));

        // The token must not be sent to a host other than the registry it
        // belongs to.
        let headers = client
            .request_headers(
                Method::GET,
                "https://example.com/some/module.wasm",
                Apply::Auth(image, RegistryOperation::Pull),
            )
            .await?;
        assert!(!headers.contains_key("Authorization"));

        Ok(())
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_auth_basic_not_forwarded_cross_host(
        #[case] kind: ClientKind,
    ) -> anyhow::Result<()> {
        let client = TestClient::with_default_config(kind).await;
        let image = Reference::try_from(HELLO_IMAGE_TAG)?;
        client
            .store_auth(
                image.resolve_registry(),
                RegistryAuth::Basic("user".to_string(), "pass".to_string()),
            )
            .await;
        client
            .insert_token(
                &image,
                RegistryOperation::Push,
                RegistryTokenType::Basic("user".to_string(), "pass".to_string()),
            )
            .await;

        let headers = client
            .request_headers(
                Method::PATCH,
                "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
                Apply::Auth(image.clone(), RegistryOperation::Push),
            )
            .await?;
        let authorization = &headers[AUTHORIZATION];
        assert!(authorization.is_sensitive());
        assert!(!format!("{authorization:?}").contains("pass"));

        let headers = client
            .request_headers(
                Method::PATCH,
                "https://elsewhere.example.com/upload/abc",
                Apply::Auth(image, RegistryOperation::Push),
            )
            .await?;
        assert!(!headers.contains_key("Authorization"));

        Ok(())
    }

    #[rstest]
    #[case::registry("https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::explicit_default_port(
        "https://webassembly.azurecr.io:443/v2/hello-wasm/blobs/uploads/abc",
        true
    )]
    #[case::another_port(
        "https://webassembly.azurecr.io:8443/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    #[case::another_host("https://elsewhere.example.com/v2/hello-wasm/blobs/uploads/abc", false)]
    #[case::subdomain(
        "https://evil.webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    #[case::downgraded_to_http(
        "http://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    fn test_targets_credential_registry(#[case] location: &str, #[case] expected: bool) {
        let image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let location = Url::parse(location).expect("failed to parse location");

        assert_eq!(
            ClientConfig::default()
                .targets_credential_registry(&location, &image)
                .expect("failed to compare the location with the registry"),
            expected
        );
    }

    #[rstest]
    #[case::mirror("https://docker.mirror.io/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::upstream_registry(
        "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    fn test_targets_credential_registry_with_mirror(
        #[case] location: &str,
        #[case] expected: bool,
    ) {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        image.set_mirror_registry("docker.mirror.io".to_owned());
        let location = Url::parse(location).expect("failed to parse location");

        assert_eq!(
            ClientConfig::default()
                .targets_credential_registry(&location, &image)
                .expect("failed to compare the location with the registry"),
            expected
        );
    }

    #[rstest]
    #[case::http_registry("http://localhost:5000/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::upgraded_to_https("https://localhost:5000/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::another_port("http://localhost:5001/v2/hello-wasm/blobs/uploads/abc", false)]
    fn test_targets_credential_registry_plain_http(#[case] location: &str, #[case] expected: bool) {
        let image =
            Reference::try_from("localhost:5000/hello-wasm:v1").expect("failed to parse reference");
        let config = ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        };
        let location = Url::parse(location).expect("failed to parse location");

        assert_eq!(
            config
                .targets_credential_registry(&location, &image)
                .expect("failed to compare the location with the registry"),
            expected
        );
    }

    #[test]
    fn test_to_v2_blob_url() {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let c = ClientConfig::default();

        assert_eq!(
            c.to_v2_blob_url(&image, "sha256:deadbeef"),
            "https://webassembly.azurecr.io/v2/hello-wasm/blobs/sha256:deadbeef"
        );

        image.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(
            c.to_v2_blob_url(&image, "sha256:deadbeef"),
            "https://docker.mirror.io/v2/hello-wasm/blobs/sha256:deadbeef?ns=webassembly.azurecr.io"
        );
    }

    #[rstest(image, expected_uri, expected_mirror_uri,
        case(HELLO_IMAGE_NO_TAG, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/latest", "https://docker.mirror.io/v2/hello-wasm/manifests/latest?ns=webassembly.azurecr.io"), // TODO: confirm this is the right translation when no tag
        case(HELLO_IMAGE_TAG, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/v1", "https://docker.mirror.io/v2/hello-wasm/manifests/v1?ns=webassembly.azurecr.io"),
        case(HELLO_IMAGE_DIGEST, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7", "https://docker.mirror.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7?ns=webassembly.azurecr.io"),
        case(HELLO_IMAGE_TAG_AND_DIGEST, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7", "https://docker.mirror.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7?ns=webassembly.azurecr.io"),
    )]
    fn test_to_v2_manifest(image: &str, expected_uri: &str, expected_mirror_uri: &str) {
        let mut reference = Reference::try_from(image).expect("failed to parse reference");
        let c = ClientConfig::default();
        assert_eq!(c.to_v2_manifest_url(&reference), expected_uri);

        reference.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(c.to_v2_manifest_url(&reference), expected_mirror_uri);
    }

    #[test]
    fn test_to_v2_blob_upload_url() {
        let image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let blob_url = ClientConfig::default().to_v2_blob_upload_url(&image);

        assert_eq!(
            blob_url,
            "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/"
        )
    }

    #[test]
    fn test_to_list_tags_url() {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let c = ClientConfig::default();

        assert_eq!(
            c.to_list_tags_url(&image),
            "https://webassembly.azurecr.io/v2/hello-wasm/tags/list"
        );

        image.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(
            c.to_list_tags_url(&image),
            "https://docker.mirror.io/v2/hello-wasm/tags/list?ns=webassembly.azurecr.io"
        );
    }

    #[test]
    fn test_to_catalog_url() {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let c = ClientConfig::default();

        assert_eq!(
            c.to_catalog_url(&image),
            "https://webassembly.azurecr.io/v2/_catalog"
        );

        image.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(
            c.to_catalog_url(&image),
            "https://docker.mirror.io/v2/_catalog"
        );
    }

    #[test]
    fn test_to_v2_referrers_url() {
        let image = Reference::try_from(HELLO_IMAGE_DIGEST).expect("failed to parse reference");
        let c = ClientConfig::default();

        // No filter: no query string.
        assert_eq!(
            c.to_v2_referrers_url(&image, None).unwrap(),
            "https://webassembly.azurecr.io/v2/hello-wasm/referrers/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7"
        );

        // With filter: the artifactType value is percent-encoded. The `+` in `+json`
        // media types must become `%2B`, otherwise standard query-string decoding turns
        // it into a space and the registry filter matches nothing.
        assert_eq!(
            c.to_v2_referrers_url(&image, Some("application/spdx+json")).unwrap(),
            "https://webassembly.azurecr.io/v2/hello-wasm/referrers/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7?artifactType=application%2Fspdx%2Bjson"
        );
    }

    #[test]
    fn manifest_url_generation_respects_http_protocol() {
        let c = ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello:v1".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://webassembly.azurecr.io/v2/hello/manifests/v1",
            c.to_v2_manifest_url(&reference)
        );
    }

    #[test]
    fn blob_url_generation_respects_http_protocol() {
        let c = ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://webassembly.azurecr.io/v2/hello/blobs/sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            c.to_v2_blob_url(&reference, reference.digest().unwrap())
        );
    }

    #[test]
    fn manifest_url_generation_uses_https_if_not_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello:v1".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "https://webassembly.azurecr.io/v2/hello/manifests/v1",
            c.to_v2_manifest_url(&reference)
        );
    }

    #[test]
    fn manifest_url_generation_uses_http_if_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("oci.registry.local/hello:v1".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://oci.registry.local/v2/hello/manifests/v1",
            c.to_v2_manifest_url(&reference)
        );
    }

    #[test]
    fn blob_url_generation_uses_https_if_not_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "https://webassembly.azurecr.io/v2/hello/blobs/sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            c.to_v2_blob_url(&reference, reference.digest().unwrap())
        );
    }

    #[test]
    fn blob_url_generation_uses_http_if_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("oci.registry.local/hello@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://oci.registry.local/v2/hello/blobs/sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            c.to_v2_blob_url(&reference, reference.digest().unwrap())
        );
    }

    #[test]
    fn can_generate_valid_digest() {
        let bytes = b"hellobytes";
        let hash = sha256_digest(bytes);

        let combination = vec![b"hello".to_vec(), b"bytes".to_vec()];
        let combination_hash =
            sha256_digest(&combination.into_iter().flatten().collect::<Vec<u8>>());

        assert_eq!(
            hash,
            "sha256:fdbd95aafcbc814a2600fcc54c1e1706f52d2f9bf45cf53254f25bcd7599ce99"
        );
        assert_eq!(
            combination_hash,
            "sha256:fdbd95aafcbc814a2600fcc54c1e1706f52d2f9bf45cf53254f25bcd7599ce99"
        );
    }

    #[test]
    fn test_registry_token_deserialize() {
        // 'token' field, standalone
        let text = r#"{"token": "abc"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // 'access_token' field, standalone
        let text = r#"{"access_token": "xyz"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "xyz");

        // both 'token' and 'access_token' fields, 'token' field takes precedence
        let text = r#"{"access_token": "xyz", "token": "abc"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // both 'token' and 'access_token' fields, 'token' field takes precedence (reverse order)
        let text = r#"{"token": "abc", "access_token": "xyz"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // non-string fields do not break parsing
        let text = r#"{"aaa": 300, "access_token": "xyz", "token": "abc", "zzz": 600}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());

        // Note: tokens should always be strings. The next two tests ensure that if one field
        // is invalid (integer), then parse can still succeed if the other field is a string.
        //
        // numeric 'access_token' field, but string 'token' field does not in parse error
        let text = r#"{"access_token": 300, "token": "abc"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // numeric 'token' field, but string 'accesss_token' field does not in parse error
        let text = r#"{"access_token": "xyz", "token": 300}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "xyz");

        // numeric 'token' field results in parse error
        let text = r#"{"token": 300}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // numeric 'access_token' field results in parse error
        let text = r#"{"access_token": 300}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // object 'token' field results in parse error
        let text = r#"{"token": {"some": "thing"}}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // object 'access_token' field results in parse error
        let text = r#"{"access_token": {"some": "thing"}}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // missing fields results in parse error
        let text = r#"{"some": "thing"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // bad JSON results in parse error
        let text = r#"{"token": "abc""#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // worse JSON results in parse error
        let text = r#"_ _ _ kjbwef??98{9898 }} }}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());
    }

    fn check_auth_token(token: &str) {
        // We test that the token is longer than a minimal hash.
        assert!(token.len() > 64);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_auth(#[case] kind: ClientKind) {
        let _ = tracing_subscriber::fmt::try_init();
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            let token = c
                .auth(
                    &reference,
                    &RegistryAuth::Anonymous,
                    RegistryOperation::Pull,
                )
                .await
                .expect("result from auth request");

            assert!(token.is_some());
            check_auth_token(token.unwrap().as_ref());

            let tok = c
                .cached_token(&reference, RegistryOperation::Pull)
                .await
                .expect("token is available");
            // We test that the token is longer than a minimal hash.
            if let RegistryTokenType::Bearer(tok) = tok {
                check_auth_token(tok.token());
            } else {
                panic!("Unexpeted Basic Auth Token");
            }
        }
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_list_tags(#[case] kind: ClientKind) {
        let test_container = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");
        let auth =
            RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

        let client = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        client
            .auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _digest) = client
            .pull_image_manifest_stored_auth(&image)
            .await
            .expect("failed to pull manifest");

        let image_data = client
            .pull(&image, &auth, vec![manifest::WASM_LAYER_MEDIA_TYPE])
            .await
            .expect("failed to pull image");

        for i in 0..=3 {
            let push_image: Reference = format!("localhost:{port}/hello-wasm:1.0.{i}")
                .parse()
                .unwrap();
            client
                .auth(&push_image, &auth, RegistryOperation::Push)
                .await
                .expect("authenticated");
            client
                .push(
                    &push_image,
                    &image_data.layers,
                    image_data.config.clone(),
                    &auth,
                    Some(manifest.clone()),
                )
                .await
                .expect("Failed to push Image");
        }

        let image: Reference = format!("localhost:{port}/hello-wasm:1.0.1")
            .parse()
            .unwrap();
        let response = client
            .list_tags(&image, &RegistryAuth::Anonymous, Some(2), Some("1.0.1"))
            .await
            .expect("Cannot list Tags");
        assert_eq!(response.tags, vec!["1.0.2", "1.0.3"])
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_catalog(#[case] kind: ClientKind) {
        let test_container = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");
        let auth =
            RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

        let client = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        client
            .auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _digest) = client
            .pull_image_manifest_stored_auth(&image)
            .await
            .expect("failed to pull manifest");

        let image_data = client
            .pull(&image, &auth, vec![manifest::WASM_LAYER_MEDIA_TYPE])
            .await
            .expect("failed to pull image");

        // Push to two different repositories
        for repo in &["hello-catalog-a", "hello-catalog-b"] {
            let push_image: Reference = format!("localhost:{port}/{repo}:latest").parse().unwrap();
            client
                .auth(&push_image, &auth, RegistryOperation::Push)
                .await
                .expect("authenticated");
            client
                .push(
                    &push_image,
                    &image_data.layers,
                    image_data.config.clone(),
                    &auth,
                    Some(manifest.clone()),
                )
                .await
                .expect("Failed to push Image");
        }

        // Use any valid reference for the same registry to call catalog
        let catalog_ref: Reference = format!("localhost:{port}/hello-catalog-a:latest")
            .parse()
            .unwrap();
        let response = client
            .catalog(&catalog_ref, &RegistryAuth::Anonymous, None, None)
            .await
            .expect("Cannot list catalog");
        assert!(response
            .repositories
            .contains(&"hello-catalog-a".to_string()));
        assert!(response
            .repositories
            .contains(&"hello-catalog-b".to_string()));

        // Test pagination: request 1 result at a time
        let page1 = client
            .catalog(&catalog_ref, &RegistryAuth::Anonymous, Some(1), None)
            .await
            .expect("Cannot list catalog page 1");
        assert_eq!(page1.repositories.len(), 1);

        let page2 = client
            .catalog(
                &catalog_ref,
                &RegistryAuth::Anonymous,
                Some(1),
                Some(&page1.repositories[0]),
            )
            .await
            .expect("Cannot list catalog page 2");
        assert_eq!(page2.repositories.len(), 1);
        assert_ne!(page1.repositories[0], page2.repositories[0]);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_manifest_private(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            // Currently, pull_manifest does not perform Authz, so this will fail.
            let c = TestClient::with_default_config(kind).await;
            c.pull_image_manifest_stored_auth(&reference)
                .await
                .expect_err("pull manifest should fail");

            // But this should pass
            let c = TestClient::with_default_config(kind).await;
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                .pull_image_manifest_stored_auth(&reference)
                .await
                .expect("pull manifest should not fail");

            // The test on the manifest checks all fields. This is just a brief sanity check.
            assert_eq!(manifest.schema_version, 2);
            assert!(!manifest.layers.is_empty());
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_manifest_public(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            let (manifest, _) = c
                .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest should not fail");

            // The test on the manifest checks all fields. This is just a brief sanity check.
            assert_eq!(manifest.schema_version, 2);
            assert!(!manifest.layers.is_empty());
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn pull_manifest_and_config_public(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            let (manifest, _, config) = c
                .pull_manifest_and_config(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest and config should not fail");

            // The test on the manifest checks all fields. This is just a brief sanity check.
            assert_eq!(manifest.schema_version, 2);
            assert!(!manifest.layers.is_empty());
            assert!(!config.is_empty());
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_fetch_digest(#[case] kind: ClientKind) {
        let c = TestClient::with_default_config(kind).await;

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.fetch_manifest_digest(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest should not fail");

            // This should pass
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let digest = c
                .fetch_manifest_digest(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest should not fail");

            assert_eq!(
                digest,
                "sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7"
            );
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_blob(#[case] kind: ClientKind) {
        let c = TestClient::with_default_config(kind).await;

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                .pull_image_manifest_stored_auth(&reference)
                .await
                .expect("failed to pull manifest");

            // Pull one specific layer
            let layer0 = &manifest.layers[0];

            // This call likes to flake, so we try it at least 5 times
            let mut file = None;
            let mut last_error = None;
            for i in 1..6 {
                match c.pull_blob(&reference, layer0).await {
                    Ok(data) => {
                        file = Some(data);
                        last_error = None;
                        break;
                    }
                    Err(e) => {
                        println!(
                            "Got error on pull_blob call attempt {i}. Will retry in 1s: {e:?}"
                        );
                        last_error.replace(e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    }
                }
            }

            if let Some(e) = last_error {
                panic!("Unable to pull layer: {e:?}");
            }

            // The manifest says how many bytes we should expect.
            assert_eq!(file.expect("layer was pulled").len(), layer0.size as usize);
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_blob_stream(#[case] kind: ClientKind) {
        let c = TestClient::with_default_config(kind).await;

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                .pull_image_manifest_stored_auth(&reference)
                .await
                .expect("failed to pull manifest");

            // Pull one specific layer
            let layer0 = &manifest.layers[0];

            let (file, content_length) = c
                .pull_blob_stream(&reference, layer0)
                .await
                .expect("failed to pull blob stream");

            assert_eq!(content_length, Some(layer0.size as u64));

            // The manifest says how many bytes we should expect.
            assert_eq!(file.len(), layer0.size as usize);
        }
    }

    #[tokio::test]
    async fn test_pull_blob_stream_partial() {
        let c = Client::default();

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                ._pull_image_manifest(&reference)
                .await
                .expect("failed to pull manifest");

            // Pull part of one specific layer
            let mut partial_file: Vec<u8> = Vec::new();
            let layer0 = &manifest.layers[0];
            let (offset, length) = (10, 6);

            let partial_response = c
                .pull_blob_stream_partial(&reference, layer0, offset, Some(length))
                .await
                .expect("failed to pull blob stream");
            let full_response = c
                .pull_blob_stream_partial(&reference, layer0, 0, Some(layer0.size as u64))
                .await
                .expect("failed to pull blob stream");

            let layer_stream_partial = match partial_response {
                BlobResponse::Full(_stream) => panic!("expected partial response"),
                BlobResponse::Partial(stream) => stream,
            };
            assert_eq!(layer_stream_partial.content_length, Some(length));
            AsyncReadExt::read_to_end(
                &mut StreamReader::new(layer_stream_partial.stream),
                &mut partial_file,
            )
            .await
            .unwrap();

            // Also pull the full layer into a separate file to compare with the partial.
            let mut full_file: Vec<u8> = Vec::new();
            let layer_stream_full = match full_response {
                BlobResponse::Full(_stream) => panic!("expected partial response"),
                BlobResponse::Partial(stream) => stream,
            };
            assert_eq!(layer_stream_full.content_length, Some(layer0.size as u64));
            AsyncReadExt::read_to_end(
                &mut StreamReader::new(layer_stream_full.stream),
                &mut full_file,
            )
            .await
            .unwrap();

            // The partial read length says how many bytes we should expect.
            assert_eq!(partial_file.len(), length as usize);
            // The manifest says how many bytes we should expect on a full read.
            assert_eq!(full_file.len(), layer0.size as usize);
            // Check that the partial read retrieved the correct bytes.
            let end: usize = (offset + length) as usize;
            assert_eq!(partial_file, full_file[offset as usize..end]);
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");

            // This call likes to flake, so we try it at least 5 times
            let mut last_error = None;
            let mut image_data = None;
            for i in 1..6 {
                match TestClient::with_default_config(kind)
                    .await
                    .pull(
                        &reference,
                        &RegistryAuth::Anonymous,
                        vec![manifest::WASM_LAYER_MEDIA_TYPE],
                    )
                    .await
                {
                    Ok(data) => {
                        image_data = Some(data);
                        last_error = None;
                        break;
                    }
                    Err(e) => {
                        println!("Got error on pull call attempt {i}. Will retry in 1s: {e:?}");
                        last_error.replace(e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    }
                }
            }

            if let Some(e) = last_error {
                panic!("Unable to pull layer: {e:?}");
            }

            assert!(image_data.is_some());
            let image_data = image_data.unwrap();
            assert!(!image_data.layers.is_empty());
            assert!(image_data.digest.is_some());
        }
    }

    /// Attempting to pull an image without any layer validation should fail.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_without_layer_validation(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            assert!(TestClient::with_default_config(kind)
                .await
                .pull(&reference, &RegistryAuth::Anonymous, vec![],)
                .await
                .is_err());
        }
    }

    /// Attempting to pull an image with the wrong list of layer validations should fail.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_wrong_layer_validation(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            assert!(TestClient::with_default_config(kind)
                .await
                .pull(&reference, &RegistryAuth::Anonymous, vec!["text/plain"],)
                .await
                .is_err());
        }
    }

    // This is the latest build of distribution/distribution from the `main` branch
    // Until distribution v3 is relased, this is the only way to have this fix
    // https://github.com/distribution/distribution/pull/3143
    //
    // We require this fix only when testing the capability to list tags
    #[cfg(feature = "test-registry")]
    fn registry_image_edge() -> GenericImage {
        GenericImage::new("distribution/distribution", "edge")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
    }

    #[cfg(feature = "test-registry")]
    fn registry_image() -> GenericImage {
        GenericImage::new("docker.io/library/registry", "2")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
    }

    #[cfg(feature = "test-registry")]
    fn registry_image_basic_auth() -> ContainerRequest<GenericImage> {
        GenericImage::new("docker.io/library/registry", "2")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
            .with_env_var("REGISTRY_AUTH", "htpasswd")
            .with_env_var("REGISTRY_AUTH_HTPASSWD_REALM", "Registry Realm")
            .with_env_var("REGISTRY_AUTH_HTPASSWD_PATH", "/auth/htpasswd")
            .with_copy_to(
                CopyTargetOptions::new("/auth/htpasswd").with_mode(0o644),
                HTPASSWD.as_bytes().to_vec(),
            )
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn can_push_chunk(#[case] kind: ClientKind) {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
        )
        .await;
        let url = format!("localhost:{port}/hello-wasm:v1");
        let image: Reference = url.parse().unwrap();

        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Push)
            .await
            .expect("result from auth request");

        // Run the explicit sequence on either runtime with one session owner.
        let upload = move |client: Client| async move {
            let (location, mut session) = client.begin_upload(&image).await.unwrap();
            let data = Bytes::from_static(b"iamawebassemblymodule");
            let (next, offset) = client
                .push_chunk(location.as_str(), &mut session, &image, data.clone(), 0)
                .await
                .unwrap();
            assert!(next.len() >= url.len() + "6987887f-0196-45ee-91a1-2dfad901bea0".len());
            assert_eq!(offset, data.len());
            client
                .end_push_chunked_session(&next, &session, &image, &sha256_digest(&data))
                .await
                .unwrap()
        };
        let layer_location = dispatch!(&c, |client| upload(client.clone()), |client| client
            .block_on_for_test(upload(client.inner.clone())));

        assert_eq!(layer_location, format!("http://localhost:{port}/v2/hello-wasm/blobs/sha256:6165c4ad43c0803798b6f2e49d6348c915d52c999a5f890846cee77ea65d230b"));
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn can_push_multiple_chunks(#[case] kind: ClientKind) {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let mut c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
        )
        .await;
        // set a super small chunk size - done to force multiple pushes
        c.set_push_chunk_size(3);
        let url = format!("localhost:{port}/hello-wasm:v1");
        let image: Reference = url.parse().unwrap();

        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Push)
            .await
            .expect("result from auth request");

        let image_data: Vec<u8> =
            b"i am a big webassembly mode that needs chunked uploads".to_vec();
        let image_digest = sha256_digest(&image_data);

        let location = c
            .push_blob_chunked(&image, image_data, &image_digest)
            .await
            .expect("failed to begin push session");

        assert_eq!(
            location,
            format!("http://localhost:{port}/v2/hello-wasm/blobs/{image_digest}")
        );
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_image_roundtrip_anon_auth(#[case] kind: ClientKind) {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");

        test_image_roundtrip(kind, &RegistryAuth::Anonymous, &test_container).await;
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_image_roundtrip_basic_auth(#[case] kind: ClientKind) {
        let image = registry_image_basic_auth();
        let test_container = image.start().await.expect("cannot registry container");

        let auth =
            RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

        test_image_roundtrip(kind, &auth, &test_container).await;
    }

    #[cfg(feature = "test-registry")]
    async fn test_image_roundtrip(
        kind: ClientKind,
        registry_auth: &RegistryAuth,
        test_container: &testcontainers::ContainerAsync<GenericImage>,
    ) {
        let _ = tracing_subscriber::fmt::try_init();
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        // pulling webassembly.azurecr.io/hello-wasm:v1
        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _digest) = c
            .pull_image_manifest_stored_auth(&image)
            .await
            .expect("failed to pull manifest");

        let image_data = c
            .pull(&image, registry_auth, vec![manifest::WASM_LAYER_MEDIA_TYPE])
            .await
            .expect("failed to pull image");

        let push_image: Reference = format!("localhost:{port}/hello-wasm:v1").parse().unwrap();
        c.auth(&push_image, registry_auth, RegistryOperation::Push)
            .await
            .expect("authenticated");

        let push_response = c
            .push(
                &push_image,
                &image_data.layers,
                image_data.config.clone(),
                registry_auth,
                Some(manifest.clone()),
            )
            .await
            .expect("failed to push image");

        let pulled_image_data = c
            .pull(
                &push_image,
                registry_auth,
                vec![manifest::WASM_LAYER_MEDIA_TYPE],
            )
            .await
            .expect("failed to pull pushed image");

        let (pulled_manifest, pulled_manifest_digest) = c
            .pull_image_manifest_stored_auth(&push_image)
            .await
            .expect("failed to pull pushed image manifest");

        // The digest computed locally at push time must match the digest the registry reports
        // for the same manifest: https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md#pushing-manifests
        assert_eq!(push_response.manifest_digest, pulled_manifest_digest);

        assert!(image_data.layers.len() == 1);
        assert!(pulled_image_data.layers.len() == 1);
        assert_eq!(
            image_data.layers[0].data.len(),
            pulled_image_data.layers[0].data.len()
        );
        assert_eq!(image_data.layers[0].data, pulled_image_data.layers[0].data);

        assert_eq!(manifest.media_type, pulled_manifest.media_type);
        assert_eq!(manifest.schema_version, pulled_manifest.schema_version);
        assert_eq!(manifest.config.digest, pulled_manifest.config.digest);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_raw_manifest_digest(#[case] kind: ClientKind) {
        let _ = tracing_subscriber::fmt::try_init();

        let c = TestClient::with_default_config(kind).await;

        // pulling webassembly.azurecr.io/hello-wasm:v1@sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7
        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _) = c
            .pull_manifest_raw(
                &image,
                &RegistryAuth::Anonymous,
                MIME_TYPES_DISTRIBUTION_MANIFEST,
            )
            .await
            .expect("failed to pull manifest");

        // Compute the digest of the returned manifest text.
        let digest = sha2::Sha256::digest(manifest);
        let hex = format!("sha256:{}", hex::encode(digest));

        // Validate that the computed digest and the digest in the pulled reference match.
        assert_eq!(image.digest().unwrap(), hex);
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_mount(#[case] kind: ClientKind) {
        // initialize the registry
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        // Create a dummy layer and push it to `layer-repository`
        let layer_reference: Reference = format!("localhost:{port}/layer-repository")
            .parse()
            .unwrap();
        let layer_data = vec![1u8, 2, 3, 4];
        let layer = OciDescriptor {
            digest: sha256_digest(&layer_data),
            ..Default::default()
        };
        c.push_blob(&layer_reference, layer_data.clone(), &layer.digest)
            .await
            .expect("Failed to push");

        // Mount the layer at `image-repository`
        let image_reference: Reference = format!("localhost:{port}/image-repository")
            .parse()
            .unwrap();
        c.mount_blob(&image_reference, &layer_reference, &layer.digest)
            .await
            .expect("Failed to mount");

        // Pull the layer from `image-repository`
        let buf = c
            .pull_blob(&image_reference, &layer)
            .await
            .expect("Failed to pull");

        assert_eq!(layer_data, buf);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_platform_resolution(#[case] kind: ClientKind) {
        // test that we get an error when we pull a manifest list
        let reference = Reference::try_from(DOCKER_IO_IMAGE).expect("failed to parse reference");
        let mut c = TestClient::new(
            kind,
            ClientConfig {
                platform_resolver: None,
                ..Default::default()
            },
        )
        .await;
        let err = c
            .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
            .await
            .unwrap_err();
        assert_eq!(
            format!("{err}"),
            "Received Image Index/Manifest List, but platform_resolver was not defined on the client config. Consider setting platform_resolver"
        );

        c = TestClient::new(
            kind,
            ClientConfig {
                platform_resolver: Some(Box::new(linux_amd64_resolver)),
                ..Default::default()
            },
        )
        .await;
        let (_manifest, digest) = c
            .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
            .await
            .expect("Couldn't pull manifest");
        assert_eq!(
            digest,
            "sha256:f54a58bc1aac5ea1a25d796ae155dc228b3f0e11d046ae276b39c4bf2f13d8c4"
        );
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_ghcr_io(#[case] kind: ClientKind) {
        let reference = Reference::try_from(GHCR_IO_IMAGE).expect("failed to parse reference");
        let c = TestClient::with_default_config(kind).await;
        let (manifest, _manifest_str) = c
            .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
            .await
            .unwrap();
        assert_eq!(manifest.config.media_type, manifest::WASM_CONFIG_MEDIA_TYPE);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_list_all_tags_ghcr_io(#[case] kind: ClientKind) {
        const MAX_TAGS_PER_LIST: usize = 100;
        const MAX_TAG_REQUESTS: usize = 10;

        let reference = Reference::try_from(GHCR_IO_IMAGE).expect("failed to parse reference");
        let c = TestClient::with_default_config(kind).await;

        // When listing beyond the last tag in the repository, ghcr.io has been observed to emit
        // a JSON `null` for the "tags" field rather than an empty array. This must be handled
        // to paginate through tags using the `last` parameter.
        let mut last_tag = None;
        for _ in 0..MAX_TAG_REQUESTS {
            let mut response = c
                .list_tags(
                    &reference,
                    &RegistryAuth::Anonymous,
                    Some(MAX_TAGS_PER_LIST),
                    last_tag.as_deref(),
                )
                .await
                .expect("failed to list tags in registry");

            if let Some(tag) = response.tags.pop() {
                last_tag = Some(tag);
            } else {
                return;
            }
        }

        panic!("failed to list all tags for {GHCR_IO_IMAGE} in {MAX_TAG_REQUESTS} requests");
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[ignore]
    async fn test_roundtrip_multiple_layers(#[case] kind: ClientKind) {
        let _ = tracing_subscriber::fmt::try_init();
        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec!["oci.registry.local".to_string()]),
                ..Default::default()
            },
        )
        .await;
        let src_image = Reference::try_from("registry:2.7.1").expect("failed to parse reference");
        let dest_image = Reference::try_from("oci.registry.local/registry:roundtrip-test")
            .expect("failed to parse reference");

        let image = c
            .pull(
                &src_image,
                &RegistryAuth::Anonymous,
                vec![IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE],
            )
            .await
            .expect("Failed to pull manifest");
        assert!(image.layers.len() > 1);

        let ImageData {
            layers,
            config,
            manifest,
            ..
        } = image;
        c.push(
            &dest_image,
            &layers,
            config,
            &RegistryAuth::Anonymous,
            manifest,
        )
        .await
        .expect("Failed to pull manifest");

        c.pull_image_manifest(&dest_image, &RegistryAuth::Anonymous)
            .await
            .expect("Failed to pull manifest");
    }

    #[tokio::test]
    async fn test_hashable_image_layer() {
        use itertools::Itertools;

        // First two should be identical; others differ
        let image_layers = Vec::from([
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("0".to_owned(), "1".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("2".to_owned(), "3".to_owned()),
                    ("0".to_owned(), "1".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "different_media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("0".to_owned(), "1".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("0".to_owned(), "1".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("1".to_owned(), "0".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
        ]);

        assert_eq!(
            &image_layers[0], &image_layers[1],
            "image_layers[0] should equal image_layers[1]"
        );
        assert_ne!(
            &image_layers[0], &image_layers[2],
            "image_layers[0] should not equal image_layers[2]"
        );
        assert_ne!(
            &image_layers[0], &image_layers[3],
            "image_layers[0] should not equal image_layers[3]"
        );
        assert_ne!(
            &image_layers[0], &image_layers[4],
            "image_layers[0] should not equal image_layers[4]"
        );
        assert_ne!(
            &image_layers[2], &image_layers[3],
            "image_layers[2] should not equal image_layers[3]"
        );
        assert_ne!(
            &image_layers[2], &image_layers[4],
            "image_layers[2] should not equal image_layers[4]"
        );
        assert_ne!(
            &image_layers[3], &image_layers[4],
            "image_layers[3] should not equal image_layers[4]"
        );

        let deduped: Vec<ImageLayer> = image_layers.clone().into_iter().unique().collect();
        assert_eq!(
            image_layers.len() - 1,
            deduped.len(),
            "after deduplication, there should be one less image layer"
        );
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_blob_exists(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let client = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                ..Default::default()
            },
        )
        .await;

        let reference = Reference::try_from(format!("localhost:{server_port}/empty"))
            .expect("failed to parse reference");

        assert!(!client
            .blob_exists(&reference, EMPTY_JSON_DIGEST)
            .await
            .expect("failed to check blob existence"));
        client
            .push_blob(
                &reference,
                EMPTY_JSON_BLOB.as_bytes().to_vec(),
                EMPTY_JSON_DIGEST,
            )
            .await
            .expect("failed to push empty json blob");
        assert!(client
            .blob_exists(&reference, EMPTY_JSON_DIGEST)
            .await
            .expect("failed to check blob existence"));
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream(
        #[case] kind: ClientKind,
        #[values(false, true)] use_monolithic_push: bool,
    ) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let mut c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                use_monolithic_push,
                ..Default::default()
            },
        )
        .await;
        c.set_push_chunk_size(253);

        // hash for a byte array counting 16 times from 0 to 255 ([0, 1, 2, ..., 255] * 16)
        let data_hash = "sha256:c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193";
        let repeat = 16usize;
        let block: Vec<u8> = (0u8..=255).collect();
        let size = Some((repeat * block.len()) as u64);

        let reference = Reference::try_from(format!("localhost:{server_port}/test-push-stream"))
            .expect("failed to parse reference");

        // Sanity check: verify that the server rejects the push if the blob has a mismatched digest
        c.push_blob_stream(&reference, block.clone(), data_hash, None)
            .await
            .expect_err("expected push to fail with mismatched digest");

        // Now push the stream with the correct digest
        c.push_blob_stream(&reference, block.repeat(repeat), data_hash, size)
            .await
            .expect("failed to push stream");

        assert!(c
            .blob_exists(&reference, data_hash)
            .await
            .expect("failed to check blob existence"));
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream_monolithic_requires_size(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                use_monolithic_push: true,
                ..Default::default()
            },
        )
        .await;

        let data_hash = "sha256:c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193";
        let data: Vec<u8> = (0u8..=255).collect::<Vec<u8>>().repeat(16);

        let reference = Reference::try_from(format!("localhost:{server_port}/test-push-stream"))
            .expect("failed to parse reference");

        c.push_blob_stream(&reference, data, data_hash, None)
            .await
            .expect_err("expected error when use_monolithic_push is true but size is None");
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream_chunked_without_digest(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let mut c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                use_monolithic_push: true,
                ..Default::default()
            },
        )
        .await;
        c.set_push_chunk_size(253);

        // hash for a byte array counting 16 times from 0 to 255 ([0, 1, 2, ..., 255] * 16)
        let data_hash = "sha256:c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193";
        let repeat = 16usize;
        let data: Vec<u8> = (0u8..=255).collect::<Vec<u8>>().repeat(repeat);

        let reference =
            Reference::try_from(format!("localhost:{server_port}/test-push-stream-chunked"))
                .expect("failed to parse reference");

        let response = c
            .push_blob_stream_chunked(&reference, data)
            .await
            .expect("failed to push stream with chunked-only API");

        assert_eq!(response.blob_digest, data_hash);
        assert_eq!(response.size, (repeat * 256) as u64);
        assert!(response.blob_url.ends_with(data_hash));

        assert!(c
            .blob_exists(&reference, data_hash)
            .await
            .expect("failed to check blob existence"));
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream_chunked_empty_stream(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                ..Default::default()
            },
        )
        .await;

        let reference = Reference::try_from(format!(
            "localhost:{server_port}/test-push-stream-chunked-empty"
        ))
        .expect("failed to parse reference");

        let err = c
            .push_blob_stream_chunked(&reference, Vec::new())
            .await
            .expect_err("expected error when pushing an empty stream");

        assert!(matches!(err, OciDistributionError::PushNoDataError));
    }

    /// Push a minimal OCI image manifest (empty config blob, no layers) to the registry and
    /// return its digest.
    ///
    /// The manifest is pushed under the given `reference`.  The caller is responsible for
    /// authenticating the client for push operations beforehand.
    #[cfg(feature = "test-registry")]
    async fn push_minimal_manifest(
        client: &Client,
        reference: &Reference,
        artifact_type: Option<&str>,
    ) -> String {
        // Empty config blob.
        let config_data = b"{}";
        let config_digest = sha256_digest(config_data);
        client
            .push_blob(reference, config_data.as_slice(), &config_digest)
            .await
            .expect("failed to push config blob");

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(manifest::OCI_IMAGE_MEDIA_TYPE.to_string()),
            artifact_type: artifact_type.map(str::to_string),
            config: OciDescriptor {
                media_type: manifest::IMAGE_CONFIG_MEDIA_TYPE.to_string(),
                digest: config_digest.clone(),
                size: config_data.len() as i64,
                ..Default::default()
            },
            layers: vec![],
            subject: None,
            annotations: None,
        };

        let oci_manifest = OciManifest::Image(manifest);
        client
            .push_manifest(reference, &oci_manifest)
            .await
            .expect("failed to push manifest")
            .digest
    }

    /// `distribution/distribution` does not implement the native OCI referrers API — it returns 404 for
    /// `/v2/<name>/referrers/<digest>`.  These tests verify that `pull_referrers` correctly
    /// falls back to the referrers tag schema in that situation.
    ///
    /// Referrers support is being tracked upstream by this issue: https://github.com/distribution/distribution/issues/3716
    ///
    /// Setup overview:
    ///   1. Push a "target" image manifest to get its digest.
    ///   2. Manually build and push an `OciImageIndex` as the referrers tag
    ///      (`sha256-<target-digest>`), containing descriptor entries for two
    ///      hypothetical referrers with different `artifact_type` values.
    ///   3. Call `pull_referrers` and verify that the fallback is used and the
    ///      returned index contains the expected entries (both unfiltered and filtered).
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_pull_referrers_with_tag_schema_fallback() {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{port}")]),
            ..Default::default()
        });

        let repo = format!("localhost:{port}/referrers-test");

        // --- Step 1: push the target manifest ---
        let target_ref: Reference = format!("{repo}:target").parse().unwrap();
        client
            .auth(
                &target_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Push,
            )
            .await
            .expect("failed to authenticate for push");
        let target_digest = push_minimal_manifest(&client, &target_ref, None).await;

        // --- Step 2: push a referrers tag index ---
        //
        // The tag is the target digest with ':' replaced by '-'.
        // We include two descriptors so we can also test artifact_type filtering:
        //   - one with artifact_type "application/vnd.test.sig"
        //   - one with artifact_type "application/vnd.test.sbom"
        const SIG_ARTIFACT_TYPE: &str = "application/vnd.test.sig";
        const SBOM_ARTIFACT_TYPE: &str = "application/vnd.test.sbom";

        // Push two real minimal manifests to use as referrer entries.
        let sig_ref: Reference = format!("{repo}:sig").parse().unwrap();
        let sig_digest = push_minimal_manifest(&client, &sig_ref, Some(SIG_ARTIFACT_TYPE)).await;

        let sbom_ref: Reference = format!("{repo}:sbom").parse().unwrap();
        let sbom_digest = push_minimal_manifest(&client, &sbom_ref, Some(SBOM_ARTIFACT_TYPE)).await;

        // Pull the manifests back to get the accurate serialised sizes.
        let (sig_raw, _) = client
            .pull_manifest_raw(
                &sig_ref,
                &RegistryAuth::Anonymous,
                MIME_TYPES_DISTRIBUTION_MANIFEST,
            )
            .await
            .expect("failed to pull sig manifest raw");
        let sig_size = sig_raw.len() as i64;

        let (sbom_raw, _) = client
            .pull_manifest_raw(
                &sbom_ref,
                &RegistryAuth::Anonymous,
                MIME_TYPES_DISTRIBUTION_MANIFEST,
            )
            .await
            .expect("failed to pull sbom manifest raw");
        let sbom_size = sbom_raw.len() as i64;

        let referrers_index = OciImageIndex {
            schema_version: 2,
            media_type: Some(manifest::OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
            artifact_type: None,
            annotations: None,
            manifests: vec![
                ImageIndexEntry {
                    media_type: manifest::OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: sig_digest,
                    size: sig_size,
                    artifact_type: Some(SIG_ARTIFACT_TYPE.to_string()),
                    platform: None,
                    annotations: None,
                },
                ImageIndexEntry {
                    media_type: manifest::OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: sbom_digest,
                    size: sbom_size,
                    artifact_type: Some(SBOM_ARTIFACT_TYPE.to_string()),
                    platform: None,
                    annotations: None,
                },
            ],
        };

        let fallback_tag = target_digest.replace(':', "-");
        let tag_ref: Reference = format!("{repo}:{fallback_tag}").parse().unwrap();
        client
            .push_manifest(&tag_ref, &OciManifest::ImageIndex(referrers_index))
            .await
            .expect("failed to push referrers tag index");

        // --- Step 3: pull_referrers — no filter, expect both entries ---
        let digest_ref = Reference::with_digest(
            format!("localhost:{port}"),
            "referrers-test".to_string(),
            target_digest.clone(),
        );
        client
            .auth(
                &digest_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("failed to authenticate for pull");

        let index = client
            .pull_referrers(&digest_ref, None)
            .await
            .expect("pull_referrers failed");
        assert_eq!(
            index.manifests.len(),
            2,
            "expected 2 referrers (unfiltered), got {:?}",
            index.manifests
        );

        // --- Step 4: pull_referrers — filtered by SIG_ARTIFACT_TYPE ---
        let index_filtered = client
            .pull_referrers(&digest_ref, Some(SIG_ARTIFACT_TYPE))
            .await
            .expect("pull_referrers with artifact_type filter failed");
        assert_eq!(
            index_filtered.manifests.len(),
            1,
            "expected 1 referrer after filtering by {SIG_ARTIFACT_TYPE}, got {:?}",
            index_filtered.manifests
        );
        assert_eq!(
            index_filtered.manifests[0].artifact_type.as_deref(),
            Some(SIG_ARTIFACT_TYPE),
        );
    }

    /// Verify that `pull_referrers` returns an empty index when neither the native referrers
    /// API nor the referrers tag schema returns anything — i.e. the target image exists but
    /// has no referrers at all.
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_pull_referrers_no_tag_schema() {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{port}")]),
            ..Default::default()
        });

        let repo = format!("localhost:{port}/referrers-none-test");

        // Push a target manifest — but do NOT push any referrers tag.
        let target_ref: Reference = format!("{repo}:target").parse().unwrap();
        client
            .auth(
                &target_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Push,
            )
            .await
            .expect("failed to authenticate for push");
        let target_digest = push_minimal_manifest(&client, &target_ref, None).await;

        let digest_ref = Reference::with_digest(
            format!("localhost:{port}"),
            "referrers-none-test".to_string(),
            target_digest,
        );
        client
            .auth(
                &digest_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("failed to authenticate for pull");

        let index = client
            .pull_referrers(&digest_ref, None)
            .await
            .expect("pull_referrers should succeed (returning empty index)");
        assert!(
            index.manifests.is_empty(),
            "expected empty referrers index, got {:?}",
            index.manifests
        );
    }
}
