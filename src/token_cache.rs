//! Token cache for OCI registry authentication

use crate::client::BearerChallenge;
use crate::errors::OciDistributionError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use oci_spec::distribution::Reference;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::{Mutex, OnceCell, OwnedMutexGuard, RwLock};
use tracing::{debug, warn};
// On native targets, `web_time` is the same as `std::time`. On
// `wasm32-unknown-unknown`, `std::time::SystemTime::now()` panics, but
// `web_time` gives a clock that works.
use web_time::{SystemTime, UNIX_EPOCH};

/// A token granted during the OAuth2-like workflow for OCI registries.
#[derive(Deserialize, Clone)]
#[serde(untagged)]
#[serde(rename_all = "snake_case")]
pub enum RegistryToken {
    /// Token value
    Token {
        /// The string value of the token
        token: String,
    },
    /// AccessToken value
    AccessToken {
        /// The string value of the access_token
        access_token: String,
    },
}

impl fmt::Debug for RegistryToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = String::from("<redacted>");
        match self {
            RegistryToken::Token { .. } => {
                f.debug_struct("Token").field("token", &redacted).finish()
            }
            RegistryToken::AccessToken { .. } => f
                .debug_struct("AccessToken")
                .field("access_token", &redacted)
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
/// Type of registry auth token
pub enum RegistryTokenType {
    /// Bearer auth token type
    Bearer(RegistryToken),
    /// Basic auth token type
    Basic(String, String),
}

impl RegistryToken {
    /// Returns the bearer token in a form suitable to use for an Authorization header
    pub fn bearer_token(&self) -> String {
        format!("Bearer {}", self.token())
    }

    /// Returns the token value
    pub fn token(&self) -> &str {
        match self {
            RegistryToken::Token { token } => token,
            RegistryToken::AccessToken { access_token } => access_token,
        }
    }
}

/// Desired operation for registry authentication
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegistryOperation {
    /// Authenticate for push operations
    Push,
    /// Authenticate for pull operations
    Pull,
}

#[derive(Debug, Deserialize)]
struct BearerTokenClaims {
    exp: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TokenCacheKey {
    registry: String,
    repository: String,
    namespace: Option<String>,
    operation: RegistryOperation,
}

impl TokenCacheKey {
    fn new(reference: &Reference, op: RegistryOperation) -> Self {
        TokenCacheKey {
            registry: reference.resolve_registry().to_string(),
            repository: reference.repository().to_string(),
            namespace: reference.namespace().map(str::to_owned),
            operation: op,
        }
    }
}

pub(crate) struct TokenCacheValue {
    pub(crate) token: RegistryTokenType,
    expiration: u64,
    pub(crate) challenge: Option<BearerChallenge>,
    // Reactive grants start without cross-method upload evidence. A shared
    // flight can be accepted first by a manifest, then by an upload.
    upload_compatible: AtomicBool,
    withdrawn: AtomicBool,
}

impl TokenCacheValue {
    pub(crate) fn new(token: RegistryTokenType, default_secs: usize) -> Self {
        let expiration = match &token {
            RegistryTokenType::Basic(..) => u64::MAX,
            RegistryTokenType::Bearer(t) => {
                bearer_token_cache_expiration(t.token(), default_secs, now_epoch_secs())
                    .unwrap_or(0)
            }
        };
        Self {
            token,
            expiration,
            challenge: None,
            upload_compatible: AtomicBool::new(false),
            withdrawn: AtomicBool::new(false),
        }
    }

    // The registry is authoritative. Lifetime hints may only shorten the
    // cache lifetime, and a bad hint must not prevent the initial replay.
    pub(crate) fn grant(
        response: &[u8],
        default_secs: usize,
        started: u64,
        challenge: BearerChallenge,
    ) -> crate::errors::Result<Self> {
        #[derive(Deserialize)]
        struct Response {
            #[serde(flatten)]
            token: RegistryToken,
            expires_in: Option<serde_json::Value>,
            issued_at: Option<serde_json::Value>,
        }
        let response: Response = serde_json::from_slice(response).map_err(|e| {
            OciDistributionError::RegistryTokenDecodeError(format!(
                "invalid token at line {} column {}",
                e.line(),
                e.column()
            ))
        })?;
        let token = response.token;
        let expiration =
            bearer_token_cache_expiration(token.token(), default_secs, started).unwrap_or(0);
        let mut value = Self {
            token: RegistryTokenType::Bearer(token),
            expiration,
            challenge: Some(challenge),
            upload_compatible: AtomicBool::new(false),
            withdrawn: AtomicBool::new(false),
        };
        if response.expires_in.is_some() || response.issued_at.is_some() {
            let hints = response
                .expires_in
                .map(serde_json::from_value::<u64>)
                .transpose()
                .and_then(|ttl| {
                    Ok((
                        ttl.unwrap_or(default_secs as u64),
                        response
                            .issued_at
                            .map(serde_json::from_value::<jiff::Timestamp>)
                            .transpose()?,
                    ))
                });
            value.expiration = match hints {
                Ok((ttl, time)) => {
                    let issued = time.map_or(started, |t| t.as_second().max(0) as u64);
                    value
                        .expiration
                        .min(issued.min(started).saturating_add(ttl))
                }
                Err(_) => 0,
            };
        }
        Ok(value)
    }

    pub(crate) fn allow_upload(&self) {
        self.upload_compatible.store(true, Ordering::Relaxed);
    }

    pub(crate) fn upload_compatible(&self) -> bool {
        self.upload_compatible.load(Ordering::Relaxed)
    }

    pub(crate) fn reusable_bearer(&self) -> bool {
        self.live() && !self.withdrawn.load(Ordering::Relaxed)
    }

    pub(crate) fn live(&self) -> bool {
        now_epoch_secs() < self.expiration
    }
}

pub(crate) enum GrantSource<T> {
    Cached(Arc<TokenCacheValue>),
    Pending(T),
}

pub(crate) struct GrantFlight {
    generation: u64,
    pub(crate) result: OnceCell<Result<Arc<TokenCacheValue>, Arc<OciDistributionError>>>,
    // Direct replays share their flight. Other push paths must wait for the
    // first accepted replay or for all owners of the flight to go away.
    push: std::sync::Mutex<Option<OwnedMutexGuard<()>>>,
}

impl GrantFlight {
    pub(crate) fn release_push(&self) {
        self.push.lock().unwrap().take();
    }
}

#[derive(Default)]
struct Slot {
    // A public ping can suppress discovery, never a resource challenge.
    discovery: Arc<tokio::sync::Mutex<Option<u64>>>,
    cached: Option<Arc<TokenCacheValue>>,
    generation: u64,
    // Only active requests own a flight. Cancellation or refusal never
    // leaves a failed future or a credential in the cache.
    flights: Vec<(BearerChallenge, Weak<GrantFlight>)>,
    // One owner per matching push challenge until validated acceptance.
    push_refreshes: Vec<(BearerChallenge, Weak<Mutex<()>>)>,
}

impl Slot {
    fn replace(&mut self, value: Option<Arc<TokenCacheValue>>) {
        self.generation = self.generation.wrapping_add(1);
        self.push_refreshes.clear();
        // A private Bearer may outlive a conflicting slot, but an explicitly
        // cleared Bearer must refresh even if its lifetime hint is still live.
        if value.is_none() {
            if let Some(old) = &self.cached {
                old.withdrawn.store(true, Ordering::Relaxed);
            }
        }
        self.cached = value;
    }

    fn try_push_lock(
        &mut self,
        challenge: &BearerChallenge,
    ) -> Result<OwnedMutexGuard<()>, Arc<Mutex<()>>> {
        self.push_refreshes
            .retain(|(_, lock)| lock.strong_count() > 0);
        if let Some(lock) = self
            .push_refreshes
            .iter()
            .find(|(key, _)| key == challenge)
            .and_then(|(_, lock)| lock.upgrade())
        {
            return lock.clone().try_lock_owned().map_err(|_| lock);
        }
        let lock = Arc::new(Mutex::new(()));
        self.push_refreshes
            .push((challenge.clone(), Arc::downgrade(&lock)));
        Ok(lock.try_lock_owned().expect("new push lock"))
    }

    fn current(&self) -> Option<&Arc<TokenCacheValue>> {
        self.cached.as_ref().filter(|v| v.live())
    }
}

#[derive(Clone)]
/// A cache to hold authentication tokens
pub struct TokenCache {
    tokens: Arc<RwLock<BTreeMap<TokenCacheKey, Slot>>>,
    /// Default token expiration in seconds, to use when claim doesn't specify a value
    pub default_expiration_secs: usize,
}

impl TokenCache {
    pub(crate) fn new(default_expiration_secs: usize) -> Self {
        TokenCache {
            tokens: Arc::new(RwLock::new(BTreeMap::new())),
            default_expiration_secs,
        }
    }

    pub(crate) async fn discovery(
        &self,
        image: &Reference,
        op: RegistryOperation,
    ) -> Arc<tokio::sync::Mutex<Option<u64>>> {
        self.tokens
            .write()
            .await
            .entry(TokenCacheKey::new(image, op))
            .or_default()
            .discovery
            .clone()
    }

    /// Insert a token corresponding to reference and operation keys
    pub async fn insert(
        &self,
        reference: &Reference,
        op: RegistryOperation,
        token: RegistryTokenType,
    ) {
        self.store(
            reference,
            op,
            TokenCacheValue::new(token, self.default_expiration_secs),
        )
        .await;
    }

    pub(crate) async fn store(
        &self,
        reference: &Reference,
        op: RegistryOperation,
        value: TokenCacheValue,
    ) -> (Arc<TokenCacheValue>, u64) {
        // A caller-provided push grant applies to the whole repository.
        if op == RegistryOperation::Push {
            value.allow_upload();
        }
        self.store_discovered(reference, op, value).await
    }

    // Discovery alone does not establish compatibility with an ongoing upload.
    pub(crate) async fn store_discovered(
        &self,
        reference: &Reference,
        op: RegistryOperation,
        value: TokenCacheValue,
    ) -> (Arc<TokenCacheValue>, u64) {
        let value = Arc::new(value);
        let mut tokens = self.tokens.write().await;
        let key = TokenCacheKey::new(reference, op);
        // Grant lifetime is independent of public discovery and the
        // in-progress exchanges coordinated by this slot.
        let slot = tokens.entry(key).or_default();
        slot.replace(value.live().then(|| value.clone()));
        (value, slot.generation)
    }

    pub(crate) async fn snapshot(
        &self,
        reference: &Reference,
        op: RegistryOperation,
    ) -> Option<Arc<TokenCacheValue>> {
        self.snapshot_with_generation(reference, op).await.0
    }

    pub(crate) async fn snapshot_with_generation(
        &self,
        reference: &Reference,
        op: RegistryOperation,
    ) -> (Option<Arc<TokenCacheValue>>, u64) {
        self.tokens
            .read()
            .await
            .get(&TokenCacheKey::new(reference, op))
            .map(|slot| (slot.current().cloned(), slot.generation))
            .unwrap_or_default()
    }

    // Return the snapshot that detected a changed generation. A waiter
    // can immediately use a matching live grant without looking it up twice.
    pub(crate) async fn lock_push_refresh(
        &self,
        reference: &Reference,
        generation: u64,
        challenge: &BearerChallenge,
    ) -> Result<OwnedMutexGuard<()>, (Option<Arc<TokenCacheValue>>, u64)> {
        let key = TokenCacheKey::new(reference, RegistryOperation::Push);
        let mut tokens = self.tokens.write().await;
        let slot = tokens.entry(key).or_default();
        if slot.generation != generation {
            return Err((slot.current().cloned(), slot.generation));
        }
        let lock = match slot.try_push_lock(challenge) {
            Ok(guard) => return Ok(guard),
            Err(lock) => lock,
        };
        drop(tokens);
        let guard = lock.lock_owned().await;
        let snapshot = self
            .snapshot_with_generation(reference, RegistryOperation::Push)
            .await;
        if snapshot.1 == generation {
            Ok(guard)
        } else {
            Err(snapshot)
        }
    }

    pub(crate) async fn accept_upload(
        &self,
        reference: &Reference,
        generation: u64,
        value: Arc<TokenCacheValue>,
    ) {
        let mut tokens = self.tokens.write().await;
        if !value.live() {
            return;
        }
        let key = TokenCacheKey::new(reference, RegistryOperation::Push);
        let slot = tokens.entry(key).or_default();
        // Even an empty slot can have seen a replacement and revocation
        // while the upload was in progress.
        if slot.generation == generation && slot.current().is_none() {
            slot.replace(Some(value));
        }
    }

    #[cfg(test)]
    pub(crate) async fn get(
        &self,
        reference: &Reference,
        op: RegistryOperation,
    ) -> Option<RegistryTokenType> {
        self.snapshot(reference, op).await.map(|v| v.token.clone())
    }

    pub(crate) async fn grant_flight(
        &self,
        reference: &Reference,
        op: RegistryOperation,
        rejected: Option<(&Arc<TokenCacheValue>, u64)>,
        challenge: &BearerChallenge,
    ) -> GrantSource<Arc<GrantFlight>> {
        let mut waited = None;
        loop {
            let mut tokens = self.tokens.write().await;
            let slot = tokens.entry(TokenCacheKey::new(reference, op)).or_default();
            if let Some(current) = slot.current() {
                // A validated continuation can reinstall the exact same Arc.
                if rejected.is_some_and(|(old, generation)| {
                    generation == slot.generation && Arc::ptr_eq(current, old)
                }) {
                    slot.replace(None);
                } else if current.challenge.as_ref() == Some(challenge) {
                    // An earlier 401 arrived after another reader already refreshed.
                    return GrantSource::Cached(current.clone());
                }
            }
            let now = now_epoch_secs();
            slot.flights.retain(|(_, weak)| {
                let Some(flight) = weak.upgrade() else {
                    return false;
                };
                if matches!(flight.result.get(), Some(Ok(value)) if now >= value.expiration) {
                    if op == RegistryOperation::Push {
                        flight.release_push();
                    }
                    return false;
                }
                true
            });
            if let Some(flight) = slot
                .flights
                .iter()
                .find(|(key, _)| key == challenge)
                .and_then(|(_, weak)| weak.upgrade())
            {
                return GrantSource::Pending(flight);
            }
            // Direct replays may join each other above. Only a new push flight
            // competes with discovery and bodies for the empty generation.
            let push = if op == RegistryOperation::Push && slot.current().is_none() {
                Some(match waited.take() {
                    Some((generation, guard)) if generation == slot.generation => guard,
                    _ => match slot.try_push_lock(challenge) {
                        Ok(guard) => guard,
                        Err(lock) => {
                            let generation = slot.generation;
                            drop(tokens);
                            waited = Some((generation, lock.lock_owned().await));
                            continue;
                        }
                    },
                })
            } else {
                None
            };
            let flight = Arc::new(GrantFlight {
                generation: slot.generation,
                result: OnceCell::new(),
                push: std::sync::Mutex::new(push),
            });
            slot.flights
                .push((challenge.clone(), Arc::downgrade(&flight)));
            return GrantSource::Pending(flight);
        }
    }

    pub(crate) async fn accept_grant(
        &self,
        reference: &Reference,
        op: RegistryOperation,
        flight: &Arc<GrantFlight>,
        value: Arc<TokenCacheValue>,
    ) {
        let mut tokens = self.tokens.write().await;
        // Waiters recheck the slot under this same cache lock.
        if op == RegistryOperation::Push {
            flight.release_push();
        }
        // A nonlive replay leaves the generation available to a waiter
        // that successfully refreshes it. Check expiry under the lock.
        if !value.live() {
            return;
        }
        let key = TokenCacheKey::new(reference, op);
        let Some(slot) = tokens.get_mut(&key) else {
            return;
        };
        // Only the first successful replay may publish this generation.
        // A delayed response cannot put a subsequently revoked token back.
        if let Some(i) = slot
            .flights
            .iter()
            .position(|(_, weak)| weak.ptr_eq(&Arc::downgrade(flight)))
        {
            slot.flights.swap_remove(i);
            if slot.generation == flight.generation && slot.current().is_none() {
                slot.replace(Some(value));
            }
        }
    }
}

/// The longest time we keep a bearer token in the cache, even when its claimed
/// expiration is further in the future.
const MAX_TOKEN_CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// Picks a cache eviction time for a bearer token.
///
/// This function reads the unverified `exp` claim from the token payload. It
/// does not check the token signature, and it must not be used to decide
/// whether the token is valid. The registry that issued the token is the
/// only party that can make that decision; this cache only avoids
/// requesting a new token before the old one expires.
///
/// A bearer token can be a JWT (a signed token with three base64 parts) or
/// an opaque string, as GHCR issues. This function returns `None` only when
/// the token looks like a JWT but its payload is not valid base64 or valid
/// JSON, because we then cannot tell how long the token lasts.
fn bearer_token_cache_expiration(
    token_str: &str,
    default_expiration_secs: usize,
    started: u64,
) -> Option<u64> {
    let mut parts = token_str.split('.');
    let (Some(_header), Some(payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        // The token is not a JWT (e.g., an opaque token issued by registries
        // like GHCR). Use the default expiration as a best-effort assumption,
        // mirroring the behaviour for JWT tokens that carry no `exp` claim.
        debug!(
            "Bearer token is not a JWT, assuming a {} seconds validity",
            default_expiration_secs
        );
        return Some(default_expiration(started, default_expiration_secs));
    };

    // Registry tokens are opaque credentials. We only inspect the untrusted payload
    // to choose a cache eviction time; signature verification is neither required nor
    // useful here because the registry that issued the token also controls its lifetime.
    let payload = match URL_SAFE_NO_PAD.decode(payload) {
        Ok(payload) => payload,
        Err(_) => {
            warn!("Invalid bearer token payload encoding");
            return None;
        }
    };
    let claims: BearerTokenClaims = match serde_json::from_slice(&payload) {
        Ok(claims) => claims,
        Err(_) => {
            warn!("Invalid bearer token payload");
            return None;
        }
    };

    let exp = match claims.exp {
        Some(exp) => exp,
        None => {
            // The token doesn't have a claim that states a value for the expiration.
            // The registry auth specification defaults such tokens to 60 seconds:
            // https://distribution.github.io/distribution/spec/auth/token/
            debug!(
                "Cannot extract expiration from token's claims, assuming a {} seconds validity",
                default_expiration_secs
            );
            default_expiration(started, default_expiration_secs)
        }
    };

    // Cap the cache TTL so that a token with a far-future or malicious `exp`
    // claim cannot pin a stale token in the cache indefinitely. The registry
    // still rejects an expired or revoked token on the next real request.
    let max_exp = started.saturating_add(MAX_TOKEN_CACHE_TTL_SECS);
    Some(exp.min(max_exp))
}

fn default_expiration(started: u64, default_expiration_secs: usize) -> u64 {
    started.saturating_add((default_expiration_secs as u64).min(MAX_TOKEN_CACHE_TTL_SECS))
}

pub(crate) fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci_spec::distribution::Reference;
    use rstest::rstest;
    use serde::Serialize;

    // An opaque token as issued by registries like GHCR — not a JWT.
    const OPAQUE_TOKEN: &str = "ghs_exampleOpaqueTokenFromGHCR1234567890";

    #[derive(Serialize)]
    struct ClaimsWithExp {
        exp: u64,
    }

    #[derive(Serialize)]
    struct ClaimsWithoutExp {
        sub: &'static str,
    }

    fn make_jwt_with_exp(exp: u64) -> String {
        make_jwt(&ClaimsWithExp { exp })
    }

    fn make_jwt_without_exp() -> String {
        make_jwt(&ClaimsWithoutExp { sub: "test" })
    }

    fn make_jwt(claims: &impl Serialize) -> String {
        let payload = serde_json::to_vec(claims).expect("failed to serialize JWT claims");
        format!("e30.{}.signature", URL_SAFE_NO_PAD.encode(payload))
    }

    fn now_secs() -> u64 {
        now_epoch_secs()
    }

    #[test]
    fn cache_clock_drives_default_expiration() {
        let before = now_epoch_secs();
        let expiration = default_expiration(now_secs(), 60);
        let after = now_epoch_secs();

        assert!(expiration >= before + 60);
        assert!(expiration <= after + 60);
    }

    #[test]
    fn jwt_with_near_exp_uses_claims_expiration() {
        let exp = now_secs() + 3600;
        let token = make_jwt_with_exp(exp);
        let cached_exp = bearer_token_cache_expiration(&token, 60, now_secs())
            .expect("should return Some for valid JWT with exp");
        assert_eq!(cached_exp, exp);
    }

    #[test]
    fn jwt_with_far_future_exp_is_capped() {
        // A claimed expiration far in the future (year 2286) must not pin the
        // cached token for that long. We cap the cache TTL instead.
        let token = make_jwt_with_exp(9999999999);
        let before = now_secs();
        let cached_exp = bearer_token_cache_expiration(&token, 60, now_secs())
            .expect("should return Some for valid JWT with exp");
        let after = now_secs();
        assert!(cached_exp < 9999999999);
        assert!(cached_exp >= before + MAX_TOKEN_CACHE_TTL_SECS);
        assert!(cached_exp <= after + MAX_TOKEN_CACHE_TTL_SECS);
    }

    /// Tokens whose `exp` claim cannot be read fall back to the default
    /// expiration: a JWT with no `exp` claim, an opaque token (as GHCR
    /// issues), and a JWE-style token (5 dot-separated parts, which is not a
    /// JWT we can read a claim from).
    #[rstest]
    #[case::jwt_without_exp(make_jwt_without_exp())]
    #[case::opaque_token(OPAQUE_TOKEN.to_string())]
    #[case::five_part_jwe("a.b.c.d.e".to_string())]
    fn token_without_readable_exp_uses_default_expiration(#[case] token: String) {
        let before = now_secs();
        let exp = bearer_token_cache_expiration(&token, 60, now_secs())
            .expect("should return Some with default expiration");
        let after = now_secs();
        assert!(exp >= before + 60);
        assert!(exp <= after + 60);
    }

    /// A token that looks like a JWT (three dot-separated parts) but whose
    /// payload cannot be read as a bearer token's claims returns `None`, so
    /// the caller does not cache it.
    #[rstest]
    #[case::invalid_base64("not-valid-base64!!!".to_string())]
    #[case::empty_segment("".to_string())]
    // `URL_SAFE_NO_PAD` rejects a payload that carries `=` padding.
    #[case::padded_base64("eyJzdWIiOiJ0ZXN0In0=".to_string())]
    #[case::not_json(URL_SAFE_NO_PAD.encode(b"not json"))]
    #[case::exp_as_string(URL_SAFE_NO_PAD.encode(br#"{"exp":"9999999999"}"#))]
    #[case::exp_negative(URL_SAFE_NO_PAD.encode(br#"{"exp":-1}"#))]
    #[case::exp_float(URL_SAFE_NO_PAD.encode(br#"{"exp":1.5}"#))]
    fn malformed_jwt_payload_returns_none(#[case] payload: String) {
        let token = format!("e30.{payload}.signature");
        assert!(bearer_token_cache_expiration(&token, 60, now_secs()).is_none());
    }

    #[tokio::test]
    async fn upload_refresh_waits_only_for_the_same_scope_challenge_and_generation() {
        let cache = TokenCache::new(60);
        let image: Reference = "registry.example/cache:latest".parse().unwrap();
        let other: Reference = "registry.example/other:latest".parse().unwrap();
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: None,
        };
        let other_service = BearerChallenge {
            service: Some("other".into()),
            ..challenge.clone()
        };
        let Ok(first) = cache.lock_push_refresh(&image, 0, &challenge).await else {
            panic!("expected a new push lock");
        };
        let mut waiter = std::pin::pin!(cache.lock_push_refresh(&image, 0, &challenge));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        for (reference, key) in [(&other, &challenge), (&image, &other_service)] {
            let mut independent = std::pin::pin!(cache.lock_push_refresh(reference, 0, key));
            assert!(matches!(
                futures_util::poll!(&mut independent),
                std::task::Poll::Ready(Ok(_))
            ));
        }
        let newer =
            TokenCacheValue::grant(br#"{"token":"newer"}"#, 60, now_secs(), challenge.clone())
                .unwrap();
        let op = RegistryOperation::Push;
        let (accepted, _) = cache.store(&image, op, newer).await;
        drop(first);
        let (observed, generation) = waiter.await.unwrap_err();
        assert_eq!(generation, 1);
        assert!(Arc::ptr_eq(&accepted, &observed.unwrap()));
        assert!(Arc::ptr_eq(
            &accepted,
            &cache.snapshot(&image, op).await.unwrap()
        ));
    }

    #[tokio::test]
    async fn upload_refresh_can_use_the_first_accepted_direct_replay() {
        let cache = TokenCache::new(60);
        let image: Reference = "registry.example/cache:latest".parse().unwrap();
        let op = RegistryOperation::Push;
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: None,
        };
        let acquire = || cache.grant_flight(&image, op, None, &challenge);
        let (GrantSource::Pending(first), GrantSource::Pending(second)) =
            (acquire().await, acquire().await)
        else {
            panic!("expected a shared flight");
        };
        assert!(Arc::ptr_eq(&first, &second));
        let mut waiter = std::pin::pin!(cache.lock_push_refresh(&image, 0, &challenge));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        let value = Arc::new(
            TokenCacheValue::grant(br#"{"token":"fresh"}"#, 60, now_secs(), challenge.clone())
                .unwrap(),
        );
        cache.accept_grant(&image, op, &first, value.clone()).await;
        let (observed, generation) = waiter.await.unwrap_err();
        assert_eq!(generation, 1);
        assert!(Arc::ptr_eq(&value, &observed.unwrap()));
        assert!(matches!(acquire().await, GrantSource::Cached(hit) if Arc::ptr_eq(&hit, &value)));
        cache.accept_grant(&image, op, &second, value).await;
        assert_eq!(cache.snapshot_with_generation(&image, op).await.1, 1);
    }

    #[tokio::test]
    async fn rejection_only_invalidates_the_observed_generation() {
        let cache = TokenCache::new(60);
        let image: Reference = "registry.example/cache:latest".parse().unwrap();
        let op = RegistryOperation::Push;
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: None,
        };
        let basic =
            || TokenCacheValue::new(RegistryTokenType::Basic("user".into(), "pass".into()), 60);
        for same_allocation in [true, false] {
            let (old, generation) = cache.store(&image, op, basic()).await;
            let reject = || cache.grant_flight(&image, op, Some((&old, generation)), &challenge);
            drop(reject().await);
            let (empty, cleared) = cache.snapshot_with_generation(&image, op).await;
            assert!(empty.is_none());
            assert_eq!(cleared, generation + 1);

            let restored = if same_allocation {
                old.clone()
            } else {
                Arc::new(basic())
            };
            cache.accept_upload(&image, cleared, restored.clone()).await;
            let GrantSource::Pending(late) = reject().await else {
                panic!("Basic cannot satisfy a Bearer challenge");
            };
            let bearer = TokenCacheValue::grant(
                br#"{"token":"accepted"}"#,
                60,
                now_secs(),
                challenge.clone(),
            )
            .unwrap();
            cache
                .accept_grant(&image, op, &late, Arc::new(bearer))
                .await;
            let (current, after) = cache.snapshot_with_generation(&image, op).await;
            assert_eq!(after, cleared + 1);
            assert!(Arc::ptr_eq(&current.unwrap(), &restored));
        }
    }

    #[tokio::test]
    async fn newer_same_value_bearer_is_reused_after_a_generation_change() {
        let cache = TokenCache::new(60);
        let image: Reference = "registry.example/cache:latest".parse().unwrap();
        let op = RegistryOperation::Push;
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: None,
        };
        let grant = || {
            TokenCacheValue::grant(br#"{"token":"same"}"#, 60, now_secs(), challenge.clone())
                .unwrap()
        };
        let (old, generation) = cache.store(&image, op, grant()).await;
        let reject = || cache.grant_flight(&image, op, Some((&old, generation)), &challenge);
        let GrantSource::Pending(first) = reject().await else {
            panic!("expected a refresh");
        };
        assert!(!old.reusable_bearer());
        let newer = Arc::new(grant());
        cache.accept_grant(&image, op, &first, newer.clone()).await;
        assert!(
            matches!(reject().await, GrantSource::Cached(value) if Arc::ptr_eq(&value, &newer))
        );
        assert!(newer.reusable_bearer());
        assert_eq!(
            cache.snapshot_with_generation(&image, op).await.1,
            generation + 2
        );
    }

    #[tokio::test]
    async fn upload_acceptance_requires_a_live_grant_and_the_observed_generation() {
        let cache = TokenCache::new(60);
        let image: Reference = "registry.example/cache:latest".parse().unwrap();
        let op = RegistryOperation::Push;
        let challenge = BearerChallenge {
            realm: "https://registry.example/token".into(),
            service: None,
        };
        let grant = |ttl| {
            TokenCacheValue::grant(
                br#"{"token":"fixture"}"#,
                ttl,
                now_secs(),
                challenge.clone(),
            )
            .unwrap()
        };
        let (_, generation) = cache.snapshot_with_generation(&image, op).await;
        cache
            .accept_upload(&image, generation, Arc::new(grant(0)))
            .await;
        assert!(cache.snapshot(&image, op).await.is_none());

        let GrantSource::Pending(flight) = cache.grant_flight(&image, op, None, &challenge).await
        else {
            panic!("expected a new flight");
        };
        cache.store(&image, op, grant(0)).await;
        cache
            .accept_grant(&image, op, &flight, Arc::new(grant(60)))
            .await;
        assert!(cache.snapshot(&image, op).await.is_none());

        let (current, observed) = cache.store(&image, op, grant(60)).await;
        cache
            .grant_flight(&image, op, Some((&current, observed)), &challenge)
            .await;
        cache
            .accept_upload(&image, generation, Arc::new(grant(60)))
            .await;
        assert!(cache.snapshot(&image, op).await.is_none());
    }

    #[tokio::test]
    async fn opaque_token_is_cached() {
        let cache = TokenCache::new(60);
        let reference: Reference = "ghcr.io/kubewarden/policies/pod-privileged:v1.0.10"
            .parse()
            .unwrap();
        let token = RegistryTokenType::Bearer(RegistryToken::Token {
            token: OPAQUE_TOKEN.to_string(),
        });

        cache
            .insert(&reference, RegistryOperation::Pull, token)
            .await;

        assert!(
            cache
                .get(&reference, RegistryOperation::Pull)
                .await
                .is_some(),
            "opaque bearer token should be cached"
        );
    }
}
