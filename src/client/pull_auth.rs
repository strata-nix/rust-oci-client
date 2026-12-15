//! Validate challenges before sending a registry credential or contacting a token service.
use std::net::{IpAddr, Ipv4Addr};

use http::header::WWW_AUTHENTICATE;
use http_auth::parser::ChallengeParser;
use url::{Host, Url};

use super::BearerChallenge;
use crate::transport::{EffectiveUrl, Response};

pub(super) enum Challenge {
    Basic,
    Bearer(BearerChallenge),
}

// Both explicit discovery and request-driven reads must validate the
// effective resource and token destination before exchanging credentials.
pub(super) fn challenge<'a>(
    requested: &'a Url,
    response: &Response,
) -> impl std::future::Future<Output = crate::errors::Result<Option<Challenge>>> + 'a {
    let status = response.status().as_u16();
    let parsed = parse_challenge(requested, response);
    async move {
        if let Some(Challenge::Bearer(challenge)) = &parsed {
            if !allowed_realm(requested, &challenge.realm).await {
                return Err(crate::errors::OciDistributionError::AuthenticationFailure {
                    status,
                    reason: "untrusted registry token realm".into(),
                });
            }
        }
        Ok(parsed)
    }
}

pub(super) fn original_resource(requested: &Url, response: &Response) -> bool {
    // The transport follows redirects. Require evidence of the final origin
    // and resource before allowing a response to solicit credentials.
    let Some(EffectiveUrl(uri)) = response.extensions().get() else {
        return false;
    };
    let Ok(effective) = Url::parse(&uri.to_string()) else {
        return false;
    };
    effective.origin() == requested.origin()
        && effective.path() == requested.path()
        && effective
            .query_pairs()
            .filter(|(k, _)| k == "ns")
            .eq(requested.query_pairs().filter(|(k, _)| k == "ns"))
        && effective.username().is_empty()
        && effective.password().is_none()
}

fn parse_challenge(requested: &Url, response: &Response) -> Option<Challenge> {
    if !original_resource(requested, response) {
        return None;
    }
    let mut basic = None;
    for header in response.headers().get_all(WWW_AUTHENTICATE) {
        for parsed in ChallengeParser::new(header.to_str().ok()?) {
            let parsed = parsed.ok()?;
            if parsed.scheme.eq_ignore_ascii_case("Bearer") {
                return BearerChallenge::try_from(&parsed)
                    .ok()
                    .map(Challenge::Bearer);
            }
            if parsed.scheme.eq_ignore_ascii_case("Basic") {
                basic = Some(Challenge::Basic);
            }
        }
    }
    basic
}

// Mirror the default ORAS Go realm exclusions, including IPv4 addresses
// embedded in mapped IPv6, NAT64 and 6to4 addresses.
fn blocked(addr: IpAddr) -> bool {
    let v4 = match addr {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => {
            let b = v6.octets();
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4
            } else if b[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
                Ipv4Addr::new(b[12], b[13], b[14], b[15])
            } else if b[..2] == [0x20, 0x02] {
                Ipv4Addr::new(b[2], b[3], b[4], b[5])
            } else {
                return v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unicast_link_local()
                    || b[..2] == [0xff, 2]
                    || matches!(
                        v6.segments(),
                        [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254 | 0x23]
                            | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254]
                    );
            }
        }
    };
    v4.is_loopback()
        || v4.is_link_local()
        || v4.octets()[0] == 0
        || v4.octets()[..3] == [224, 0, 0]
        || matches!(v4.octets(), [100, 100, 100, 200] | [168, 63, 129, 16])
}

async fn allowed_realm(registry: &Url, realm: &str) -> bool {
    let Ok(url) = Url::parse(realm) else {
        return false;
    };
    if !matches!(url.scheme(), "https" | "http")
        || (registry.scheme() == "https" && url.scheme() != "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url
            .query_pairs()
            .any(|(k, _)| k.eq_ignore_ascii_case("scope") || k.eq_ignore_ascii_case("service"))
    {
        return false;
    }
    if url.host() == registry.host() {
        return true;
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => !blocked(ip.into()),
        Some(Host::Ipv6(ip)) => !blocked(ip.into()),
        #[cfg(not(target_arch = "wasm32"))]
        Some(Host::Domain(host)) => {
            // Check all answers before sending credentials. As with ORAS,
            // this cannot pin a subsequent DNS lookup by the HTTP transport.
            // A proxy or custom transport may resolve a name that the local
            // resolver cannot. As in ORAS, reject known blocked addresses.
            if tokio::runtime::Handle::try_current().is_err() {
                return true;
            }
            match tokio::net::lookup_host((host, 0)).await {
                Ok(mut addrs) => addrs.all(|addr| !blocked(addr.ip())),
                Err(_) => true,
            }
        }
        _ => false,
    }
}

// A waiter owns its refresh diagnostics. Keep other exchange failures opaque
// to callers that retry ordinary resource transport errors.
pub(super) fn refresh_error(
    error: crate::errors::OciDistributionError,
) -> crate::errors::OciDistributionError {
    use crate::errors::OciDistributionError::*;
    match error {
        AuthenticationFailure { .. } | RegistryTokenDecodeError(_) => error,
        _ => TransportError(Box::new(std::sync::Arc::new(error))),
    }
}

// The exchange result is shared, but each operation returns an owned error.
pub(super) fn exchange_error(
    error: &std::sync::Arc<crate::errors::OciDistributionError>,
) -> crate::errors::OciDistributionError {
    use crate::errors::OciDistributionError::*;
    match error.as_ref() {
        AuthenticationFailure { status, reason } => AuthenticationFailure {
            status: *status,
            reason: reason.clone(),
        },
        RegistryTokenDecodeError(message) => RegistryTokenDecodeError(message.clone()),
        _ => TransportError(Box::new(error.clone())),
    }
}
