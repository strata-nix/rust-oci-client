//! Errors and functions for validating digests

use http::HeaderMap;
use sha2::Digest as _;
use std::fmt::{Display, Formatter};

use crate::sha256_digest;

pub const DOCKER_DIGEST_HEADER: &str = "Docker-Content-Digest";

pub type Result<T> = std::result::Result<T, DigestError>;

/// Errors that can occur when validating digests
#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    /// Invalid digest header
    #[error("Invalid digest header: {0}")]
    InvalidHeader(#[from] http::header::ToStrError),
    /// Invalid digest encoding or length
    #[error("Invalid digest encoding")]
    InvalidEncoding,
    /// Invalid digest algorithm found
    #[error("Unsupported digest algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// Missing digest algorithm
    #[error("Missing digest algorithm")]
    MissingAlgorithm,
    /// None of the supplied digests uses the required SHA-256 algorithm.
    #[error("Expected a SHA-256 manifest digest")]
    MissingSha256,
    /// Digest verification failed
    #[error("Invalid digest. Expected {expected}, got {actual}")]
    VerificationError {
        /// Expected digest
        expected: String,
        /// Actual digest
        actual: String,
    },
}

/// A convenience struct for parsing a digest value with an algorithm
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest<'a> {
    pub algorithm: &'a str,
    pub digest: &'a str,
}

impl<'a> Display for Digest<'a> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let Digest { algorithm, digest } = self;
        write!(f, "{algorithm}:{digest}")
    }
}

impl<'a> Digest<'a> {
    /// Create a new digest from a str. This isn't using `FromStr` because we can't use lifetimes
    /// properly when implementing the trait
    pub fn new(digest: &'a str) -> Result<Self> {
        let (algorithm, digest) = digest
            .split_once(':')
            .ok_or(DigestError::MissingAlgorithm)?;
        Ok(Self { algorithm, digest })
    }

    fn validated(value: &'a str) -> Result<Self> {
        let parsed = Self::new(value)?;
        let length = match parsed.algorithm {
            "sha256" => 64,
            "sha384" => 96,
            "sha512" => 128,
            other => return Err(DigestError::UnsupportedAlgorithm(other.into())),
        };
        if parsed.digest.len() != length
            || !parsed
                .digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(DigestError::InvalidEncoding);
        }
        Ok(parsed)
    }
}

/// Helper wrapper around various digest algorithms to make it easier to use them with our blob
/// utils. This has to be an enum because the digest algorithms aren't object safe so we can't box
/// dynner them
#[derive(Clone)]
pub(crate) enum Digester {
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl Digester {
    pub fn for_expected_digest(digest: &str) -> Result<Self> {
        Self::for_algorithm(Digest::validated(digest)?.algorithm)
    }

    pub fn new(digest: &str) -> Result<Self> {
        Self::for_algorithm(Digest::new(digest)?.algorithm)
    }

    fn for_algorithm(algorithm: &str) -> Result<Self> {
        match algorithm {
            "sha256" => Ok(Digester::Sha256(sha2::Sha256::new())),
            "sha384" => Ok(Digester::Sha384(sha2::Sha384::new())),
            "sha512" => Ok(Digester::Sha512(sha2::Sha512::new())),
            other => Err(DigestError::UnsupportedAlgorithm(other.into())),
        }
    }

    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        match self {
            Self::Sha256(d) => d.update(data),
            Self::Sha384(d) => d.update(data),
            Self::Sha512(d) => d.update(data),
        }
    }

    pub fn finalize(&mut self) -> String {
        match self {
            Self::Sha256(d) => format!("sha256:{}", hex::encode(d.finalize_reset())),
            Self::Sha384(d) => format!("sha384:{}", hex::encode(d.finalize_reset())),
            Self::Sha512(d) => format!("sha512:{}", hex::encode(d.finalize_reset())),
        }
    }
}

// Preserve the first advertised digest as canonical, but check every
// occurrence. There can be at most one distinct value per supported algorithm.
pub(crate) fn digest_headers<'a>(
    headers: &'a HeaderMap,
    expected: Option<&str>,
) -> Result<impl Iterator<Item = &'a str> + Clone + use<'a>> {
    let mut values = [None; 3];
    let mut count = 0;
    for header in headers.get_all(DOCKER_DIGEST_HEADER) {
        let value = header.to_str()?;
        if value.is_empty() {
            continue;
        }
        let parsed = Digest::validated(value)?;
        let same_algorithm = |other: &&str| {
            other
                .split_once(':')
                .is_some_and(|(alg, _)| alg == parsed.algorithm)
        };
        if let Some(previous) = values[..count]
            .iter()
            .flatten()
            .copied()
            .find(same_algorithm)
        {
            if previous == value {
                continue;
            }
            return Err(DigestError::VerificationError {
                expected: previous.into(),
                actual: value.into(),
            });
        }
        if let Some(reference) = expected.filter(same_algorithm) {
            if reference != value {
                return Err(DigestError::VerificationError {
                    expected: reference.into(),
                    actual: value.into(),
                });
            }
        }
        values[count] = Some(value);
        count += 1;
    }
    Ok(values.into_iter().flatten())
}

/// Verify headers in wire order before the layer at EOF. A differing
/// claim for the layer algorithm shares its hash, but still gets checked.
pub(crate) struct BlobDigests {
    layer: Digester,
    expected: String,
    headers: Vec<(Option<Digester>, String)>,
}

impl BlobDigests {
    pub fn new(headers: &HeaderMap, layer: String) -> Result<Self> {
        Self::from_claims(layer, digest_headers(headers, None)?)
    }

    pub(crate) fn from_claims<'a>(
        expected: String,
        claims: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self> {
        let algorithm = Digest::new(&expected)?.algorithm;
        let layer = Digester::for_algorithm(algorithm)?;
        let mut headers = Vec::new();
        for value in claims {
            if value != expected {
                let header_algorithm = Digest::new(value)?.algorithm;
                let digester = (header_algorithm != algorithm)
                    .then(|| Digester::for_algorithm(header_algorithm))
                    .transpose()?;
                headers.push((digester, value.to_owned()));
            }
        }
        Ok(Self {
            layer,
            expected,
            headers,
        })
    }

    pub fn first_header(&self) -> Option<&str> {
        self.headers.first().map(|(_, value)| value.as_str())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.layer.update(data);
        for (digester, _) in &mut self.headers {
            if let Some(digester) = digester {
                digester.update(data);
            }
        }
    }

    pub fn verify(&mut self) -> Result<()> {
        let layer = self.layer.finalize();
        for (digester, expected) in &mut self.headers {
            let digest = digester.as_mut().map(Digester::finalize);
            let actual = digest.as_ref().unwrap_or(&layer);
            if actual != expected {
                return Err(DigestError::VerificationError {
                    expected: expected.clone(),
                    actual: actual.clone(),
                });
            }
        }
        if layer != self.expected {
            return Err(DigestError::VerificationError {
                expected: self.expected.clone(),
                actual: layer,
            });
        }
        Ok(())
    }
}

/// Given the optional digest header value and digest of the reference, returns the digest of the
/// content, validating that the digest of the content matches the proper digest. If neither a
/// header digest or a reference digest is provided, then the body is digested and returned as the
/// digest. If both digests are provided, but they use different algorithms, then the header digest
/// is returned after validation as according to the spec it is the "canonical" digest for the given
/// content.
pub fn validate_digest(
    body: &[u8],
    digest_header: Option<String>,
    reference_digest: Option<&str>,
) -> Result<String> {
    let digest_header = digest_header.as_ref().map(|s| Digest::new(s)).transpose()?;
    let reference_digest = reference_digest.map(Digest::new).transpose()?;
    match (digest_header, reference_digest) {
        // If both digests are equal, then just calculate once
        (Some(digest), Some(reference)) if digest == reference => {
            calculate_and_validate(body, digest)
        }
        (Some(digest), Some(reference)) => {
            calculate_and_validate(body, reference)?;
            calculate_and_validate(body, digest)
        }
        (Some(digest), None) => calculate_and_validate(body, digest),
        (None, Some(reference)) => calculate_and_validate(body, reference),
        // If we have neither, just digest the body
        (None, None) => Ok(sha256_digest(body)),
    }
}

/// Helper for calculating and validating the digest of the given content
fn calculate_and_validate(content: &[u8], parsed_digest: Digest) -> Result<String> {
    let digest_calculated = match parsed_digest.algorithm {
        "sha256" => hex::encode(sha2::Sha256::digest(content)),
        "sha384" => hex::encode(sha2::Sha384::digest(content)),
        "sha512" => hex::encode(sha2::Sha512::digest(content)),
        other => return Err(DigestError::UnsupportedAlgorithm(other.to_string())),
    };
    let hex = Digest {
        algorithm: parsed_digest.algorithm,
        digest: &digest_calculated,
    };
    tracing::debug!(%hex, "Computed digest of payload");
    if hex != parsed_digest {
        return Err(DigestError::VerificationError {
            expected: parsed_digest.to_string(),
            actual: Digest {
                algorithm: parsed_digest.algorithm,
                digest: &digest_calculated,
            }
            .to_string(),
        });
    }
    Ok(hex.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_digests_are_checked_once_per_algorithm() {
        let sha = sha256_digest(b"manifest");
        let alt = format!("sha384:{}", hex::encode(sha2::Sha384::digest(b"manifest")));
        let mut headers = HeaderMap::new();
        for value in ["", &alt, &sha, &sha] {
            headers.append(DOCKER_DIGEST_HEADER, value.parse().unwrap());
        }
        assert_eq!(
            digest_headers(&headers, Some(&sha))
                .unwrap()
                .collect::<Vec<_>>(),
            [&alt, &sha]
        );
        let checks = BlobDigests::new(&headers, sha.clone()).unwrap();
        assert_eq!(checks.headers.len(), 1);
        assert!(checks.headers[0].0.is_some());
        let mut checks = BlobDigests::new(&headers, sha256_digest(b"other")).unwrap();
        assert_eq!(checks.headers.len(), 2);
        assert!(checks.headers[1].0.is_none());
        checks.update(b"manifest");
        assert!(
            matches!(checks.verify(), Err(DigestError::VerificationError { expected, actual })
            if expected == sha256_digest(b"other") && actual == sha)
        );
        headers.append(
            DOCKER_DIGEST_HEADER,
            sha256_digest(b"other").parse().unwrap(),
        );
        assert!(digest_headers(&headers, None).is_err());
        headers.insert(DOCKER_DIGEST_HEADER, "sha256:short".parse().unwrap());
        assert!(digest_headers(&headers, None).is_err());
    }

    #[test]
    fn test_validate_digest() {
        let body = b"hello world";
        let digest_sha256 = format!("sha256:{}", hex::encode(sha2::Sha256::digest(body)));
        let digest_sha384 = format!("sha384:{}", hex::encode(sha2::Sha384::digest(body)));

        // Test case 1: Both digests are equal
        assert_eq!(
            validate_digest(body, Some(digest_sha256.clone()), Some(&digest_sha256))
                .expect("Failed to validate digest with matching header and reference"),
            digest_sha256
        );

        // Test case 2: Different digests
        assert_eq!(
            validate_digest(body, Some(digest_sha256.clone()), Some(&digest_sha384))
                .expect("Failed to validate digest with different header and reference"),
            digest_sha256
        );

        // Test case 3: Only digest_header
        assert_eq!(
            validate_digest(body, Some(digest_sha256.clone()), None)
                .expect("Failed to validate digest with only header"),
            digest_sha256
        );

        // Test case 4: Only reference_digest
        assert_eq!(
            validate_digest(body, None, Some(&digest_sha384))
                .expect("Failed to validate digest with only reference"),
            digest_sha384
        );

        // Test case 5: No digests provided
        assert_eq!(
            validate_digest(body, None, None)
                .expect("Failed to validate digest with no digests provided"),
            digest_sha256
        );

        // Test case 6: Invalid digest
        let invalid_digest = "sha256:invalid";
        validate_digest(body, Some(invalid_digest.to_string()), None)
            .expect_err("Expected error for invalid digest");

        // Test case 7: Valid header digest and invalid layer digest
        let invalid_layer_digest = "sha512:invalid";
        validate_digest(
            body,
            Some(digest_sha256.clone()),
            Some(invalid_layer_digest),
        )
        .expect_err("Expected error for invalid layer digest");

        // Test case 8: Unsupported algorithm
        let unsupported_digest = "md5:d41d8cd98f00b204e9800998ecf8427e";
        validate_digest(body, Some(unsupported_digest.to_string()), None)
            .expect_err("Expected error for unsupported algorithm");
    }
}
