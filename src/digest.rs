//! Errors and functions for validating digests

use http::HeaderMap;
use sha2::Digest as _;
use std::fmt::{Display, Formatter};

use crate::{manifest::OciImageManifest, sha256_digest};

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

    fn supported_algorithm(&self) -> Result<Algorithm> {
        match self.algorithm {
            "sha256" => Ok(Algorithm::Sha256),
            "sha384" => Ok(Algorithm::Sha384),
            "sha512" => Ok(Algorithm::Sha512),
            other => Err(DigestError::UnsupportedAlgorithm(other.into())),
        }
    }

    fn validate(&self) -> Result<Algorithm> {
        let algorithm = self.supported_algorithm()?;
        if !algorithm.valid_encoding(self.digest) {
            return Err(DigestError::InvalidEncoding);
        }
        Ok(algorithm)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn valid_encoding(self, hex: &str) -> bool {
        let length = match self {
            Self::Sha256 => 64,
            Self::Sha384 => 96,
            Self::Sha512 => 128,
        };
        hex.len() == length
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }

    fn digester(self) -> Digester {
        match self {
            Self::Sha256 => Digester::Sha256(sha2::Sha256::new()),
            Self::Sha384 => Digester::Sha384(sha2::Sha384::new()),
            Self::Sha512 => Digester::Sha512(sha2::Sha512::new()),
        }
    }
}

/// A supported, canonically encoded blob digest borrowed from its owner.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedDigest<'a>(&'a str, Algorithm);

impl<'a> ExpectedDigest<'a> {
    /// Validate an expected SHA-256, SHA-384 or SHA-512 digest.
    pub fn new(value: &'a str) -> Result<Self> {
        Ok(Self(value, Digest::new(value)?.validate()?))
    }

    /// Admit only canonical SHA-256 blob identities.
    pub fn sha256(value: &'a str) -> Option<Self> {
        let hex = value.strip_prefix("sha256:")?;
        Algorithm::Sha256
            .valid_encoding(hex)
            .then_some(Self(value, Algorithm::Sha256))
    }

    pub(crate) fn digester(self) -> Digester {
        self.1.digester()
    }

    pub(crate) fn verify(self, body: &[u8]) -> Result<String> {
        let mut digester = self.digester();
        digester.update(body);
        let actual = digester.finalize();
        tracing::debug!(hex = %actual, "Computed digest of payload");
        if actual != self.0 {
            return Err(DigestError::VerificationError {
                expected: self.0.to_owned(),
                actual,
            });
        }
        Ok(actual)
    }

    pub(crate) fn same_algorithm(self, digester: &Digester) -> bool {
        matches!(
            (self.1, digester),
            (Algorithm::Sha256, Digester::Sha256(_))
                | (Algorithm::Sha384, Digester::Sha384(_))
                | (Algorithm::Sha512, Digester::Sha512(_))
        )
    }

    pub(crate) fn as_str(self) -> &'a str {
        self.0
    }
}

/// An owned SHA-256 identity for requests that outlive their input.
#[derive(Debug)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Admit exactly 64 lowercase hexadecimal digits without the algorithm prefix.
    pub fn from_hex(hex: &str) -> Option<Self> {
        Algorithm::Sha256
            .valid_encoding(hex)
            .then(|| Self(format!("sha256:{hex}")))
    }

    /// Format a binary SHA-256 hash as a canonical OCI digest.
    pub fn from_hash(hash: &[u8; 32]) -> Self {
        use std::fmt::Write;
        let mut value = String::with_capacity(71);
        value.push_str("sha256:");
        for byte in hash {
            write!(value, "{byte:02x}").unwrap();
        }
        Self(value)
    }

    /// Borrow the admitted digest for a transfer.
    pub fn expected(&self) -> ExpectedDigest<'_> {
        ExpectedDigest(&self.0, Algorithm::Sha256)
    }

    /// Borrow the canonical OCI spelling.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Take the canonical OCI spelling.
    pub fn into_string(self) -> String {
        self.0
    }
}

/// An immutable manifest with known sizes and canonical SHA-256 config and layer digests.
#[derive(Debug)]
pub struct Sha256Manifest(OciImageManifest);

impl Sha256Manifest {
    /// Check each descriptor once before exposing borrowed blob identities.
    pub fn new(manifest: OciImageManifest) -> Option<Self> {
        for d in std::iter::once(&manifest.config).chain(&manifest.layers) {
            if d.size < 0 {
                return None;
            }
            ExpectedDigest::sha256(&d.digest)?;
        }
        Some(Self(manifest))
    }

    /// Borrow the original manifest without permitting descriptor changes.
    pub fn manifest(&self) -> &OciImageManifest {
        &self.0
    }

    /// Recover the original, mutable manifest, consuming the validation guarantee.
    pub fn into_inner(self) -> OciImageManifest {
        self.0
    }

    /// Return the validated config identity and byte count.
    pub fn config(&self) -> (ExpectedDigest<'_>, u64) {
        let d = &self.0.config;
        (ExpectedDigest(&d.digest, Algorithm::Sha256), d.size as u64)
    }

    /// Return the validated layer identity and byte count, if present.
    pub fn layer(&self, index: usize) -> Option<(ExpectedDigest<'_>, u64)> {
        let d = self.0.layers.get(index)?;
        Some((ExpectedDigest(&d.digest, Algorithm::Sha256), d.size as u64))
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
    Ok(checked_digest_headers(headers, expected)?.map(ExpectedDigest::as_str))
}

// Keep the admitted algorithm with each claim for full-body verification.
pub(crate) fn checked_digest_headers<'a>(
    headers: &'a HeaderMap,
    expected: Option<&str>,
) -> Result<impl Iterator<Item = ExpectedDigest<'a>> + Clone + use<'a>> {
    let mut values = [None; 3];
    let mut count = 0;
    for header in headers.get_all(DOCKER_DIGEST_HEADER) {
        let value = header.to_str()?;
        if value.is_empty() {
            continue;
        }
        let parsed = Digest::new(value)?;
        let checked = ExpectedDigest(value, parsed.validate()?);
        if let Some(previous) = values[..count]
            .iter()
            .flatten()
            .copied()
            .find(|previous: &ExpectedDigest<'_>| previous.1 == checked.1)
        {
            if previous.as_str() == value {
                continue;
            }
            return Err(DigestError::VerificationError {
                expected: previous.as_str().into(),
                actual: value.into(),
            });
        }
        // Compare the complete algorithm prefix, including the separator.
        let prefix = &value[..=parsed.algorithm.len()];
        if let Some(reference) = expected.filter(|s| s.starts_with(prefix)) {
            if reference != value {
                return Err(DigestError::VerificationError {
                    expected: reference.into(),
                    actual: value.into(),
                });
            }
        }
        values[count] = Some(checked);
        count += 1;
    }
    Ok(values.into_iter().flatten())
}

/// A partial request admits the algorithm before retrieval. Canonical encoding
/// is required only if the response supplies the complete blob.
#[derive(Clone, Copy)]
pub(crate) struct PartialDigest<'a> {
    value: &'a str,
    hex: &'a str,
    algorithm: Algorithm,
}

impl<'a> PartialDigest<'a> {
    pub(crate) fn new(value: &'a str) -> Result<Self> {
        let parsed = Digest::new(value)?;
        Ok(Self {
            value,
            hex: parsed.digest,
            algorithm: parsed.supported_algorithm()?,
        })
    }

    pub(crate) fn expected(self) -> Result<ExpectedDigest<'a>> {
        if !self.algorithm.valid_encoding(self.hex) {
            return Err(DigestError::InvalidEncoding);
        }
        Ok(ExpectedDigest(self.value, self.algorithm))
    }

    pub(crate) fn header(self, headers: &HeaderMap) -> Result<Option<String>> {
        Ok(digest_headers(headers, None)?
            .find(|value| *value != self.value)
            .map(str::to_owned))
    }
}

/// Only independent header algorithms need their own hash at EOF.
pub(crate) struct BlobDigests {
    layer: Digester,
    expected: String,
    headers: Vec<(Digester, String)>,
}

impl BlobDigests {
    pub fn new(headers: &HeaderMap, expected: ExpectedDigest<'_>) -> Result<Self> {
        let claims = checked_digest_headers(headers, Some(expected.as_str()))?;
        let mut headers = Vec::new();
        for value in claims {
            if value.as_str() != expected.as_str() {
                headers.push((value.digester(), value.as_str().to_owned()));
            }
        }
        Ok(Self {
            layer: expected.digester(),
            expected: expected.as_str().to_owned(),
            headers,
        })
    }

    pub fn first_header(&self) -> Option<&str> {
        self.headers.first().map(|(_, value)| value.as_str())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.layer.update(data);
        for (digester, _) in &mut self.headers {
            digester.update(data);
        }
    }

    pub fn verify(&mut self) -> Result<()> {
        for (digester, expected) in &mut self.headers {
            let actual = digester.finalize();
            if actual != *expected {
                return Err(DigestError::VerificationError {
                    expected: expected.clone(),
                    actual,
                });
            }
        }
        let layer = self.layer.finalize();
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
        let mut checks = BlobDigests::new(&headers, ExpectedDigest::new(&sha).unwrap()).unwrap();
        assert_eq!(checks.headers.len(), 1);
        checks.update(b"manifest");
        checks.verify().unwrap();
        let other = sha256_digest(b"other");
        assert!(
            matches!(BlobDigests::new(&headers, ExpectedDigest::new(&other).unwrap()), Err(DigestError::VerificationError { expected, actual })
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
    fn owned_sha256_preserves_canonical_text_and_borrows_it_for_transfer() {
        let hex = "af".repeat(32);
        let digest = Sha256Digest::from_hex(&hex).unwrap();
        assert_eq!(
            digest.as_str(),
            Sha256Digest::from_hash(&[0xaf; 32]).as_str()
        );
        assert_eq!(
            digest.expected().as_str().as_ptr(),
            digest.as_str().as_ptr()
        );
        assert_eq!(digest.into_string(), format!("sha256:{hex}"));
        for bad in [&hex[1..], &hex.to_uppercase(), &format!("sha256:{hex}")] {
            assert!(Sha256Digest::from_hex(bad).is_none());
        }
    }

    #[test]
    fn independent_algorithms_verify_the_complete_body() {
        let body = b"independent blob claims";
        let sha = sha256_digest(body);
        let sha384 = format!("sha384:{}", hex::encode(sha2::Sha384::digest(body)));
        let sha512 = format!("sha512:{}", hex::encode(sha2::Sha512::digest(body)));
        let mut headers = HeaderMap::new();
        for value in [&sha384, &sha, &sha512, &sha384] {
            headers.append(DOCKER_DIGEST_HEADER, value.parse().unwrap());
        }
        let claims = checked_digest_headers(&headers, Some(&sha)).unwrap();
        assert_eq!(claims.clone().count(), 3);
        for claim in claims {
            assert_eq!(claim.verify(body).unwrap(), claim.as_str());
            assert!(matches!(
                claim.verify(b"different blob"),
                Err(DigestError::VerificationError { expected, .. })
                    if expected == claim.as_str()
            ));
        }
        let mut checks = BlobDigests::new(&headers, ExpectedDigest::new(&sha).unwrap()).unwrap();
        assert_eq!(checks.headers.len(), 2);
        checks.update(body);
        checks.verify().unwrap();

        headers.insert(
            DOCKER_DIGEST_HEADER,
            format!("sha384:{}", "0".repeat(96)).parse().unwrap(),
        );
        let mut checks = BlobDigests::new(&headers, ExpectedDigest::new(&sha).unwrap()).unwrap();
        checks.update(body);
        assert!(
            matches!(checks.verify(), Err(DigestError::VerificationError { expected, .. })
            if expected == format!("sha384:{}", "0".repeat(96)))
        );
    }

    #[test]
    fn partial_admission_preserves_suffix_and_full_blob_contracts() {
        assert!(matches!(
            PartialDigest::new("missing"),
            Err(DigestError::MissingAlgorithm)
        ));
        assert!(
            matches!(PartialDigest::new("md5:abc"), Err(DigestError::UnsupportedAlgorithm(value)) if value == "md5")
        );
        let partial = PartialDigest::new("sha256:short").unwrap();
        assert_eq!(partial.header(&HeaderMap::new()).unwrap(), None);
        assert!(matches!(
            partial.expected(),
            Err(DigestError::InvalidEncoding)
        ));
        let sha = sha256_digest(b"blob");
        let partial = PartialDigest::new(&sha).unwrap();
        assert_eq!(partial.expected().unwrap().verify(b"blob").unwrap(), sha);
        let mut headers = HeaderMap::new();
        headers.insert(DOCKER_DIGEST_HEADER, sha.parse().unwrap());
        assert_eq!(partial.header(&headers).unwrap(), None);
        let alt = format!("sha512:{}", hex::encode(sha2::Sha512::digest(b"blob")));
        headers.append(DOCKER_DIGEST_HEADER, alt.parse().unwrap());
        assert_eq!(partial.header(&headers).unwrap(), Some(alt));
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
