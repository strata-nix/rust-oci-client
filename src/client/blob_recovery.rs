use std::{error::Error, future::Future, io, pin::pin, time::Duration};

use futures_util::StreamExt;
use http::{
    header::{ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, RETRY_AFTER},
    HeaderMap, StatusCode,
};
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{response_error, Client, ExpectedDigest};
use crate::{
    digest::{checked_digest_headers, DigestError, Digester},
    errors::{OciDistributionError, Result},
    transport, Reference,
};

/// Recovery limits for a single authenticated blob pull.
#[derive(Clone, Copy, Debug)]
pub struct BlobRecovery {
    /// Total attempts, including the initial request. Zero and one disable retries.
    pub max_attempts: u32,
    /// Allow a fresh GET to recover a partial body that did not advertise byte ranges.
    pub replay_without_ranges: bool,
    /// Treat known network timeouts as transient.
    pub retry_timeouts: bool,
}

/// Information supplied to the caller's wait function before another attempt.
#[derive(Clone, Copy, Debug)]
pub struct BlobRetry {
    /// One-based number of the failed attempt.
    pub attempt: u32,
    /// HTTP status for a retryable error response, if any.
    pub status: Option<StatusCode>,
    /// Server-specified minimum delay, if any.
    pub retry_after: Option<Duration>,
}

impl Client {
    /// Pull a registry blob once, checking descriptor claims before writing
    /// and verifying the complete body at EOF. The caller owns read retries.
    pub async fn pull_blob_once(
        &self,
        image: &Reference,
        digest: &str,
        declared_size: Option<u64>,
        out: impl AsyncWrite,
    ) -> Result<()> {
        self.pull_blob_once_with_digest(image, ExpectedDigest::new(digest)?, declared_size, out)
            .await
    }

    /// Like [Client::pull_blob_once] with an already validated digest.
    pub async fn pull_blob_once_with_digest(
        &self,
        image: &Reference,
        expected: ExpectedDigest<'_>,
        declared_size: Option<u64>,
        out: impl AsyncWrite,
    ) -> Result<()> {
        let mut blob = Blob::new(expected, declared_size);
        let digest = expected.as_str();
        let url = self.config.to_v2_blob_url(image, digest);
        let response = self.send_blob_get(image, &url, None, true).await?;
        if !response.status().is_success() {
            return Err(response_error(response, &url).await);
        }
        let skip = blob.admit_response(&response, digest, false)?;
        match blob
            .read(response.into_body(), digest, skip, pin!(out))
            .await?
        {
            None => Ok(()),
            Some(error) => Err(error),
        }
    }

    /// Pull an identity-encoded registry blob with bounded recovery of transient reads.
    ///
    /// Use the registry and repository from `image`; alternate blob URLs are not used.
    /// Supply credentials with [Client::store_auth_if_needed] as for a regular blob pull.
    /// The caller controls retry delays through `wait_before_retry`, including honoring
    /// any server delay. Dropping the returned future cancels the pull or its retry wait.
    /// After an error or cancellation, the output may hold an unverified prefix. Only
    /// a successful return verifies the digest and declared size and returns the byte count.
    pub async fn pull_blob_with_recovery<W, Wait, Waiting>(
        &self,
        image: &Reference,
        digest: &str,
        declared_size: Option<u64>,
        out: W,
        recovery: BlobRecovery,
        wait_before_retry: Wait,
    ) -> Result<u64>
    where
        W: AsyncWrite,
        Wait: FnMut(BlobRetry) -> Waiting,
        Waiting: Future<Output = ()>,
    {
        self.pull_blob_with_recovery_and_digest(
            image,
            ExpectedDigest::new(digest)?,
            declared_size,
            out,
            recovery,
            wait_before_retry,
        )
        .await
    }

    /// Like [Client::pull_blob_with_recovery] with an already validated digest.
    pub async fn pull_blob_with_recovery_and_digest<W, Wait, Waiting>(
        &self,
        image: &Reference,
        expected: ExpectedDigest<'_>,
        declared_size: Option<u64>,
        out: W,
        recovery: BlobRecovery,
        mut wait_before_retry: Wait,
    ) -> Result<u64>
    where
        W: AsyncWrite,
        Wait: FnMut(BlobRetry) -> Waiting,
        Waiting: Future<Output = ()>,
    {
        let mut blob = Blob::new(expected, declared_size);
        let digest = expected.as_str();
        let url = self.config.to_v2_blob_url(image, digest);
        let mut out = pin!(out);
        let mut range_requested = false;
        let attempts = recovery.max_attempts.max(1);
        for attempt in 1..=attempts {
            let range = range_requested.then(|| format!("bytes={}-", blob.offset));
            let mut retry = BlobRetry {
                attempt,
                status: None,
                retry_after: None,
            };
            let error = match self
                .send_blob_get(image, &url, range.as_deref(), true)
                .await
            {
                Ok(response) if response.status().is_success() => {
                    let skip = blob.admit_response(&response, digest, range_requested)?;
                    let accepts_ranges = attempt < attempts
                        && !range_requested
                        && response
                            .headers()
                            .get(ACCEPT_RANGES)
                            .and_then(|value| value.to_str().ok())
                            .is_some_and(|value| value.trim().eq_ignore_ascii_case("bytes"));
                    if attempt < attempts {
                        retry.retry_after = retry_after(response.headers());
                    }
                    match blob
                        .read(response.into_body(), digest, skip, out.as_mut())
                        .await?
                    {
                        None => return Ok(blob.offset),
                        Some(error) => {
                            range_requested |= blob.offset > 0 && accepts_ranges;
                            error
                        }
                    }
                }
                Ok(response) => {
                    let status = response.status();
                    if transient_status(status)
                        && can_retry(attempt, attempts, &blob, recovery, range_requested)
                    {
                        retry.status = Some(status);
                        retry.retry_after = retry_after(response.headers());
                        drop(response);
                        wait_before_retry(retry).await;
                        continue;
                    }
                    // A broken terminal error body must not enter the retry loop
                    // or turn a transport failure into a clean missing-object result.
                    if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
                        let effective = super::response_url(&response, url.as_str());
                        let body =
                            transport::collect_limited(response.into_body(), super::ABSENCE_BYTES)
                                .await?;
                        return Err(super::registry_error(status, &body, &effective));
                    }
                    return Err(response_error(response, url.as_str()).await);
                }
                Err(error) => error,
            };

            if !can_retry(attempt, attempts, &blob, recovery, range_requested)
                || !transient_read(&error, recovery.retry_timeouts)
            {
                return Err(error);
            }
            wait_before_retry(retry).await;
        }
        unreachable!("the last attempt always returns")
    }
}

fn can_retry(attempt: u32, attempts: u32, blob: &Blob, policy: BlobRecovery, range: bool) -> bool {
    attempt < attempts
        && (blob.offset == 0
            || (blob.total != Some(blob.offset) && (range || policy.replay_without_ranges)))
}

fn transient_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500..=599) && !matches!(status.as_u16(), 501 | 505 | 511)
}

fn transient_read(error: &OciDistributionError, retry_timeouts: bool) -> bool {
    let mut cause: Option<&(dyn Error + 'static)> = match error {
        OciDistributionError::RequestError(error) if error.is_timeout() => return retry_timeouts,
        OciDistributionError::RequestError(error)
            if !error.is_redirect() && !error.is_builder() =>
        {
            Some(error)
        }
        // A custom transport may yield a typed socket error directly. Do not retry
        // opaque service errors or errors from credential exchange or local writes.
        OciDistributionError::TransportError(error) if error.is::<io::Error>() => {
            Some(error.as_ref())
        }
        _ => None,
    };
    while let Some(error) = cause {
        #[cfg(not(target_arch = "wasm32"))]
        if error
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return true;
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            match error.kind() {
                io::ErrorKind::TimedOut => return retry_timeouts,
                io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof => return true,
                _ => {}
            }
        }
        cause = error.source();
    }
    false
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    parse_retry_after(headers.get(RETRY_AFTER)?.to_str().ok()?)
}

/// Parse a Retry-After delay or HTTP date, ignoring unusable hints.
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    let seconds = value.parse::<u32>().ok().map(u64::from).or_else(|| {
        let date = http_date(value)?;
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .ok()?;
        Some(
            date.as_second()
                .max(0)
                .unsigned_abs()
                .saturating_sub(now.as_secs()),
        )
    })?;
    Some(Duration::from_secs(seconds))
}

fn http_date(value: &str) -> Option<jiff::Timestamp> {
    use jiff::fmt::strtime::BrokenDownTime;

    let mut date = match value.as_bytes().get(3)? {
        b',' => BrokenDownTime::parse("%a, %d %b %Y %T GMT", value).ok()?,
        b' ' => BrokenDownTime::parse("%a %b %e %T %Y", value).ok()?,
        _ => {
            let mut date = BrokenDownTime::parse("%A, %d-%b-%y %T GMT", value).ok()?;
            // curl_getdate maps 00..=70 to 2000..=2070. Jiff stops at 68.
            let year = date.year()?;
            if year <= 1970 {
                date.set_year(Some(year + 100)).ok()?;
            }
            date
        }
    };
    date.set_offset(Some(jiff::tz::Offset::UTC));
    date.to_timestamp().ok()
}

struct Blob {
    offset: u64,
    total: Option<u64>,
    digester: Digester,
    header_digests: Vec<(String, Digester)>,
}

impl Blob {
    fn new(digest: ExpectedDigest<'_>, declared_size: Option<u64>) -> Self {
        Self {
            offset: 0,
            total: declared_size,
            digester: digest.digester(),
            header_digests: Vec::new(),
        }
    }

    // A full replay must verify the prefix already delivered to the writer.
    fn admit_response(
        &mut self,
        response: &transport::Response,
        digest: &str,
        range_requested: bool,
    ) -> Result<u64> {
        let status = response.status();
        let headers = response.headers();
        for encoding in headers.get_all(CONTENT_ENCODING) {
            if !encoding.to_str()?.trim().eq_ignore_ascii_case("identity") {
                return Err(invalid_blob("expected identity encoding for blob recovery"));
            }
        }
        let content_length = headers
            .get(CONTENT_LENGTH)
            .map(|value| {
                value
                    .to_str()?
                    .parse::<u64>()
                    .map_err(|_| invalid_blob("invalid blob Content-Length"))
            })
            .transpose()?;

        if range_requested && status == StatusCode::PARTIAL_CONTENT {
            let mut ranges = headers.get_all(CONTENT_RANGE).iter();
            let total = ranges
                .next()
                .filter(|_| ranges.next().is_none())
                .and_then(|value| value.to_str().ok())
                .and_then(|value| range_total(value, self.offset))
                .ok_or_else(|| invalid_blob("invalid blob Content-Range"))?;
            self.observe_total(total)?;
            let suffix = total - self.offset;
            if content_length.is_some_and(|length| length != suffix) {
                return Err(invalid_blob("blob range and Content-Length disagree"));
            }
        } else if !range_requested
            && status == StatusCode::OK
            && !headers.contains_key(CONTENT_RANGE)
        {
            if let Some(length) = content_length {
                self.observe_total(length)?;
            }
        } else {
            return Err(invalid_blob(
                "unexpected HTTP status or range for blob recovery",
            ));
        }

        for value in checked_digest_headers(headers, Some(digest))? {
            if value.as_str() != digest {
                self.observe_digest(value)?;
            }
        }
        Ok(if range_requested { 0 } else { self.offset })
    }

    fn observe_total(&mut self, total: u64) -> Result<()> {
        if total < self.offset || self.total.is_some_and(|expected| total != expected) {
            return Err(invalid_blob(
                "blob size differs from the declared or previous size",
            ));
        }
        self.total = Some(total);
        Ok(())
    }

    fn observe_digest(&mut self, claim: ExpectedDigest<'_>) -> Result<()> {
        let header = claim.as_str();
        if self.header_digests.iter().any(|(known, _)| known == header) {
            return Ok(());
        }
        if self.offset != 0
            || self
                .header_digests
                .iter()
                .any(|(_, digester)| claim.same_algorithm(digester))
        {
            return Err(invalid_blob("blob digest header changed across attempts"));
        }
        self.header_digests
            .push((header.to_owned(), claim.digester()));
        Ok(())
    }

    // Only read-side transport failures leave through the inner Option. Output
    // errors, framing inconsistencies and failed integrity checks are terminal.
    async fn read(
        &mut self,
        body: transport::Body,
        digest: &str,
        mut skip: u64,
        mut out: std::pin::Pin<&mut impl AsyncWrite>,
    ) -> Result<Option<OciDistributionError>> {
        let mut stream = body.into_data_stream();
        let mut replay = (skip != 0).then(|| {
            // The replay hash uses the same algorithm as the delivered prefix.
            let mut prefix = self.digester.clone();
            let expected = prefix.finalize();
            (prefix, expected)
        });
        while let Some(item) = stream.next().await {
            let mut bytes = match item {
                Ok(bytes) => bytes,
                Err(error) => return Ok(Some(transport::into_oci_error(error))),
            };
            // Only new bytes advance the offset. Bound the chunk before hashing
            // even the replayed part of a response that exceeds the total.
            let len = bytes.len() as u64;
            let count = skip.min(len);
            let offset = self
                .offset
                .checked_add(len - count)
                .ok_or_else(|| invalid_blob("blob overflows its size"))?;
            if self.total.is_some_and(|expected| offset > expected) {
                return Err(invalid_blob("blob response exceeds its expected size"));
            }
            if count != 0 {
                let (prefix, expected) = replay.as_mut().expect("replay state while skipping");
                prefix.update(bytes.split_to(count as usize));
                skip -= count;
                if skip == 0 {
                    verify_digest(expected, prefix.finalize())?;
                }
            }
            out.write_all(&bytes).await?;
            self.digester.update(&bytes);
            for (_, digester) in &mut self.header_digests {
                digester.update(&bytes);
            }
            self.offset = offset;
        }

        if skip != 0 || self.total.is_some_and(|expected| self.offset != expected) {
            return Err(invalid_blob("blob response ended before its expected size"));
        }
        self.verify(digest)?;
        out.flush().await?;
        Ok(None)
    }

    fn verify(&mut self, digest: &str) -> Result<()> {
        for (expected, digester) in &mut self.header_digests {
            verify_digest(expected, digester.finalize())?;
        }
        verify_digest(digest, self.digester.finalize())
    }
}

fn range_total(value: &str, offset: u64) -> Option<u64> {
    let (unit, value) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range, total) = value.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let first = first.parse::<u64>().ok()?;
    let last = last.parse::<u64>().ok()?;
    let total = total.parse::<u64>().ok()?;
    (first == offset && first <= last && last.checked_add(1) == Some(total)).then_some(total)
}

fn verify_digest(expected: &str, actual: String) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(DigestError::VerificationError {
            expected: expected.to_owned(),
            actual,
        }
        .into())
    }
}

fn invalid_blob(message: &str) -> OciDistributionError {
    OciDistributionError::SpecViolationError(message.to_owned())
}

#[test]
fn http_dates_match_utc_and_curl_two_digit_years() {
    for (value, expected) in [
        ("Sun, 06 Nov 2050 08:49:37 GMT", "2050-11-06T08:49:37Z"),
        ("Sunday, 06-Nov-50 08:49:37 GMT", "2050-11-06T08:49:37Z"),
        ("Sun Nov  6 08:49:37 2050", "2050-11-06T08:49:37Z"),
        ("Wednesday, 06-Nov-69 08:49:37 GMT", "2069-11-06T08:49:37Z"),
        ("Thursday, 06-Nov-70 08:49:37 GMT", "2070-11-06T08:49:37Z"),
        ("Saturday, 06-Nov-71 08:49:37 GMT", "1971-11-06T08:49:37Z"),
    ] {
        assert_eq!(
            http_date(value).unwrap(),
            expected.parse::<jiff::Timestamp>().unwrap()
        );
    }
}

#[test]
fn recovery_retains_independent_algorithms_across_attempts() {
    use sha2::Digest as _;

    let body = b"blob recovery";
    let expected = crate::sha256_digest(body);
    let sha384 = format!("sha384:{}", hex::encode(sha2::Sha384::digest(body)));
    let sha512 = format!("sha512:{}", hex::encode(sha2::Sha512::digest(body)));
    let response = |claims: &[&str]| {
        let mut response = transport::Response::new(transport::Body::from_bytes(body.to_vec()));
        for value in claims {
            response
                .headers_mut()
                .append(crate::digest::DOCKER_DIGEST_HEADER, value.parse().unwrap());
        }
        response
    };
    let mut blob = Blob::new(ExpectedDigest::new(&expected).unwrap(), None);
    blob.admit_response(&response(&[&sha384, &sha512, &sha384]), &expected, false)
        .unwrap();
    assert_eq!(blob.header_digests.len(), 2);
    blob.offset = 1;
    blob.admit_response(&response(&[&sha512, &sha384]), &expected, false)
        .unwrap();
    assert_eq!(blob.header_digests.len(), 2);
    let changed = format!("sha384:{}", "0".repeat(96));
    assert!(matches!(
        blob.admit_response(&response(&[&changed]), &expected, false),
        Err(OciDistributionError::SpecViolationError(message))
            if message == "blob digest header changed across attempts"
    ));
    blob.digester.update(body);
    for (_, digester) in &mut blob.header_digests {
        digester.update(body);
    }
    blob.verify(&expected).unwrap();

    let mut late = Blob::new(ExpectedDigest::new(&expected).unwrap(), None);
    late.offset = 1;
    assert!(late
        .admit_response(&response(&[&sha384]), &expected, false)
        .is_err());
}
