//! Response header helpers for throttling metadata.

use crate::types::PenaltyLevel;
use actix_web::http::header::{HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};

/// Attaches standard rate-limit headers to an HTTP response.
///
/// Always writes:
/// - `x-ratelimit-level`
/// - `x-ratelimit-policy`
///
/// When `retry_after` is present, also writes:
/// - `x-ratelimit-after`
/// - `Retry-After`
pub(crate) fn apply_common_headers(
    headers: &mut HeaderMap,
    level: PenaltyLevel,
    policy_key: &str,
    retry_after: Option<u64>,
) {
    insert_header(headers, "x-ratelimit-level", level.as_str());
    insert_header(headers, "x-ratelimit-policy", policy_key);

    if let Some(seconds) = retry_after {
        insert_header(headers, "x-ratelimit-after", &seconds.to_string());
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_str(&seconds.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("1")),
        );
    }
}

/// Inserts a static-name header if value serialization is valid.
fn insert_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(header_value) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), header_value);
    }
}
