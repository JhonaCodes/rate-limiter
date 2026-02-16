//! Identity-key derivation for rate-limit buckets.
//!
//! Priority order:
//! 1. API/admin key fingerprint.
//! 2. Bearer token fingerprint.
//! 3. Device-ID fingerprint (anonymous clients with `X-Device-Id` header).
//! 4. Anonymous key by real client IP only.

use actix_web::dev::ServiceRequest;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Builds an identity key used by keyed limiters.
///
/// Raw secrets are never used directly in the key string; a short fingerprint
/// is used to avoid exposing credential material in memory/log contexts.
///
/// When an anonymous request includes the `X-Device-Id` header, the device
/// fingerprint is appended so that multiple clients behind the same IP
/// (e.g. a shared WiFi network) receive independent rate-limit buckets.
pub(crate) fn identity_key(req: &ServiceRequest) -> String {
    let ip = real_client_ip(req).unwrap_or_else(|| "unknown".to_string());

    if let Some(api_key) = req
        .headers()
        .get("X-API-Key")
        .or_else(|| req.headers().get("X-Admin-API-Key"))
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
    {
        return format!("{}|k:{}", ip, fingerprint(api_key));
    }

    if let Some(token) = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(extract_bearer)
    {
        return format!("{}|u:{}", ip, fingerprint(token));
    }

    if let Some(device_id) = req
        .headers()
        .get("X-Device-Id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
    {
        return format!("{}|d:{}", ip, fingerprint(device_id));
    }

    format!("{}|anon", ip)
}

/// Resolves client IP using proxy-aware connection metadata first, then peer socket.
fn real_client_ip(req: &ServiceRequest) -> Option<String> {
    req.connection_info()
        .realip_remote_addr()
        .map(|v| v.to_string())
        .or_else(|| req.peer_addr().map(|addr| addr.ip().to_string()))
}

/// Extracts bearer token from `Authorization: Bearer <token>`.
fn extract_bearer(auth: &str) -> Option<&str> {
    auth.strip_prefix("Bearer ").map(str::trim)
}

/// Produces a stable hash-like fingerprint for identity composition.
fn fingerprint(input: &str) -> String {
    let mut hasher = DefaultHasher::new();
    input.hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;
    use std::net::SocketAddr;

    #[test]
    fn identity_uses_real_ip_and_anon_suffix() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.10, 70.41.3.18"))
            .to_srv_request();

        let key = identity_key(&req);
        assert_eq!(key, "203.0.113.10|anon");
    }

    #[test]
    fn identity_uses_peer_ip_as_fallback() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([10, 0, 0, 1], 8080)))
            .to_srv_request();

        let key = identity_key(&req);
        assert_eq!(key, "10.0.0.1|anon");
    }

    #[test]
    fn api_key_has_priority_over_bearer_token() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.20"))
            .insert_header(("X-API-Key", "api-secret"))
            .insert_header(("Authorization", "Bearer user-jwt"))
            .to_srv_request();

        let key = identity_key(&req);
        assert!(key.starts_with("203.0.113.20|k:"));
    }

    #[test]
    fn bearer_token_identity_suffix_is_user_fingerprint() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.30"))
            .insert_header(("Authorization", "Bearer user-jwt"))
            .to_srv_request();

        let key = identity_key(&req);
        assert!(key.starts_with("203.0.113.30|u:"));
    }

    #[test]
    fn device_id_creates_distinct_bucket_for_anonymous_requests() {
        let req_a = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.50"))
            .insert_header(("X-Device-Id", "device-aaa"))
            .to_srv_request();

        let req_b = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.50"))
            .insert_header(("X-Device-Id", "device-bbb"))
            .to_srv_request();

        let key_a = identity_key(&req_a);
        let key_b = identity_key(&req_b);

        assert!(key_a.starts_with("203.0.113.50|d:"));
        assert!(key_b.starts_with("203.0.113.50|d:"));
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn device_id_is_ignored_when_bearer_token_present() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.60"))
            .insert_header(("Authorization", "Bearer user-jwt"))
            .insert_header(("X-Device-Id", "device-xyz"))
            .to_srv_request();

        let key = identity_key(&req);
        assert!(key.starts_with("203.0.113.60|u:"));
    }
}
