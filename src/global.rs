//! Global rate-limiter constructor based on `GovernorConfigBuilder`.
//!
//! This mode applies one quota profile to all protected endpoints.

use actix_governor::{
    Governor, GovernorConfigBuilder, KeyExtractor, SimpleKeyExtractionError,
    governor::middleware::StateInformationMiddleware,
};
use actix_web::dev::ServiceRequest;
use std::net::{IpAddr, SocketAddr};

/// IP extraction strategy for global rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalIpStrategy {
    /// Use proxy-aware real client IP (`Forwarded` / `X-Forwarded-For`) with peer fallback.
    RealIp,
    /// Use peer socket IP directly.
    PeerIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrategyIpKeyExtractor {
    strategy: GlobalIpStrategy,
}

impl StrategyIpKeyExtractor {
    fn new(strategy: GlobalIpStrategy) -> Self {
        Self { strategy }
    }

    fn parse_ip(candidate: &str) -> Option<IpAddr> {
        let value = candidate.trim();
        if value.is_empty() {
            return None;
        }

        if let Ok(ip) = value.parse::<IpAddr>() {
            return Some(ip);
        }

        if let Ok(socket) = value.parse::<SocketAddr>() {
            return Some(socket.ip());
        }

        if value.starts_with('[') {
            if let Some(end) = value.find(']') {
                return value[1..end].parse::<IpAddr>().ok();
            }
        }

        None
    }

    fn real_ip(req: &ServiceRequest) -> Option<IpAddr> {
        req.connection_info()
            .realip_remote_addr()
            .and_then(|raw| raw.split(',').next())
            .and_then(Self::parse_ip)
            .or_else(|| req.peer_addr().map(|addr| addr.ip()))
    }

    fn peer_ip(req: &ServiceRequest) -> Option<IpAddr> {
        req.peer_addr().map(|addr| addr.ip())
    }
}

impl KeyExtractor for StrategyIpKeyExtractor {
    type Key = IpAddr;
    type KeyExtractionError = SimpleKeyExtractionError<&'static str>;

    fn extract(&self, req: &ServiceRequest) -> Result<Self::Key, Self::KeyExtractionError> {
        let ip = match self.strategy {
            GlobalIpStrategy::RealIp => Self::real_ip(req),
            GlobalIpStrategy::PeerIp => Self::peer_ip(req),
        };

        ip.ok_or_else(|| SimpleKeyExtractionError::new("Could not extract IP address from request"))
    }
}

/// Builds a global governor middleware with one quota for all wrapped routes.
///
/// `seconds_per_request` defines minimum interval per token replenishment
/// (e.g. `10` means one request every 10 seconds on average per key).
pub fn global(
    seconds_per_request: u64,
    burst_size: u32,
    strategy: GlobalIpStrategy,
) -> Governor<StrategyIpKeyExtractor, StateInformationMiddleware> {
    let seconds_per_request = seconds_per_request.max(1);
    let burst_size = burst_size.max(1);

    let governor_conf = GovernorConfigBuilder::default()
        .seconds_per_request(seconds_per_request)
        .burst_size(burst_size)
        .key_extractor(StrategyIpKeyExtractor::new(strategy))
        .use_headers()
        .finish()
        .expect("Failed to build global governor config");

    Governor::new(&governor_conf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_governor::KeyExtractor;
    use actix_web::http::StatusCode;
    use actix_web::test::TestRequest;
    use actix_web::{App, HttpResponse, test, web};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::time::{Duration, sleep};

    #[actix_web::test]
    async fn real_ip_strategy_reads_x_forwarded_for_first_ip() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.10, 70.41.3.18"))
            .to_srv_request();

        let extractor = StrategyIpKeyExtractor::new(GlobalIpStrategy::RealIp);
        let key = extractor.extract(&req).expect("must extract ip");
        assert_eq!(key, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    }

    #[actix_web::test]
    async fn real_ip_strategy_falls_back_to_peer_addr() {
        let req = TestRequest::default()
            .peer_addr(SocketAddr::from(([192, 168, 1, 10], 8080)))
            .to_srv_request();

        let extractor = StrategyIpKeyExtractor::new(GlobalIpStrategy::RealIp);
        let key = extractor.extract(&req).expect("must extract ip");
        assert_eq!(key, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
    }

    #[actix_web::test]
    async fn peer_ip_strategy_uses_peer_addr_only() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.10"))
            .peer_addr(SocketAddr::from(([10, 0, 0, 1], 8080)))
            .to_srv_request();

        let extractor = StrategyIpKeyExtractor::new(GlobalIpStrategy::PeerIp);
        let key = extractor.extract(&req).expect("must extract ip");
        assert_eq!(key, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[actix_web::test]
    async fn global_limiter_blocks_across_different_endpoints_for_same_identity() {
        let app = test::init_service(
            App::new()
                .wrap(global(1, 1, GlobalIpStrategy::RealIp))
                .route(
                    "/v1/a",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/v1/b",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                ),
        )
        .await;

        let first = TestRequest::get()
            .uri("/v1/a")
            .insert_header(("X-Forwarded-For", "203.0.113.40"))
            .to_request();
        assert_eq!(
            test::call_service(&app, first).await.status(),
            StatusCode::OK
        );

        let second = TestRequest::get()
            .uri("/v1/b")
            .insert_header(("X-Forwarded-For", "203.0.113.40"))
            .to_request();
        assert_eq!(
            test::call_service(&app, second).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        sleep(Duration::from_millis(1_100)).await;

        let third = TestRequest::get()
            .uri("/v1/b")
            .insert_header(("X-Forwarded-For", "203.0.113.40"))
            .to_request();
        assert_eq!(
            test::call_service(&app, third).await.status(),
            StatusCode::OK
        );
    }
}
