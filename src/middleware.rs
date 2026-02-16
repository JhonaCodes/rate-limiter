use crate::engine::{DEFAULT_POLICY_KEY, RateLimiterInner};
use crate::headers::apply_common_headers;
use crate::identity::identity_key;
use crate::types::{Decision, PolicySpec, RouteRule};
use actix_web::body::EitherBody;
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready};
use actix_web::http::StatusCode;
use actix_web::http::header::RETRY_AFTER;
use actix_web::{Error, HttpResponse};
use std::future::{Ready, ready};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

/// Public façade for creating a reusable adaptive+hard rate-limiter.
///
/// The limiter remains framework-agnostic in policy binding:
/// applications inject `PolicySpec` and `RouteRule` from their own config layer.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<RateLimiterInner>,
}

impl RateLimiter {
    /// Creates a new limiter instance from external policy and route definitions.
    ///
    /// If `policy_specs` is empty, a built-in `default` policy (`10 rps`, burst `100`)
    /// is injected automatically. If a custom list does not include `default`,
    /// it is appended as fallback.
    ///
    /// # Examples
    /// ```ignore
    /// use crate::{MethodScope, PolicySpec, RateLimiter, RouteRule};
    ///
    /// let policies = vec![
    ///     PolicySpec::new("auth", true, 5, 30),
    ///     PolicySpec::new("default", false, 10, 100),
    /// ];
    ///
    /// let rules = vec![
    ///     RouteRule::new("auth", vec!["/v1/auth/"], MethodScope::Any),
    /// ];
    ///
    /// let limiter = RateLimiter::new(policies, rules);
    /// let _mw = limiter.middleware();
    /// ```
    pub fn new(mut policy_specs: Vec<PolicySpec>, route_rules: Vec<RouteRule>) -> Self {
        if policy_specs.is_empty() {
            policy_specs.push(PolicySpec::new(DEFAULT_POLICY_KEY, false, 10, 100));
        }

        if !policy_specs.iter().any(|p| p.key == DEFAULT_POLICY_KEY) {
            policy_specs.push(PolicySpec::new(DEFAULT_POLICY_KEY, false, 10, 100));
        }

        Self {
            inner: Arc::new(RateLimiterInner::new(policy_specs, route_rules)),
        }
    }

    /// Builds the Actix middleware wrapper for this limiter instance.
    ///
    /// # Examples
    /// ```ignore
    /// # use actix_web::{App, test};
    /// # use crate::{MethodScope, PolicySpec, RateLimiter, RouteRule};
    /// let limiter = RateLimiter::new(
    ///     vec![PolicySpec::new("default", false, 10, 100)],
    ///     vec![RouteRule::new("default", vec!["/"], MethodScope::Any)],
    /// );
    ///
    /// let _app = test::init_service(App::new().wrap(limiter.middleware()));
    /// ```
    pub fn middleware(&self) -> AdaptiveRateLimiter {
        AdaptiveRateLimiter {
            inner: self.inner.clone(),
        }
    }
}

/// Actix `Transform` adapter that runs the unified limiter per request.
#[derive(Clone)]
pub struct AdaptiveRateLimiter {
    inner: Arc<RateLimiterInner>,
}

impl<S, B> Transform<S, ServiceRequest> for AdaptiveRateLimiter
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = AdaptiveRateLimiterService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AdaptiveRateLimiterService {
            service: Rc::new(service),
            inner: self.inner.clone(),
        }))
    }
}

pub struct AdaptiveRateLimiterService<S> {
    service: Rc<S>,
    inner: Arc<RateLimiterInner>,
}

impl<S, B> Service<ServiceRequest> for AdaptiveRateLimiterService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let inner = self.inner.clone();

        Box::pin(async move {
            // 1) Resolve policy and identity for this request.
            let now = Instant::now();
            let policy = inner.classify_policy(req.method(), req.path());
            let identity = identity_key(&req);

            // 2) Ask engine for allow/block decision.
            let decision = inner.decide(&identity, policy, now);
            if let Decision::Blocked(block) = decision {
                // 3a) Short-circuit with standard 429 payload and headers.
                let mut response = HttpResponse::build(StatusCode::TOO_MANY_REQUESTS);
                response.insert_header((RETRY_AFTER, block.retry_after.to_string()));
                let payload = serde_json::json!({
                    "error": "rate_limit_exceeded",
                    "message": "Too many requests. Please retry later.",
                    "retry_after_seconds": block.retry_after
                });
                let mut res = response.json(payload);
                apply_common_headers(
                    res.headers_mut(),
                    block.level,
                    &block.policy_key,
                    Some(block.retry_after),
                );
                return Ok(req.into_response(res).map_into_right_body());
            }

            // 3b) Forward allowed requests to downstream services.
            let mut res = service.call(req).await?.map_into_left_body();
            if let Decision::Allowed(info) = decision {
                // Sensitive endpoints add extra penalty on auth failures.
                if info.sensitive
                    && matches!(
                        res.status(),
                        StatusCode::UNAUTHORIZED
                            | StatusCode::FORBIDDEN
                            | StatusCode::TOO_MANY_REQUESTS
                    )
                {
                    inner.bump_auth_failure(&identity, &info.policy_key);
                }

                // Attach observability headers for clients and diagnostics.
                apply_common_headers(
                    res.headers_mut(),
                    info.level,
                    &info.policy_key,
                    info.retry_after_hint,
                );
            }

            Ok(res)
        })
    }
}
