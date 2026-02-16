//! Reusable rate-limiter toolkit for Actix-web.
//!
//! Domain-agnostic adaptive and global rate limiting primitives.

mod engine;
mod global;
mod headers;
mod identity;
mod middleware;
mod types;

pub use global::{GlobalIpStrategy, global};
pub use middleware::RateLimiter;
pub use types::{MethodScope, PolicySpec, RouteRule};
