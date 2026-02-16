//! Contract types for the reusable rate-limiter module.

use std::time::Instant;

/// Internal alias for policy identifiers.
pub(crate) type PolicyKey = String;

/// Method filter used when evaluating route rules.
#[derive(Debug, Clone, Copy)]
pub enum MethodScope {
    /// Rule matches regardless of HTTP method.
    Any,
    /// Rule matches only mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`).
    MutatingOnly,
}

/// Defines a named policy profile consumed by the rate-limiter engine.
///
/// `base_interval_ms` is the baseline minimum interval between requests and
/// `base_burst` is the burst capacity. The adaptive engine applies level
/// multipliers to derive effective limits.
#[derive(Debug, Clone)]
pub struct PolicySpec {
    /// Unique key referenced by `RouteRule.policy_key`.
    pub key: String,
    /// Marks this policy as sensitive, increasing abuse score increments.
    pub sensitive: bool,
    /// Baseline minimum interval between requests, in milliseconds.
    pub base_interval_ms: u32,
    /// Burst capacity baseline.
    pub base_burst: u32,
}

impl PolicySpec {
    /// Creates a policy specification.
    ///
    /// # Arguments
    /// - `key`: unique policy identifier.
    /// - `sensitive`: enables stronger score increments when abuse is detected.
    /// - `base_rps`: baseline sustained throughput.
    /// - `base_burst`: baseline burst capacity.
    pub fn new(key: impl Into<String>, sensitive: bool, base_rps: u32, base_burst: u32) -> Self {
        let rps = base_rps.max(1);
        let base_interval_ms = ((1000u32 + rps - 1) / rps).max(1);
        Self {
            key: key.into(),
            sensitive,
            base_interval_ms,
            base_burst,
        }
    }

    /// Creates a policy from a minimum interval between requests in milliseconds.
    ///
    /// This is useful when product rules are expressed as "one request every X ms".
    /// Internally it is preserved as an interval and enforced with quota periods.
    pub fn from_interval_ms(
        key: impl Into<String>,
        sensitive: bool,
        min_interval_ms: u32,
        base_burst: u32,
    ) -> Self {
        let interval_ms = min_interval_ms.max(1);
        Self {
            key: key.into(),
            sensitive,
            base_interval_ms: interval_ms,
            base_burst,
        }
    }

    /// Creates a policy from a minimum interval between requests in seconds.
    pub fn from_interval_secs(
        key: impl Into<String>,
        sensitive: bool,
        min_interval_secs: u32,
        base_burst: u32,
    ) -> Self {
        Self::from_interval_ms(
            key,
            sensitive,
            min_interval_secs.saturating_mul(1000),
            base_burst,
        )
    }

    /// Resolves the effective profile for a given penalty level.
    pub(crate) fn profile_at_level(&self, level: PenaltyLevel) -> PolicyProfile {
        PolicyProfile {
            interval_ms: self.base_interval_ms.max(1),
            burst: self.base_burst.max(1),
        }
        .apply_multiplier(level.multiplier())
    }
}

/// Binds one policy key to one or more route prefixes.
#[derive(Debug, Clone)]
pub struct RouteRule {
    /// Key of the policy to apply when this rule matches.
    pub policy_key: String,
    /// Prefixes matched against request paths.
    pub prefixes: Vec<String>,
    /// HTTP method scope filter for this route rule.
    pub method_scope: MethodScope,
}

impl RouteRule {
    /// Creates a route rule from a policy key, path prefixes, and method scope.
    pub fn new(
        policy_key: impl Into<String>,
        prefixes: Vec<impl Into<String>>,
        method_scope: MethodScope,
    ) -> Self {
        Self {
            policy_key: policy_key.into(),
            prefixes: prefixes.into_iter().map(Into::into).collect(),
            method_scope,
        }
    }
}

/// Adaptive penalty level derived from current abuse score.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) enum PenaltyLevel {
    L0,
    L1,
    L2,
    L3,
    L4,
    L5,
}

impl PenaltyLevel {
    /// Canonical string representation used in response headers.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            PenaltyLevel::L0 => "L0",
            PenaltyLevel::L1 => "L1",
            PenaltyLevel::L2 => "L2",
            PenaltyLevel::L3 => "L3",
            PenaltyLevel::L4 => "L4",
            PenaltyLevel::L5 => "L5",
        }
    }

    /// Throughput multiplier applied to policy baseline at this level.
    pub(crate) fn multiplier(self) -> f32 {
        match self {
            PenaltyLevel::L0 => 1.0,
            PenaltyLevel::L1 => 0.75,
            PenaltyLevel::L2 => 0.50,
            PenaltyLevel::L3 => 0.25,
            PenaltyLevel::L4 => 0.10,
            PenaltyLevel::L5 => 0.0,
        }
    }
}

/// Effective throughput profile after applying level multiplier.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PolicyProfile {
    pub(crate) interval_ms: u32,
    pub(crate) burst: u32,
}

impl PolicyProfile {
    /// Applies level multiplier and clamps values to at least `1`.
    ///
    /// Lower multipliers reduce throughput by increasing the minimum interval
    /// between requests.
    pub(crate) fn apply_multiplier(self, multiplier: f32) -> Self {
        if multiplier <= 0.0 {
            return Self {
                interval_ms: u32::MAX,
                burst: 1,
            };
        }
        let interval_ms = ((self.interval_ms as f32) / multiplier).ceil().max(1.0) as u32;
        let burst = ((self.burst as f32) * multiplier).ceil().max(1.0) as u32;
        Self { interval_ms, burst }
    }
}

/// Mutable, per-identity adaptive state kept in memory.
#[derive(Debug)]
pub(crate) struct AdaptiveState {
    pub(crate) score: u8,
    pub(crate) strikes: u32,
    pub(crate) cooldown_until: Option<Instant>,
    pub(crate) last_seen: Instant,
    pub(crate) last_decay_at: Instant,
}

impl AdaptiveState {
    /// Creates zeroed state for a freshly-seen identity.
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            score: 0,
            strikes: 0,
            cooldown_until: None,
            last_seen: now,
            last_decay_at: now,
        }
    }
}

/// Decision outcome returned by the engine for one request.
pub(crate) enum Decision {
    Allowed(AllowInfo),
    Blocked(BlockInfo),
}

/// Decision payload when a request is allowed.
pub(crate) struct AllowInfo {
    pub(crate) level: PenaltyLevel,
    pub(crate) policy_key: String,
    pub(crate) sensitive: bool,
    pub(crate) retry_after_hint: Option<u64>,
}

/// Decision payload when a request is blocked.
pub(crate) struct BlockInfo {
    pub(crate) retry_after: u64,
    pub(crate) level: PenaltyLevel,
    pub(crate) policy_key: String,
}
