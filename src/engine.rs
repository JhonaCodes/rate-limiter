//! Core decision engine for adaptive rate limiting.
//!
//! Request pipeline:
//! 1. Resolve effective policy from route rules.
//! 2. Load/update per-identity adaptive state.
//! 3. Enforce adaptive limiter for current penalty level.
//! 4. Enforce hard global limiter as safety net.
//! 5. Return `Decision::Allowed` or `Decision::Blocked`.

use crate::types::{
    AdaptiveState, AllowInfo, BlockInfo, Decision, MethodScope, PenaltyLevel, PolicyKey,
    PolicySpec, RouteRule,
};
use actix_web::http::Method;
use governor::clock::Clock;
use governor::{DefaultKeyedRateLimiter, Quota};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DECAY_WINDOW_SECS: u64 = 60;
const DECAY_POINTS: u32 = 10;
const LOCKOUT_BASE_SECS: u64 = 30;
const LOCKOUT_MAX_SECS: u64 = 900;

const HARD_MIN_INTERVAL_MS: u32 = 100;
const HARD_BURST: u32 = 100;

const SCORE_LIGHT_EXCESS: u8 = 10;
const SCORE_HEAVY_EXCESS: u8 = 25;
const SCORE_SENSITIVE_BONUS: u8 = 20;
const SCORE_AUTH_FAILURE_BONUS: u8 = 20;

/// Entries idle longer than this are eligible for eviction.
const EVICTION_IDLE_SECS: u64 = 1800; // 30 minutes
/// Run eviction sweep when the map exceeds this many entries.
const EVICTION_THRESHOLD: usize = 5_000;
/// Minimum interval between eviction sweeps to avoid per-request overhead.
const EVICTION_INTERVAL_SECS: u64 = 120;

pub(crate) const DEFAULT_POLICY_KEY: &str = "default";
type KeyedLimiter = DefaultKeyedRateLimiter<String>;

/// Shared stateful engine used by middleware instances.
///
/// It owns:
/// - in-memory adaptive state map (`states`),
/// - per-policy/per-level keyed limiters (`policy_limiters`),
/// - hard global limiter (`hard_limiter`),
/// - route/policy metadata (`route_rules`, `policy_specs`).
pub(crate) struct RateLimiterInner {
    states: Mutex<HashMap<String, AdaptiveState>>,
    last_eviction: Mutex<Instant>,
    hard_limiter: Arc<KeyedLimiter>,
    policy_specs: HashMap<PolicyKey, PolicySpec>,
    route_rules: Vec<RouteRule>,
    policy_limiters: HashMap<PolicyKey, HashMap<PenaltyLevel, Arc<KeyedLimiter>>>,
}

impl RateLimiterInner {
    /// Builds engine internals from externally provided policy/rule definitions.
    pub(crate) fn new(policy_specs: Vec<PolicySpec>, route_rules: Vec<RouteRule>) -> Self {
        let mut specs_map = HashMap::new();
        let mut policy_limiters = HashMap::new();

        for spec in policy_specs {
            let key = spec.key.clone();
            let mut by_level = HashMap::new();
            for level in [
                PenaltyLevel::L0,
                PenaltyLevel::L1,
                PenaltyLevel::L2,
                PenaltyLevel::L3,
                PenaltyLevel::L4,
            ] {
                let profile = spec.profile_at_level(level);
                by_level.insert(
                    level,
                    Arc::new(build_limiter(profile.interval_ms, profile.burst)),
                );
            }
            policy_limiters.insert(key.clone(), by_level);
            specs_map.insert(key, spec);
        }

        Self {
            states: Mutex::new(HashMap::new()),
            last_eviction: Mutex::new(Instant::now()),
            hard_limiter: Arc::new(build_limiter(HARD_MIN_INTERVAL_MS, HARD_BURST)),
            policy_specs: specs_map,
            route_rules,
            policy_limiters,
        }
    }

    /// Resolves which policy applies to the incoming request.
    ///
    /// Matching is prefix-based and method-scope-aware. If no rule matches,
    /// the `default` policy is used.
    pub(crate) fn classify_policy(&self, method: &Method, path: &str) -> PolicySpec {
        for rule in &self.route_rules {
            if !method_matches(rule.method_scope, method) {
                continue;
            }
            if rule.prefixes.iter().any(|prefix| path.starts_with(prefix)) {
                if let Some(spec) = self.policy_specs.get(&rule.policy_key) {
                    return spec.clone();
                }
            }
        }

        self.policy_specs
            .get(DEFAULT_POLICY_KEY)
            .cloned()
            .unwrap_or_else(|| {
                PolicySpec::from_interval_ms(
                    DEFAULT_POLICY_KEY,
                    false,
                    HARD_MIN_INTERVAL_MS,
                    HARD_BURST,
                )
            })
    }

    /// Evaluates request allowance for one identity and one resolved policy.
    ///
    /// Behavior summary:
    /// - applies score decay,
    /// - enforces active cooldown lockout,
    /// - evaluates adaptive level-specific limiter,
    /// - evaluates hard limiter,
    /// - escalates score and lockout when needed.
    pub(crate) fn decide(&self, identity: &str, policy: PolicySpec, now: Instant) -> Decision {
        let mut states = match self.states.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        self.maybe_evict(&mut states, now);

        let state = states
            .entry(identity.to_string())
            .or_insert_with(|| AdaptiveState::new(now));

        apply_decay(state, now);

        if let Some(cooldown_until) = state.cooldown_until {
            if now < cooldown_until {
                let retry_after = cooldown_until
                    .saturating_duration_since(now)
                    .as_secs()
                    .max(1);
                return Decision::Blocked(BlockInfo {
                    retry_after,
                    level: PenaltyLevel::L5,
                    policy_key: policy.key,
                });
            }
        }

        let level = level_for_score(state.score);
        if level == PenaltyLevel::L5 {
            let retry_after = self.apply_lockout(state, now).as_secs().max(1);
            return Decision::Blocked(BlockInfo {
                retry_after,
                level,
                policy_key: policy.key,
            });
        }

        let policy_limiter = self
            .policy_limiters
            .get(&policy.key)
            .or_else(|| self.policy_limiters.get(DEFAULT_POLICY_KEY))
            .and_then(|m| m.get(&level))
            .expect("policy limiter must exist");

        if let Err(not_until) = policy_limiter.check_key(&identity.to_string()) {
            bump_score(state, policy.sensitive, SCORE_LIGHT_EXCESS);
            let retry_after = not_until
                .wait_time_from(policy_limiter.clock().now())
                .as_secs()
                .max(1);
            let new_level = level_for_score(state.score);
            if new_level == PenaltyLevel::L5 {
                let lockout = self.apply_lockout(state, now);
                return Decision::Blocked(BlockInfo {
                    retry_after: lockout.as_secs().max(retry_after),
                    level: PenaltyLevel::L5,
                    policy_key: policy.key,
                });
            }
            return Decision::Blocked(BlockInfo {
                retry_after,
                level: new_level,
                policy_key: policy.key,
            });
        }

        if let Err(not_until) = self.hard_limiter.check_key(&identity.to_string()) {
            bump_score(state, policy.sensitive, SCORE_HEAVY_EXCESS);
            let retry_after = not_until
                .wait_time_from(self.hard_limiter.clock().now())
                .as_secs()
                .max(1);
            let new_level = level_for_score(state.score);
            if new_level == PenaltyLevel::L5 {
                let lockout = self.apply_lockout(state, now);
                return Decision::Blocked(BlockInfo {
                    retry_after: lockout.as_secs().max(retry_after),
                    level: PenaltyLevel::L5,
                    policy_key: policy.key,
                });
            }
            return Decision::Blocked(BlockInfo {
                retry_after,
                level: new_level,
                policy_key: policy.key,
            });
        }

        state.last_seen = now;
        Decision::Allowed(AllowInfo {
            level,
            policy_key: policy.key,
            sensitive: policy.sensitive,
            retry_after_hint: None,
        })
    }

    /// Applies additional penalties for sensitive-policy auth-style failures.
    pub(crate) fn bump_auth_failure(&self, identity: &str, policy_key: &str) {
        let now = Instant::now();
        let mut states = match self.states.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let sensitive = self
            .policy_specs
            .get(policy_key)
            .map(|p| p.sensitive)
            .unwrap_or(false);

        let state = states
            .entry(identity.to_string())
            .or_insert_with(|| AdaptiveState::new(now));

        apply_decay(state, now);
        bump_score(state, sensitive, SCORE_AUTH_FAILURE_BONUS);
        if level_for_score(state.score) == PenaltyLevel::L5 {
            let _ = self.apply_lockout(state, now);
        }
        state.last_seen = now;
    }

    /// Evicts stale entries when the map exceeds `EVICTION_THRESHOLD` and enough
    /// time has passed since the last sweep to avoid per-request overhead.
    fn maybe_evict(&self, states: &mut HashMap<String, AdaptiveState>, now: Instant) {
        if states.len() <= EVICTION_THRESHOLD {
            return;
        }

        let mut last = match self.last_eviction.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if now.duration_since(*last).as_secs() < EVICTION_INTERVAL_SECS {
            return;
        }

        let idle_limit = Duration::from_secs(EVICTION_IDLE_SECS);
        let before = states.len();
        states.retain(|_, s| now.duration_since(s.last_seen) < idle_limit);
        let evicted = before - states.len();
        if evicted > 0 {
            log::info!(
                "🧹 Rate-limiter eviction: removed {} stale entries ({} remaining)",
                evicted,
                states.len()
            );
        }
        *last = now;
    }

    /// Sets/extends cooldown lockout based on strike count.
    fn apply_lockout(&self, state: &mut AdaptiveState, now: Instant) -> Duration {
        state.strikes = state.strikes.saturating_add(1);
        let secs = lockout_secs(state.strikes);
        let duration = Duration::from_secs(secs);
        state.cooldown_until = Some(now + duration);
        duration
    }
}

/// Checks whether a rule's method scope matches the current request method.
pub(crate) fn method_matches(scope: MethodScope, method: &Method) -> bool {
    match scope {
        MethodScope::Any => true,
        MethodScope::MutatingOnly => {
            matches!(
                *method,
                Method::POST | Method::PUT | Method::PATCH | Method::DELETE
            )
        }
    }
}

/// Creates a keyed token-bucket limiter for a given `(interval_ms, burst)` profile.
fn build_limiter(interval_ms: u32, burst: u32) -> KeyedLimiter {
    let interval_ms = interval_ms.max(1);
    let burst = burst.max(1);
    let period = Duration::from_millis(interval_ms as u64);
    let quota = Quota::with_period(period)
        .expect("interval_ms must produce a valid non-zero quota period")
        .allow_burst(NonZeroU32::new(burst).expect("burst is validated as non-zero"));
    KeyedLimiter::keyed(quota)
}

/// Decays score over time windows and clears cooldown when severity drops.
fn apply_decay(state: &mut AdaptiveState, now: Instant) {
    let window = Duration::from_secs(DECAY_WINDOW_SECS);
    if now <= state.last_decay_at {
        return;
    }

    let elapsed = now.duration_since(state.last_decay_at);
    let windows = elapsed.as_secs() / DECAY_WINDOW_SECS;
    if windows == 0 {
        return;
    }

    let decay_total = (windows.saturating_mul(DECAY_POINTS as u64)).min(u8::MAX as u64) as u8;
    state.score = state.score.saturating_sub(decay_total);
    state.last_decay_at += window.saturating_mul(windows.min(u32::MAX as u64) as u32);

    if state.score < 90 {
        state.cooldown_until = None;
    }
}

/// Increases abuse score and applies sensitive-policy bonus when enabled.
fn bump_score(state: &mut AdaptiveState, sensitive: bool, base_points: u8) {
    let mut points = base_points;
    if sensitive {
        points = points.saturating_add(SCORE_SENSITIVE_BONUS);
    }
    state.score = state.score.saturating_add(points).min(100);
}

/// Maps score to penalty level bands.
fn level_for_score(score: u8) -> PenaltyLevel {
    match score {
        0..=19 => PenaltyLevel::L0,
        20..=39 => PenaltyLevel::L1,
        40..=59 => PenaltyLevel::L2,
        60..=79 => PenaltyLevel::L3,
        80..=89 => PenaltyLevel::L4,
        _ => PenaltyLevel::L5,
    }
}

/// Computes exponential lockout seconds with a hard cap.
fn lockout_secs(strikes: u32) -> u64 {
    let exponent = strikes.saturating_sub(1).min(20);
    let secs = LOCKOUT_BASE_SECS.saturating_mul(1u64 << exponent);
    secs.min(LOCKOUT_MAX_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockout_is_capped() {
        assert_eq!(lockout_secs(1), 30);
        assert_eq!(lockout_secs(2), 60);
        assert_eq!(lockout_secs(3), 120);
        assert_eq!(lockout_secs(20), 900);
    }

    #[test]
    fn method_scope_mutating_only() {
        assert!(method_matches(MethodScope::MutatingOnly, &Method::POST));
        assert!(!method_matches(MethodScope::MutatingOnly, &Method::GET));
    }
}
