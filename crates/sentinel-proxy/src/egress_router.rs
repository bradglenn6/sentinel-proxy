use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Circuit breaker state encoded as an atomic `u8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum BreakerState {
    Closed = 0,
    Open = 1,
    HalfOpen = 2,
}

impl BreakerState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Closed,
            1 => Self::Open,
            2 => Self::HalfOpen,
            _ => Self::Open,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::Open => "OPEN",
            Self::HalfOpen => "HALF_OPEN",
        }
    }
}

/// Configuration for an individual `EgressBreaker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakerConfig {
    /// Sliding reset window for request/failure counts.
    pub window: Duration,
    /// Minimum requests in the current window before evaluating error rate.
    pub min_requests: u32,
    /// Failure ratio threshold (e.g., 0.25 = 25%) to trip the breaker.
    pub error_rate_threshold: f64,
    /// Consecutive failures that trip the breaker immediately.
    pub consecutive_failure_threshold: u32,
    /// Time-to-first-token SLA in milliseconds; breaches count as failures.
    pub ttft_sla_ms: u64,
    /// Time spent in `Open` before allowing `HalfOpen` probes.
    pub cooldown: Duration,
    /// Maximum concurrent probe requests allowed in `HalfOpen`.
    pub max_half_open_probes: u32,
    /// Successful probes required in `HalfOpen` to return to `Closed`.
    pub half_open_success_threshold: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(30),
            min_requests: 5,
            error_rate_threshold: 0.25,
            consecutive_failure_threshold: 5,
            ttft_sla_ms: 2_500,
            cooldown: Duration::from_secs(30),
            max_half_open_probes: 2,
            half_open_success_threshold: 2,
        }
    }
}

/// Owned, lock-free snapshot of a single breaker for `/healthz`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakerSnapshot {
    pub state: BreakerState,
    pub window_requests: u32,
    pub window_failures: u32,
    pub consecutive_failures: u32,
    pub half_open_inflight: u32,
    pub half_open_successes: u32,
    pub total_requests: u64,
    pub total_failures: u64,
    pub total_rejections: u64,
}

/// Lock-free atomic circuit breaker for outbound LLM provider routes.
pub struct EgressBreaker {
    config: BreakerConfig,
    epoch: Instant,
    state: AtomicU8,
    window_start_ms: AtomicU64,
    window_requests: AtomicU32,
    window_failures: AtomicU32,
    consecutive_failures: AtomicU32,
    opened_at_ms: AtomicU64,
    half_open_inflight: AtomicU32,
    half_open_successes: AtomicU32,
    total_requests: AtomicU64,
    total_failures: AtomicU64,
    total_rejections: AtomicU64,
}

impl EgressBreaker {
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            epoch: Instant::now(),
            state: AtomicU8::new(BreakerState::Closed as u8),
            window_start_ms: AtomicU64::new(0),
            window_requests: AtomicU32::new(0),
            window_failures: AtomicU32::new(0),
            consecutive_failures: AtomicU32::new(0),
            opened_at_ms: AtomicU64::new(0),
            half_open_inflight: AtomicU32::new(0),
            half_open_successes: AtomicU32::new(0),
            total_requests: AtomicU64::new(0),
            total_failures: AtomicU64::new(0),
            total_rejections: AtomicU64::new(0),
        }
    }

    #[inline]
    fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Attempt to acquire a request permit.
    /// Returns `None` when the circuit is `Open` or `HalfOpen` probe slots are saturated.
    pub fn try_acquire(self: &Arc<Self>) -> Option<PermitGuard> {
        let now_ms = self.elapsed_ms();

        loop {
            match BreakerState::from_u8(self.state.load(Ordering::Acquire)) {
                BreakerState::Closed => {
                    self.roll_window_if_expired(now_ms);
                    self.total_requests.fetch_add(1, Ordering::Relaxed);
                    return Some(PermitGuard {
                        breaker: Arc::clone(self),
                        is_probe: false,
                        completed: false,
                    });
                }
                BreakerState::Open => {
                    let opened_at = self.opened_at_ms.load(Ordering::Acquire);
                    let cooldown_ms = self.config.cooldown.as_millis() as u64;
                    if now_ms.saturating_sub(opened_at) < cooldown_ms {
                        self.total_rejections.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }

                    if self
                        .state
                        .compare_exchange(
                            BreakerState::Open as u8,
                            BreakerState::HalfOpen as u8,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        self.half_open_successes.store(0, Ordering::Release);
                        self.half_open_inflight.store(1, Ordering::Release);
                        self.total_requests.fetch_add(1, Ordering::Relaxed);
                        return Some(PermitGuard {
                            breaker: Arc::clone(self),
                            is_probe: true,
                            completed: false,
                        });
                    }
                }
                BreakerState::HalfOpen => {
                    let max_probes = self.config.max_half_open_probes;
                    let mut inflight = self.half_open_inflight.load(Ordering::Acquire);

                    loop {
                        if inflight >= max_probes {
                            self.total_rejections.fetch_add(1, Ordering::Relaxed);
                            return None;
                        }
                        match self.half_open_inflight.compare_exchange_weak(
                            inflight,
                            inflight + 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                self.total_requests.fetch_add(1, Ordering::Relaxed);
                                return Some(PermitGuard {
                                    breaker: Arc::clone(self),
                                    is_probe: true,
                                    completed: false,
                                });
                            }
                            Err(actual) => {
                                if BreakerState::from_u8(self.state.load(Ordering::Acquire))
                                    != BreakerState::HalfOpen
                                {
                                    break;
                                }
                                inflight = actual;
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn ttft_sla(&self) -> Duration {
        Duration::from_millis(self.config.ttft_sla_ms)
    }

    pub fn current_state(&self) -> BreakerState {
        BreakerState::from_u8(self.state.load(Ordering::Acquire))
    }

    pub fn health_snapshot(&self) -> BreakerSnapshot {
        BreakerSnapshot {
            state: BreakerState::from_u8(self.state.load(Ordering::Relaxed)),
            window_requests: self.window_requests.load(Ordering::Relaxed),
            window_failures: self.window_failures.load(Ordering::Relaxed),
            consecutive_failures: self.consecutive_failures.load(Ordering::Relaxed),
            half_open_inflight: self.half_open_inflight.load(Ordering::Relaxed),
            half_open_successes: self.half_open_successes.load(Ordering::Relaxed),
            total_requests: self.total_requests.load(Ordering::Relaxed),
            total_failures: self.total_failures.load(Ordering::Relaxed),
            total_rejections: self.total_rejections.load(Ordering::Relaxed),
        }
    }

    fn roll_window_if_expired(&self, now_ms: u64) {
        let window_ms = self.config.window.as_millis() as u64;
        let start = self.window_start_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(start) >= window_ms {
            if self
                .window_start_ms
                .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.window_requests.store(0, Ordering::Release);
                self.window_failures.store(0, Ordering::Release);
            }
        }
    }

    fn record_success(&self, is_probe: bool) {
        let now_ms = self.elapsed_ms();
        self.consecutive_failures.store(0, Ordering::Release);

        if is_probe {
            if BreakerState::from_u8(self.state.load(Ordering::Acquire)) == BreakerState::HalfOpen {
                let successes = self.half_open_successes.fetch_add(1, Ordering::AcqRel) + 1;
                if successes >= self.config.half_open_success_threshold {
                    self.transition_to_closed(now_ms);
                }
            }
            return;
        }

        self.roll_window_if_expired(now_ms);
        self.window_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn record_failure(&self, is_probe: bool) {
        let now_ms = self.elapsed_ms();
        self.total_failures.fetch_add(1, Ordering::Relaxed);

        if is_probe {
            self.transition_to_open(now_ms);
            return;
        }

        self.roll_window_if_expired(now_ms);
        let reqs = self.window_requests.fetch_add(1, Ordering::AcqRel) + 1;
        let fails = self.window_failures.fetch_add(1, Ordering::AcqRel) + 1;
        let consec = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;

        let consec_tripped = consec >= self.config.consecutive_failure_threshold;
        let ratio_tripped = reqs >= self.config.min_requests
            && (fails as f64 / reqs as f64) >= self.config.error_rate_threshold;

        if consec_tripped || ratio_tripped {
            self.transition_to_open(now_ms);
        }
    }

    fn release_half_open_slot(&self) {
        let _ = self.half_open_inflight.fetch_update(
            Ordering::AcqRel,
            Ordering::Relaxed,
            |current| Some(current.saturating_sub(1)),
        );
    }

    fn transition_to_open(&self, now_ms: u64) {
        self.opened_at_ms.store(now_ms, Ordering::Release);
        self.half_open_successes.store(0, Ordering::Release);
        self.state
            .store(BreakerState::Open as u8, Ordering::Release);
    }

    fn transition_to_closed(&self, now_ms: u64) {
        self.window_start_ms.store(now_ms, Ordering::Release);
        self.window_requests.store(0, Ordering::Release);
        self.window_failures.store(0, Ordering::Release);
        self.consecutive_failures.store(0, Ordering::Release);
        self.half_open_successes.store(0, Ordering::Release);
        self.state
            .store(BreakerState::Closed as u8, Ordering::Release);
    }
}

/// RAII guard returned by [`EgressBreaker::try_acquire`].
/// Automatically releases `half_open_inflight` on `Drop`.
pub struct PermitGuard {
    breaker: Arc<EgressBreaker>,
    is_probe: bool,
    completed: bool,
}

impl PermitGuard {
    pub fn record_success(mut self) {
        if !self.completed {
            self.breaker.record_success(self.is_probe);
            self.completed = true;
        }
    }

    pub fn record_failure(mut self) {
        if !self.completed {
            self.breaker.record_failure(self.is_probe);
            self.completed = true;
        }
    }
}

impl Drop for PermitGuard {
    fn drop(&mut self) {
        if self.is_probe {
            self.breaker.release_half_open_slot();
        }
    }
}

/// Upstream model provider identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Gemini,
    Radium,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::Radium => "radium",
        }
    }
}

/// Logical model aliases exposed by `sentinel-proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModelAlias {
    #[serde(rename = "zl-reasoning")]
    ZlReasoning,
    #[serde(rename = "zl-fast")]
    ZlFast,
    #[serde(rename = "zl-batch")]
    ZlBatch,
}

impl ModelAlias {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ZlReasoning => "zl-reasoning",
            Self::ZlFast => "zl-fast",
            Self::ZlBatch => "zl-batch",
        }
    }
}

/// Concrete upstream provider endpoint paired with its own breaker.
#[derive(Clone)]
pub struct ProviderTarget {
    pub provider: ProviderKind,
    pub model: String,
    pub endpoint_url: String,
    pub api_key: String,
    pub timeout: Duration,
    pub breaker: Arc<EgressBreaker>,
}

/// Primary + fallback target pair for a logical `ModelAlias`.
#[derive(Clone)]
pub struct RoutePair {
    pub primary: ProviderTarget,
    pub fallback: ProviderTarget,
}

/// Dispatch result returned by [`EgressRouter::dispatch`].
pub struct DispatchOutcome {
    pub status: u16,
    pub body: Vec<u8>,
    pub provider: ProviderKind,
    #[allow(dead_code)]
    pub model: String,
    pub fallback_triggered: bool,
    pub breaker_state: BreakerState,
    pub ttft_ms: u64,
}

/// Error returned when an alias is unconfigured or both breakers fail/reject.
#[derive(Debug)]
pub enum DispatchError {
    UnknownAlias(ModelAlias),
    AllCircuitsOpen(ModelAlias),
    Upstream(String),
}

impl std::fmt::Display for DispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownAlias(alias) => {
                write!(f, "no route configured for alias {}", alias.as_str())
            }
            Self::AllCircuitsOpen(alias) => {
                write!(f, "all egress breakers open for alias {}", alias.as_str())
            }
            Self::Upstream(msg) => write!(f, "upstream dispatch failed: {msg}"),
        }
    }
}

impl std::error::Error for DispatchError {}

/// Owned snapshot of a single alias route pair for `/healthz`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteHealthSnapshot {
    pub alias: String,
    pub primary_provider: ProviderKind,
    pub primary_model: String,
    pub primary: BreakerSnapshot,
    pub fallback_provider: ProviderKind,
    pub fallback_model: String,
    pub fallback: BreakerSnapshot,
}

/// Top-level `/healthz` snapshot for all configured egress routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressHealthSnapshot {
    pub routes: Vec<RouteHealthSnapshot>,
}

/// Multi-provider egress router with independent primary/fallback breakers per alias.
pub struct EgressRouter {
    client: Client,
    routes: HashMap<ModelAlias, RoutePair>,
}

impl EgressRouter {
    pub fn new(routes: HashMap<ModelAlias, RoutePair>) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .pool_max_idle_per_host(16)
            .connect_timeout(Duration::from_secs(5))
            .build()?;

        Ok(Self { client, routes })
    }

    /// Send `body` to the primary provider for `alias`, failing over to the fallback on
    /// open circuit, transport error, 429/5xx response, or TTFT SLA breach.
    pub async fn dispatch(
        &self,
        alias: ModelAlias,
        body: &[u8],
    ) -> Result<DispatchOutcome, DispatchError> {
        let pair = self
            .routes
            .get(&alias)
            .ok_or(DispatchError::UnknownAlias(alias))?;

        let candidates = [(&pair.primary, false), (&pair.fallback, true)];
        let mut last_err: Option<DispatchError> = None;

        for (target, fallback_triggered) in candidates {
            let Some(permit) = target.breaker.try_acquire() else {
                continue;
            };

            let started = Instant::now();
            let req = self
                .client
                .post(&target.endpoint_url)
                .header("content-type", "application/json")
                .bearer_auth(&target.api_key)
                .timeout(target.timeout)
                .body(body.to_vec());

            match req.send().await {
                Ok(resp) => {
                    let ttft = started.elapsed();
                    let status = resp.status();
                    let server_or_limit_err = status.is_server_error() || status.as_u16() == 429;

                    if server_or_limit_err || ttft > target.breaker.ttft_sla() {
                        permit.record_failure();
                        last_err = Some(DispatchError::Upstream(format!(
                            "{}/{} returned {} in {}ms",
                            target.provider.as_str(),
                            target.model,
                            status,
                            ttft.as_millis()
                        )));
                        continue;
                    }

                    let body_bytes = match resp.bytes().await {
                        Ok(bytes) => bytes.to_vec(),
                        Err(err) => {
                            permit.record_failure();
                            last_err = Some(DispatchError::Upstream(format!(
                                "{}/{} body read error: {err}",
                                target.provider.as_str(),
                                target.model
                            )));
                            continue;
                        }
                    };

                    permit.record_success();
                    return Ok(DispatchOutcome {
                        status: status.as_u16(),
                        body: body_bytes,
                        provider: target.provider,
                        model: target.model.clone(),
                        fallback_triggered,
                        breaker_state: target.breaker.current_state(),
                        ttft_ms: ttft.as_millis() as u64,
                    });
                }
                Err(err) => {
                    permit.record_failure();
                    last_err = Some(DispatchError::Upstream(format!(
                        "{}/{} transport error: {err}",
                        target.provider.as_str(),
                        target.model
                    )));
                }
            }
        }

        Err(last_err.unwrap_or(DispatchError::AllCircuitsOpen(alias)))
    }

    /// Owned, lock-free snapshot of all alias breakers for `/healthz`.
    pub fn health_snapshot(&self) -> EgressHealthSnapshot {
        let mut routes: Vec<RouteHealthSnapshot> = self
            .routes
            .iter()
            .map(|(alias, pair)| RouteHealthSnapshot {
                alias: alias.as_str().to_string(),
                primary_provider: pair.primary.provider,
                primary_model: pair.primary.model.clone(),
                primary: pair.primary.breaker.health_snapshot(),
                fallback_provider: pair.fallback.provider,
                fallback_model: pair.fallback.model.clone(),
                fallback: pair.fallback.breaker.health_snapshot(),
            })
            .collect();

        routes.sort_by(|a, b| a.alias.cmp(&b.alias));
        EgressHealthSnapshot { routes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> BreakerConfig {
        BreakerConfig {
            window: Duration::from_secs(30),
            min_requests: 4,
            error_rate_threshold: 0.25,
            consecutive_failure_threshold: 3,
            ttft_sla_ms: 250,
            cooldown: Duration::from_millis(40),
            max_half_open_probes: 2,
            half_open_success_threshold: 2,
        }
    }

    #[test]
    fn closed_to_open_on_consecutive_failures() {
        let breaker = Arc::new(EgressBreaker::new(test_config()));

        for _ in 0..3 {
            breaker.try_acquire().unwrap().record_failure();
        }

        assert_eq!(breaker.current_state(), BreakerState::Open);
        assert!(breaker.try_acquire().is_none());
    }

    #[test]
    fn open_to_half_open_to_closed_via_permit_guard() {
        let breaker = Arc::new(EgressBreaker::new(test_config()));

        for _ in 0..3 {
            breaker.try_acquire().unwrap().record_failure();
        }
        std::thread::sleep(Duration::from_millis(55));

        let p1 = breaker.try_acquire().expect("first probe allowed");
        let p2 = breaker.try_acquire().expect("second probe allowed");
        assert!(breaker.try_acquire().is_none());

        p1.record_success();
        assert_eq!(breaker.current_state(), BreakerState::HalfOpen);

        p2.record_success();
        assert_eq!(breaker.current_state(), BreakerState::Closed);
        assert_eq!(breaker.health_snapshot().half_open_inflight, 0);
    }

    #[test]
    fn dropped_probe_releases_half_open_slot() {
        let breaker = Arc::new(EgressBreaker::new(test_config()));

        for _ in 0..3 {
            breaker.try_acquire().unwrap().record_failure();
        }
        std::thread::sleep(Duration::from_millis(55));

        {
            let probe = breaker.try_acquire().expect("probe acquired");
            assert_eq!(breaker.health_snapshot().half_open_inflight, 1);
            drop(probe);
        }

        assert_eq!(breaker.health_snapshot().half_open_inflight, 0);
    }
}