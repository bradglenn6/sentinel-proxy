use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode};
use serde::Serialize;

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelAlias {
    ZlReasoning,
    ZlFast,
    ZlBatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Gemini,
    Radium,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::Gemini => "gemini",
            ProviderKind::Radium => "radium",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    fn from_u8(v: u8) -> Self {
        match v {
            STATE_OPEN => BreakerState::Open,
            STATE_HALF_OPEN => BreakerState::HalfOpen,
            _ => BreakerState::Closed,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BreakerState::Closed => "CLOSED",
            BreakerState::Open => "OPEN",
            BreakerState::HalfOpen => "HALF_OPEN",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BreakerConfig {
    pub window_ms: u64,
    pub min_requests: u32,
    pub error_rate_threshold: f64,
    pub consecutive_failures: u32,
    pub ttft_sla_ms: u64,
    pub cooldown_ms: u64,
    pub half_open_probes: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            window_ms: 30_000,
            min_requests: 5,
            error_rate_threshold: 0.25,
            consecutive_failures: 5,
            ttft_sla_ms: 2_500,
            cooldown_ms: 30_000,
            half_open_probes: 2,
        }
    }
}

/// RAII permit guard that releases a HALF_OPEN probe slot on drop or completion.
pub struct PermitGuard<'a> {
    breaker: &'a EgressBreaker,
    pub state: BreakerState,
    released: bool,
}

impl<'a> PermitGuard<'a> {
    pub fn record_success(mut self, now: u64, ttft_ms: u64) {
        self.release_half_open();
        self.breaker.record_success_inner(now, ttft_ms, self.state);
    }

    pub fn record_failure(mut self, now: u64, trippable: bool) {
        self.release_half_open();
        self.breaker.record_failure_inner(now, trippable, self.state);
    }

    fn release_half_open(&mut self) {
        if !self.released && self.state == BreakerState::HalfOpen {
            self.released = true;
            let _ = self.breaker.half_open_inflight.fetch_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |v| Some(v.saturating_sub(1)),
            );
        }
    }
}

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        self.release_half_open();
    }
}

/// Lock-free per-(provider, tier) circuit breaker.
pub struct EgressBreaker {
    cfg: BreakerConfig,
    state: AtomicU8,
    consecutive_failures: AtomicU32,
    window_start_ms: AtomicU64,
    window_total: AtomicU32,
    window_failures: AtomicU32,
    opened_at_ms: AtomicU64,
    half_open_inflight: AtomicU32,
    half_open_successes: AtomicU32,
}

impl EgressBreaker {
    pub fn new(cfg: BreakerConfig) -> Self {
        Self {
            cfg,
            state: AtomicU8::new(STATE_CLOSED),
            consecutive_failures: AtomicU32::new(0),
            window_start_ms: AtomicU64::new(now_ms()),
            window_total: AtomicU32::new(0),
            window_failures: AtomicU32::new(0),
            opened_at_ms: AtomicU64::new(0),
            half_open_inflight: AtomicU32::new(0),
            half_open_successes: AtomicU32::new(0),
        }
    }

    pub fn state(&self) -> BreakerState {
        BreakerState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Attempt to acquire an execution permit.
    /// Returns Ok(PermitGuard) if allowed, or Err(BreakerState) if fast-failed.
    pub fn try_acquire(&self, now: u64) -> Result<PermitGuard<'_>, BreakerState> {
        match self.state.load(Ordering::Acquire) {
            STATE_CLOSED => Ok(PermitGuard {
                breaker: self,
                state: BreakerState::Closed,
                released: false,
            }),
            STATE_OPEN => {
                let opened = self.opened_at_ms.load(Ordering::Acquire);
                if now.saturating_sub(opened) >= self.cfg.cooldown_ms {
                    // Race to transition OPEN -> HALF_OPEN.
                    // Counters were already zeroed inside trip() before state became OPEN.
                    if self
                        .state
                        .compare_exchange(
                            STATE_OPEN,
                            STATE_HALF_OPEN,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        self.half_open_inflight.fetch_add(1, Ordering::AcqRel);
                        return Ok(PermitGuard {
                            breaker: self,
                            state: BreakerState::HalfOpen,
                            released: false,
                        });
                    }
                }
                Err(BreakerState::Open)
            }
            STATE_HALF_OPEN => {
                // Allow up to `half_open_probes` concurrent canary requests.
                let mut current = self.half_open_inflight.load(Ordering::Acquire);
                while current < self.cfg.half_open_probes {
                    match self.half_open_inflight.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            return Ok(PermitGuard {
                                breaker: self,
                                state: BreakerState::HalfOpen,
                                released: false,
                            })
                        }
                        Err(actual) => current = actual,
                    }
                }
                Err(BreakerState::HalfOpen)
            }
            _ => Err(BreakerState::Open),
        }
    }

    fn record_success_inner(&self, now: u64, ttft_ms: u64, permit_state: BreakerState) {
        // Treat TTFT SLA breaches as soft failures.
        if ttft_ms > self.cfg.ttft_sla_ms {
            self.record_failure_inner(now, true, permit_state);
            return;
        }

        self.maybe_roll_window(now);
        self.window_total.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Release);

        if permit_state == BreakerState::HalfOpen {
            let successes = self.half_open_successes.fetch_add(1, Ordering::AcqRel) + 1;
            if successes >= self.cfg.half_open_probes {
                // Recovery verified: close breaker and reset window.
                self.state.store(STATE_CLOSED, Ordering::Release);
                self.window_start_ms.store(now, Ordering::Release);
                self.window_total.store(0, Ordering::Release);
                self.window_failures.store(0, Ordering::Release);
            }
        }
    }

    fn record_failure_inner(&self, now: u64, trippable: bool, permit_state: BreakerState) {
        if !trippable {
            return;
        }

        if permit_state == BreakerState::HalfOpen {
            self.trip(now);
            return;
        }

        self.maybe_roll_window(now);
        let total = self.window_total.fetch_add(1, Ordering::Relaxed) + 1;
        let fails = self.window_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let consec = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;

        let rate_breached = total >= self.cfg.min_requests
            && (fails as f64 / total as f64) >= self.cfg.error_rate_threshold;

        if consec >= self.cfg.consecutive_failures || rate_breached {
            self.trip(now);
        }
    }

    fn trip(&self, now: u64) {
        self.half_open_successes.store(0, Ordering::Release);
        self.half_open_inflight.store(0, Ordering::Release);
        self.opened_at_ms.store(now, Ordering::Release);
        self.state.store(STATE_OPEN, Ordering::Release);
        self.consecutive_failures.store(0, Ordering::Release);
    }

    fn maybe_roll_window(&self, now: u64) {
        let start = self.window_start_ms.load(Ordering::Acquire);
        if now.saturating_sub(start) >= self.cfg.window_ms
            && self
                .window_start_ms
                .compare_exchange(start, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.window_total.store(0, Ordering::Relaxed);
            self.window_failures.store(0, Ordering::Relaxed);
        }
    }
}

#[derive(Clone)]
pub struct ProviderTarget {
    pub provider: ProviderKind,
    pub model: String,
    pub endpoint_url: String,
    pub api_key: String,
    pub timeout: Duration,
    pub breaker: Arc<EgressBreaker>,
}

pub struct RoutePair {
    pub primary: ProviderTarget,
    pub fallback: ProviderTarget,
}

#[derive(Debug)]
pub struct EgressResponse {
    pub status: StatusCode,
    pub body: bytes::Bytes,
    pub provider: ProviderKind,
    pub fallback_triggered: bool,
    pub breaker_state: BreakerState,
    pub ttft_ms: u64,
}

#[derive(Debug)]
pub enum EgressError {
    UnknownAlias(ModelAlias),
    AllProvidersExhausted(String),
}

impl std::fmt::Display for EgressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EgressError::UnknownAlias(alias) => write!(f, "unknown model alias: {:?}", alias),
            EgressError::AllProvidersExhausted(reason) => {
                write!(f, "all providers exhausted: {}", reason)
            }
        }
    }
}

impl std::error::Error for EgressError {}

#[derive(Debug, Serialize)]
pub struct TargetHealth {
    pub provider: ProviderKind,
    pub model: String,
    pub state: &'static str,
    pub consecutive_failures: u32,
    pub window_failures: u32,
    pub window_total: u32,
}

#[derive(Debug, Serialize)]
pub struct RouteHealth {
    pub primary: TargetHealth,
    pub fallback: TargetHealth,
}

pub struct EgressRouter {
    client: Client,
    routes: HashMap<ModelAlias, RoutePair>,
}

impl EgressRouter {
    pub fn new(routes: HashMap<ModelAlias, RoutePair>) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .pool_max_idle_per_host(32)
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;
        Ok(Self { client, routes })
    }

    /// Lock-free snapshot of all configured provider circuit breakers.
    pub fn health_snapshot(&self) -> HashMap<ModelAlias, RouteHealth> {
        self.routes
            .iter()
            .map(|(&alias, pair)| {
                let snapshot_target = |t: &ProviderTarget| TargetHealth {
                    provider: t.provider,
                    model: t.model.clone(),
                    state: t.breaker.state().as_str(),
                    consecutive_failures: t.breaker.consecutive_failures.load(Ordering::Relaxed),
                    window_failures: t.breaker.window_failures.load(Ordering::Relaxed),
                    window_total: t.breaker.window_total.load(Ordering::Relaxed),
                };
                (
                    alias,
                    RouteHealth {
                        primary: snapshot_target(&pair.primary),
                        fallback: snapshot_target(&pair.fallback),
                    },
                )
            })
            .collect()
    }

    /// Dispatches a pre-redacted JSON payload with automatic primary -> fallback failover.
    pub async fn dispatch(
        &self,
        alias: ModelAlias,
        payload: &[u8],
    ) -> Result<EgressResponse, EgressError> {
        let pair = self
            .routes
            .get(&alias)
            .ok_or(EgressError::UnknownAlias(alias))?;

        let candidates = [(&pair.primary, false), (&pair.fallback, true)];
        let mut last_err = String::from("no providers attempted");

        for (target, is_fallback) in candidates {
            let now = now_ms();
            let permit = match target.breaker.try_acquire(now) {
                Ok(p) => p,
                Err(state) => {
                    last_err = format!(
                        "{} skipped (breaker {})",
                        target.provider.as_str(),
                        state.as_str()
                    );
                    continue;
                }
            };
            let permit_state = permit.state;

            let start = Instant::now();
            let req = self.build_request(target, payload);

            match req.send().await {
                Ok(resp) => {
                    let ttft_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status();

                    if status.is_success() {
                        match resp.bytes().await {
                            Ok(body) => {
                                permit.record_success(now_ms(), ttft_ms);
                                return Ok(EgressResponse {
                                    status,
                                    body,
                                    provider: target.provider,
                                    fallback_triggered: is_fallback,
                                    breaker_state: permit_state,
                                    ttft_ms,
                                });
                            }
                            Err(e) => {
                                permit.record_failure(now_ms(), true);
                                last_err = format!("{} body read error: {}", target.provider.as_str(), e);
                            }
                        }
                    } else if is_trippable_status(status) {
                        permit.record_failure(now_ms(), true);
                        last_err = format!("{} HTTP {}", target.provider.as_str(), status.as_u16());
                    } else {
                        // Client/config error (400/401/403/422): do not trip breaker or fail over.
                        permit.record_failure(now_ms(), false);
                        let body = resp.bytes().await.unwrap_or_default();
                        return Ok(EgressResponse {
                            status,
                            body,
                            provider: target.provider,
                            fallback_triggered: is_fallback,
                            breaker_state: permit_state,
                            ttft_ms,
                        });
                    }
                }
                Err(e) => {
                    permit.record_failure(now_ms(), true);
                    last_err = format!("{} transport error: {}", target.provider.as_str(), e);
                }
            }
        }

        Err(EgressError::AllProvidersExhausted(last_err))
    }

    fn build_request(&self, target: &ProviderTarget, payload: &[u8]) -> reqwest::RequestBuilder {
        let body = match serde_json::from_slice::<serde_json::Value>(payload) {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        "model".to_string(),
                        serde_json::Value::String(target.model.clone()),
                    );
                }
                serde_json::to_vec(&v).unwrap_or_else(|_| payload.to_vec())
            }
            Err(_) => payload.to_vec(),
        };

        let mut req = self
            .client
            .post(&target.endpoint_url)
            .timeout(target.timeout)
            .header("Content-Type", "application/json")
            .body(body);

        req = match target.provider {
            ProviderKind::Gemini => req.header("x-goog-api-key", &target.api_key),
            ProviderKind::Radium => req.bearer_auth(&target.api_key),
        };
        req
    }
}

fn is_trippable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    ) || status.is_server_error()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaker_transitions_closed_open_half_open_closed() {
        let cfg = BreakerConfig {
            consecutive_failures: 2,
            cooldown_ms: 100,
            half_open_probes: 2,
            ..Default::default()
        };
        let b = EgressBreaker::new(cfg);

        let p1 = b.try_acquire(1_000).unwrap();
        assert_eq!(p1.state, BreakerState::Closed);
        p1.record_failure(1_010, true);
        assert_eq!(b.state(), BreakerState::Closed);

        // Second consecutive failure trips to OPEN.
        let p2 = b.try_acquire(1_015).unwrap();
        p2.record_failure(1_020, true);
        assert_eq!(b.state(), BreakerState::Open);
        assert!(matches!(b.try_acquire(1_050), Err(BreakerState::Open)));

        // After cooldown, first caller transitions OPEN -> HALF_OPEN.
        let probe1 = b.try_acquire(1_150).unwrap();
        assert_eq!(probe1.state, BreakerState::HalfOpen);
        let probe2 = b.try_acquire(1_151).unwrap();
        assert_eq!(probe2.state, BreakerState::HalfOpen);
        // Third concurrent probe rejected while 2 are in flight.
        assert!(matches!(b.try_acquire(1_152), Err(BreakerState::HalfOpen)));

        probe1.record_success(1_160, 200);
        assert_eq!(b.state(), BreakerState::HalfOpen);
        probe2.record_success(1_170, 220);
        assert_eq!(b.state(), BreakerState::Closed);
    }

    #[test]
    fn dropped_half_open_permit_releases_slot() {
        let cfg = BreakerConfig {
            consecutive_failures: 1,
            cooldown_ms: 100,
            half_open_probes: 1,
            ..Default::default()
        };
        let b = EgressBreaker::new(cfg);

        b.try_acquire(1_000).unwrap().record_failure(1_001, true);
        assert_eq!(b.state(), BreakerState::Open);

        // Simulate client disconnect dropping the future before recording outcome.
        {
            let probe = b.try_acquire(1_200).unwrap();
            assert_eq!(probe.state, BreakerState::HalfOpen);
        }

        assert_eq!(b.half_open_inflight.load(Ordering::Acquire), 0);
        let retry = b.try_acquire(1_205).unwrap();
        assert_eq!(retry.state, BreakerState::HalfOpen);
        retry.record_success(1_210, 100);
        assert_eq!(b.state(), BreakerState::Closed);
    }

    #[test]
    fn stale_closed_permit_does_not_underflow_half_open() {
        let cfg = BreakerConfig {
            consecutive_failures: 1,
            cooldown_ms: 100,
            half_open_probes: 1,
            ..Default::default()
        };
        let b = EgressBreaker::new(cfg);

        let stale = b.try_acquire(1_000).unwrap();
        assert_eq!(stale.state, BreakerState::Closed);

        // Another request trips the breaker and cooldown expires while `stale` is in flight.
        b.try_acquire(1_001).unwrap().record_failure(1_002, true);
        let probe = b.try_acquire(1_200).unwrap();
        assert_eq!(probe.state, BreakerState::HalfOpen);
        assert_eq!(b.half_open_inflight.load(Ordering::Acquire), 1);

        // Stale CLOSED request finishes during HALF_OPEN: must not touch half_open_inflight.
        stale.record_success(1_205, 150);
        assert_eq!(b.half_open_inflight.load(Ordering::Acquire), 1);
        assert_eq!(b.state(), BreakerState::HalfOpen);

        probe.record_success(1_210, 150);
        assert_eq!(b.half_open_inflight.load(Ordering::Acquire), 0);
        assert_eq!(b.state(), BreakerState::Closed);
    }
}