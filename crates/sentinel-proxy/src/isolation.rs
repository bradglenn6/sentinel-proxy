use std::sync::Arc;

use anyhow::Result;
use sentinel_core::telemetry::TelemetryRing;
use sentinel_isolation::protocol::{ToolRequest, ToolResponse};
use tracing::info;

#[cfg(target_os = "linux")]
use std::{
    net::Ipv4Addr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "linux")]
use anyhow::Context;
#[cfg(target_os = "linux")]
use sentinel_core::telemetry::ThreatEvent;
#[cfg(target_os = "linux")]
use sentinel_isolation::{
    bpf_loader::{KernelThreatEvent, SentinelEbpfPlane},
    pool_manager::{FirecrackerPool, PoolConfig},
};
#[cfg(target_os = "linux")]
use tracing::warn;
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use sentinel_isolation::{
    bpf_loader::{KernelThreatEvent, SentinelEbpfPlane},
    pool_manager::{FirecrackerPool, PoolConfig},
};

pub struct IsolationRuntime {
    #[cfg(target_os = "linux")]
    pub pool: Option<Arc<FirecrackerPool>>,
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub ebpf: Option<SentinelEbpfPlane>,
}

impl IsolationRuntime {
    pub async fn init(telemetry_ring: Arc<TelemetryRing>) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = telemetry_ring;
            info!("🧊 sentinel-isolation running in stub mode (non-Linux host)");
            return Ok(Self {});
        }

        #[cfg(target_os = "linux")]
        {
            let enable_isolation = std::env::var("SENTINEL_ISOLATION_ENABLED")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if !enable_isolation {
                info!("🧊 SENTINEL_ISOLATION_ENABLED is unset; skipping eBPF + Firecracker init");
                return Ok(Self {
                    pool: None,
                    ebpf: None,
                });
            }

            // 1. Start Firecracker microVM warm pool
            let artifact_dir = PathBuf::from(
                std::env::var("SENTINEL_FC_ARTIFACTS")
                    .unwrap_or_else(|_| "/var/lib/sentinel/firecracker".to_string()),
            );
            let pool_cfg = PoolConfig {
                firecracker_bin: PathBuf::from(
                    std::env::var("FIRECRACKER_BIN")
                        .unwrap_or_else(|_| "/usr/local/bin/firecracker".to_string()),
                ),
                snapshot_path: artifact_dir.join("vmstate.bin"),
                mem_file_path: artifact_dir.join("mem.bin"),
                runtime_dir: PathBuf::from("/run/sentinel/firecracker"),
                pool_size: std::env::var("SENTINEL_FC_POOL_SIZE")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(4),
                cid_start: 100,
            };

            let pool = FirecrackerPool::new(pool_cfg)
                .await
                .context("initialize FirecrackerPool")?;

            // 2. Attach eBPF sockmap + BPF LSM egress enforcement
            let bpf_dir = PathBuf::from(
                std::env::var("SENTINEL_BPF_DIR")
                    .unwrap_or_else(|_| "/usr/lib/sentinel/bpf".to_string()),
            );
            let allowed_cidrs = parse_egress_allowlist();
            let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<KernelThreatEvent>(1024);

            let ebpf = SentinelEbpfPlane::load_and_attach(
                &bpf_dir.join("sockmap_splice.bpf.o"),
                &bpf_dir.join("egress_lsm.bpf.o"),
                &allowed_cidrs,
                ev_tx,
            )
            .context("load and attach SentinelEbpfPlane")?;

            // 3. Forward kernel RingBuf events into sentinel_core::telemetry::TelemetryRing
            tokio::spawn(async move {
                while let Some(kev) = ev_rx.recv().await {
                    let timestamp_ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64;

                    // vector_type: 4 = kernel sockmap secret leak, 5 = BPF LSM egress block
                    let (status_code, threat_score_bps, vector_type) = match kev.event_type {
                        1 => (499, 10_000, 4),
                        2 => (403, 9_500, 5),
                        _ => (403, 7_500, 5),
                    };

                    telemetry_ring.emit(ThreatEvent {
                        timestamp_ns,
                        latency_ns: 0,
                        status_code,
                        rule_id: kev.rule_id,
                        threat_score_bps,
                        vector_type,
                        _pad: 0,
                        src_ip_hash: kev.src_ip,
                        region_asn: ((kev.dst_port as u64) << 32) | (kev.dst_ip as u64),
                    });
                }
            });

            info!("🛡️  Sentinel eBPF data plane + Firecracker warm pool active");
            Ok(Self {
                pool: Some(pool),
                ebpf: Some(ebpf),
            })
        }
    }

    pub async fn execute_tool(&self, req: ToolRequest) -> Result<ToolResponse> {
        #[cfg(target_os = "linux")]
        if let Some(pool) = &self.pool {
            return pool.execute_isolated(req).await;
        }

        #[cfg(not(target_os = "linux"))]
        let _ = req;

        anyhow::bail!("Firecracker microVM pool is unavailable on this host")
    }
}

            let enable_isolation = std::env::var("SENTINEL_ISOLATION_ENABLED")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if !enable_isolation {
                info!("🧊 SENTINEL_ISOLATION_ENABLED is unset; skipping eBPF + Firecracker init");
                return Ok(Self {
                    pool: None,
                    ebpf: None,
                });
            }

            // 1. Start Firecracker microVM warm pool
            let artifact_dir = PathBuf::from(
                std::env::var("SENTINEL_FC_ARTIFACTS")
                    .unwrap_or_else(|_| "/var/lib/sentinel/firecracker".to_string()),
            );
            let pool_cfg = PoolConfig {
                firecracker_bin: PathBuf::from(
                    std::env::var("FIRECRACKER_BIN")
                        .unwrap_or_else(|_| "/usr/local/bin/firecracker".to_string()),
                ),
                snapshot_path: artifact_dir.join("vmstate.bin"),
                mem_file_path: artifact_dir.join("mem.bin"),
                runtime_dir: PathBuf::from("/run/sentinel/firecracker"),
                pool_size: std::env::var("SENTINEL_FC_POOL_SIZE")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(4),
                cid_start: 100,
            };

            let pool = FirecrackerPool::new(pool_cfg)
                .await
                .context("initialize FirecrackerPool")?;

            // 2. Attach eBPF sockmap + BPF LSM egress enforcement
            let bpf_dir = PathBuf::from(
                std::env::var("SENTINEL_BPF_DIR")
                    .unwrap_or_else(|_| "/usr/lib/sentinel/bpf".to_string()),
            );
            let allowed_cidrs = parse_egress_allowlist();
            let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<KernelThreatEvent>(1024);

            let ebpf = SentinelEbpfPlane::load_and_attach(
                &bpf_dir.join("sockmap_splice.bpf.o"),
                &bpf_dir.join("egress_lsm.bpf.o"),
                &allowed_cidrs,
                ev_tx,
            )
            .context("load and attach SentinelEbpfPlane")?;

            // 3. Forward kernel RingBuf events into sentinel_core::telemetry::TelemetryRing
            tokio::spawn(async move {
                while let Some(kev) = ev_rx.recv().await {
                    let timestamp_ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64;

                    // vector_type: 4 = kernel sockmap secret leak, 5 = BPF LSM egress block
                    let (status_code, threat_score_bps, vector_type) = match kev.event_type {
                        1 => (499, 10_000, 4),
                        2 => (403, 9_500, 5),
                        _ => (403, 7_500, 5),
                    };

                    telemetry_ring.emit(ThreatEvent {
                        timestamp_ns,
                        latency_ns: 0,
                        status_code,
                        rule_id: kev.rule_id,
                        threat_score_bps,
                        vector_type,
                        _pad: 0,
                        src_ip_hash: kev.src_ip,
                        region_asn: ((kev.dst_port as u64) << 32) | (kev.dst_ip as u64),
                    });
                }
            });

            info!("🛡️  Sentinel eBPF data plane + Firecracker warm pool active");
            Ok(Self {
                pool: Some(pool),
                ebpf: Some(ebpf),
            })
        }
    }

    pub async fn execute_tool(&self, req: ToolRequest) -> Result<ToolResponse> {
        #[cfg(target_os = "linux")]
        if let Some(pool) = &self.pool {
            return pool.execute_isolated(req).await;
        }

        anyhow::bail!("Firecracker microVM pool is unavailable on this host")
    }
}

#[cfg(target_os = "linux")]
fn parse_egress_allowlist() -> Vec<(Ipv4Addr, u32)> {
    let raw = std::env::var("SENTINEL_EGRESS_CIDRS")
        .unwrap_or_else(|_| "1.1.1.1/32,8.8.8.8/32,104.18.0.0/16,142.250.0.0/15".to_string());

    raw.split(',')
        .filter_map(|entry| {
            let (ip_str, prefix_str) = entry.trim().split_once('/')?;
            let ip: Ipv4Addr = ip_str.parse().ok()?;
            let prefix: u32 = prefix_str.parse().ok()?;
            if prefix <= 32 {
                Some((ip, prefix))
            } else {
                warn!(cidr = entry, "ignoring invalid IPv4 CIDR in SENTINEL_EGRESS_CIDRS");
                None
            }
        })
        .collect()
}