use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{sleep, timeout};
use tokio_vsock::{VsockAddr, VsockStream};
use tracing::{error, info, warn};

use crate::protocol::{read_frame, write_frame, ToolRequest, ToolResponse, GUEST_VSOCK_PORT};

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub firecracker_bin: PathBuf,
    pub snapshot_path: PathBuf, // e.g., /dev/shm/fc-base/vmstate.bin
    pub mem_file_path: PathBuf, // e.g., /dev/shm/fc-base/mem.bin
    pub runtime_dir: PathBuf,   // e.g., /dev/shm/fc-pool
    pub pool_size: usize,       // e.g., 16 warm microVMs
    pub cid_start: u32,         // e.g., 100 (CIDs 0..=2 are reserved by host/hypervisor)
}

pub struct MicroVmInstance {
    pub cid: u32,
    pub api_sock: PathBuf,
    pub vsock_uds: PathBuf,
    child: Child,
}

impl MicroVmInstance {
    /// Hard-kills the Firecracker VMM process and cleans up per-VM Unix sockets.
    pub async fn destroy(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        let _ = tokio::fs::remove_file(&self.api_sock).await;
        let _ = tokio::fs::remove_file(&self.vsock_uds).await;
    }
}

pub struct FirecrackerPool {
    cfg: Arc<PoolConfig>,
    next_cid: Arc<AtomicU32>,
    ready_rx: Mutex<mpsc::Receiver<MicroVmInstance>>,
    ready_tx: mpsc::Sender<MicroVmInstance>,
}

impl FirecrackerPool {
    pub async fn new(cfg: PoolConfig) -> Result<Arc<Self>> {
        tokio::fs::create_dir_all(&cfg.runtime_dir)
            .await
            .context("create firecracker runtime_dir")?;

        let (tx, rx) = mpsc::channel(cfg.pool_size);
        let pool = Arc::new(Self {
            next_cid: Arc::new(AtomicU32::new(cfg.cid_start)),
            cfg: Arc::new(cfg),
            ready_rx: Mutex::new(rx),
            ready_tx: tx,
        });

        // Pre-warm initial pool concurrently
        for _ in 0..pool.cfg.pool_size {
            let p = Arc::clone(&pool);
            tokio::spawn(async move {
                p.replenish_one().await;
            });
        }

        Ok(pool)
    }

    /// Leases a pre-warmed microVM, runs the untrusted tool over AF_VSOCK,
    /// destroys the microVM unconditionally, and triggers asynchronous replenishment.
    pub async fn execute_isolated(&self, req: ToolRequest) -> Result<ToolResponse> {
        let vm = {
            let mut rx = self.ready_rx.lock().await;
            timeout(Duration::from_secs(5), rx.recv())
                .await
                .context("timed out waiting for warm Firecracker microVM")?
                .context("Firecracker pool channel closed")?
        };

        let exec_res = Self::run_on_vm(&vm, &req).await;

        // Ephemeral teardown: never reuse a VM after untrusted code execution
        vm.destroy().await;

        // Replenish pool slot in background
        let tx = self.ready_tx.clone();
        let cfg = Arc::clone(&self.cfg);
        let next_cid = Arc::clone(&self.next_cid);
        tokio::spawn(async move {
            match Self::spawn_from_snapshot(&cfg, &next_cid).await {
                Ok(fresh_vm) => {
                    if tx.send(fresh_vm).await.is_err() {
                        warn!("pool shut down before replenished VM could be queued");
                    }
                }
                Err(e) => error!(error = %e, "failed to replenish Firecracker microVM"),
            }
        });

        exec_res
    }

    async fn run_on_vm(vm: &MicroVmInstance, req: &ToolRequest) -> Result<ToolResponse> {
        let wall_timeout = Duration::from_millis(req.timeout_ms.saturating_add(500));
        let start = Instant::now();

        timeout(wall_timeout, async {
            // Connect to guest_agent listening on (vm.cid, GUEST_VSOCK_PORT)
            let addr = VsockAddr::new(vm.cid, GUEST_VSOCK_PORT);
            let mut stream = Self::connect_vsock_with_retry(addr, 10).await?;

            write_frame(&mut stream, req).await?;
            let mut resp: ToolResponse = read_frame(&mut stream).await?;
            resp.duration_ms = start.elapsed().as_millis() as u64;
            Ok(resp)
        })
        .await
        .context("untrusted tool execution exceeded host wall-clock timeout")?
    }

    async fn connect_vsock_with_retry(addr: VsockAddr, attempts: usize) -> Result<VsockStream> {
        let mut last_err = None;
        for _ in 0..attempts {
            match VsockStream::connect(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    last_err = Some(e);
                    sleep(Duration::from_millis(5)).await;
                }
            }
        }
        Err(anyhow::anyhow!(
            "failed to connect to guest vsock {:?}: {:?}",
            addr,
            last_err
        ))
    }

    async fn replenish_one(&self) {
        match Self::spawn_from_snapshot(&self.cfg, &self.next_cid).await {
            Ok(vm) => {
                let _ = self.ready_tx.send(vm).await;
            }
            Err(e) => error!(error = %e, "initial microVM snapshot restore failed"),
        }
    }

    async fn spawn_from_snapshot(
        cfg: &PoolConfig,
        next_cid: &AtomicU32,
    ) -> Result<MicroVmInstance> {
        let cid = next_cid.fetch_add(1, Ordering::Relaxed);
        let api_sock = cfg.runtime_dir.join(format!("fc-{cid}.sock"));
        let vsock_uds = cfg.runtime_dir.join(format!("fc-{cid}.vsock"));

        let _ = tokio::fs::remove_file(&api_sock).await;
        let _ = tokio::fs::remove_file(&vsock_uds).await;

        let child = Command::new(&cfg.firecracker_bin)
            .arg("--api-sock")
            .arg(&api_sock)
            .arg("--id")
            .arg(format!("sentinel-vm-{cid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn firecracker VMM process")?;

        Self::wait_for_unix_socket(&api_sock).await?;

        // 1. Load snapshot (with vsock UDS & CID override)
        let load_body = json!({
            "snapshot_path": cfg.snapshot_path,
            "mem_backend": {
                "backend_path": cfg.mem_file_path,
                "backend_type": "File"
            },
            "enable_diff_snapshots": false,
            "resume_vm": true
        });
        Self::fc_api_call(&api_sock, Method::PUT, "/snapshot/load", load_body).await?;

        // 2. Ensure VM state is Resumed
        let resume_body = json!({ "state": "Resumed" });
        Self::fc_api_call(&api_sock, Method::PATCH, "/vm", resume_body).await?;

        info!(cid, "restored Firecracker microVM from snapshot");
        Ok(MicroVmInstance {
            cid,
            api_sock,
            vsock_uds,
            child,
        })
    }

    async fn wait_for_unix_socket(path: &Path) -> Result<()> {
        for _ in 0..50 {
            if path.exists() && StdUnixStream::connect(path).is_ok() {
                return Ok(());
            }
            sleep(Duration::from_millis(2)).await;
        }
        bail!("firecracker API socket {:?} did not become ready", path);
    }

    async fn fc_api_call(
        sock_path: &Path,
        method: Method,
        uri: &str,
        body: serde_json::Value,
    ) -> Result<()> {
        let stream = UnixStream::connect(sock_path)
            .await
            .with_context(|| format!("connect to {:?}", sock_path))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = serde_json::to_vec(&body)?;
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("Host", "localhost")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(Full::new(Bytes::from(payload)))?;

        let res = sender.send_request(req).await?;
        let status = res.status();
        if !status.is_success() {
            let err_bytes = res.into_body().collect().await?.to_bytes();
            let err_txt = String::from_utf8_lossy(&err_bytes);
            bail!(
                "Firecracker API {} {} failed ({}): {}",
                uri,
                status,
                status.as_u16(),
                err_txt
            );
        }
        Ok(())
    }
}
