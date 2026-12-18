use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::Path;

use anyhow::{Context, Result};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{HashMap, RingBuf, SockHash};
use aya::programs::{Lsm, SkMsg};
use aya::{Btf, Ebpf};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::{info, warn};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SockKey {
    pub conn_id: u64,
    pub direction: u32,
    pub pad: u32,
}

unsafe impl aya::Pod for SockKey {}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelThreatEvent {
    pub timestamp_ns: u64,
    pub event_type: u32,
    pub action: u32,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub dst_port: u16,
    pub rule_id: u16,
    pub pid: u32,
}

pub struct SentinelEbpfPlane {
    #[allow(dead_code)]
    sockmap_bpf: Ebpf,
    sockhash: SockHash<aya::maps::MapData, SockKey>,
    #[allow(dead_code)]
    lsm_bpf: Ebpf,
}
impl SentinelEbpfPlane {
    pub fn load_and_attach(
        sockmap_obj_path: &Path,
        lsm_obj_path: &Path,
        allowed_cidrs: &[(Ipv4Addr, u32)],
        siem_tx: mpsc::Sender<KernelThreatEvent>,
    ) -> Result<Self> {
        let btf = Btf::from_sys_fs().context("load kernel BTF from /sys/kernel/btf/vmlinux")?;

        let mut lsm_bpf = Ebpf::load_file(lsm_obj_path)
            .with_context(|| format!("load LSM BPF object {:?}", lsm_obj_path))?;

        let lsm_prog: &mut Lsm = lsm_bpf
            .program_mut("sentinel_socket_connect")
            .context("missing sentinel_socket_connect program")?
            .try_into()?;
        lsm_prog.load("socket_connect", &btf)?;
        lsm_prog.attach()?;

        let mut pid_map: HashMap<_, u32, u8> = HashMap::try_from(
            lsm_bpf
                .map_mut("sentinel_pids")
                .context("missing sentinel_pids")?,
        )?;
        pid_map.insert(std::process::id(), 1, 0)?;

        let mut allowlist: LpmTrie<_, u32, u8> = LpmTrie::try_from(
            lsm_bpf
                .map_mut("egress_allowlist")
                .context("missing egress_allowlist")?,
        )?;
        for &(ip, prefix_len) in allowed_cidrs {
            let key = LpmKey::new(prefix_len, u32::from(ip).to_be());
            allowlist.insert(&key, 1, 0)?;
        }

        let mut sockmap_bpf = Ebpf::load_file(sockmap_obj_path)
            .with_context(|| format!("load sockmap BPF object {:?}", sockmap_obj_path))?;

        let sockhash_map = sockmap_bpf
            .take_map("sentinel_sockhash")
            .context("missing sentinel_sockhash")?;
        let sockhash: SockHash<_, SockKey> = SockHash::try_from(sockhash_map)?;
        let sk_msg_prog: &mut SkMsg = sockmap_bpf
            .program_mut("sentinel_sk_msg_verdict")
            .context("missing sentinel_sk_msg_verdict")?
            .try_into()?;
        sk_msg_prog.load()?;
        sk_msg_prog.attach(sockhash.fd())?;

        Self::spawn_ringbuf_poller(&mut lsm_bpf, "lsm_ringbuf", siem_tx.clone())?;
        Self::spawn_ringbuf_poller(&mut sockmap_bpf, "siem_ringbuf", siem_tx)?;

        info!(
            pid = std::process::id(),
            allowed_cidrs = allowed_cidrs.len(),
            "attached Sentinel eBPF sockmap + BPF LSM data plane"
        );

        Ok(Self {
            sockmap_bpf,
            sockhash,
            lsm_bpf,
        })
    }

    pub fn register_spliced_socket<F: AsRawFd>(
        &mut self,
        conn_id: u64,
        direction: u32,
        socket: &F,
    ) -> Result<()> {
        {
            let key = SockKey {
                conn_id,
                direction,
                pad: 0,
            };
            self.sockhash.insert(key, socket.as_raw_fd(), 0)?;
        }
        Ok(())
    }

    fn spawn_ringbuf_poller(
        bpf: &mut Ebpf,
        map_name: &str,
        tx: mpsc::Sender<KernelThreatEvent>,
    ) -> Result<()> {
        let ring = RingBuf::try_from(
            bpf.take_map(map_name)
                .with_context(|| format!("take ringbuf map {}", map_name))?,
        )?;
        #[allow(deprecated)]
        let mut async_fd = AsyncFd::new(ring)?;

        tokio::spawn(async move {
            loop {
                let mut guard = match async_fd.readable_mut().await {
                    Ok(g) => g,
                    Err(e) => {
                        warn!(error = %e, "eBPF ringbuf poll error");
                        break;
                    }
                };
                let ring_mut = guard.get_inner_mut();
                while let Some(item) = ring_mut.next() {
                    if item.len() == std::mem::size_of::<KernelThreatEvent>() {
                        let ev = unsafe {
                            std::ptr::read_unaligned(item.as_ptr() as *const KernelThreatEvent)
                        };
                        let _ = tx.try_send(ev);
                    }
                }
                guard.clear_ready();
            }
        });

        Ok(())
    }
}
