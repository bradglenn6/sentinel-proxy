#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Sentinel Proxy — Native Rust /dev/shm Client for Deterministic AI Circuit Breaker Chip
// Speaks the exact 64-byte cache-line-aligned ABI from zerolabz-ai-breaker-chip (zlb_breaker_abi.h).
// Zero extra Cargo dependencies; fails CLOSED whenever ZLB_BREAKER_ENABLED=true.

use serde::Serialize;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::Mutex;

pub const ZLB_BREAKER_ABI_MAGIC: u32 = 0x5A4C_424B; // "ZLBK"
pub const ZLB_BREAKER_ABI_VERSION: u32 = 1;

pub const ZLB_STATE_CLOSED: u32 = 0;
pub const ZLB_STATE_TRIPPED_OPEN: u32 = 1;
#[allow(dead_code)]
pub const ZLB_STATE_LOCKED_OUT: u32 = 2;

#[allow(dead_code)]
pub const ZLB_DECISION_DENY_DISCONNECTED: u32 = 0;
pub const ZLB_DECISION_ALLOW_WITH_PERMIT: u32 = 1;

pub const ZLB_DOORBELL_IDLE: u32 = 0;
pub const ZLB_DOORBELL_REQ_READY: u32 = 1;
pub const ZLB_DOORBELL_RESP_READY: u32 = 2;

#[allow(dead_code)]
pub mod caps {
    pub const NONE: u32 = 0;
    pub const INFERENCE_TEXT: u32 = 1 << 0;
    pub const TOOL_READ: u32 = 1 << 1;
    pub const TOOL_WRITE: u32 = 1 << 2;
    pub const NET_EGRESS: u32 = 1 << 3;
    pub const EXEC_SHELL: u32 = 1 << 4;
    pub const KEY_MATERIAL: u32 = 1 << 5;
    pub const AGENT_SPAWN: u32 = 1 << 6;
    pub const EXTERNAL_WEBHOOK: u32 = 1 << 7;
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct ZlbBreakerRequest {
    pub magic: u32,
    pub abi_version: u32,
    pub seq: u64,
    pub expected_epoch: u64,
    pub session_id: u64,
    pub requested_caps: u32,
    pub flags: u32,
    pub token_delta: u64,
    pub tool_call_delta: u64,
    pub barrier_margin_fp: i64,
    pub monotonic_ns: u64,
    pub payload_sha256: [u8; 32],
    pub reserved: [u8; 24],
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct ZlbBreakerResponse {
    pub magic: u32,
    pub abi_version: u32,
    pub seq: u64,
    pub active_epoch: u64,
    pub state: u32,
    pub trip_reason: u32,
    pub decision: u32,
    pub trip_count: u32,
    pub remaining_tokens: u64,
    pub remaining_tool_calls: u64,
    pub lease_expiry_ns: u64,
    pub permit_mac: [u8; 32],
    pub reserved: [u8; 32],
}

#[repr(C, align(64))]
pub struct ZlbShmSlot {
    pub doorbell: AtomicU32,
    pub abi_magic: u32,
    pub abi_version: u32,
    pub reserved_pad: u32,
    pub chip_pid: u64,
    pub published_epoch: AtomicU64,
    pub published_state: AtomicU32,
    pub reserved_pad2: u32,
    pub header_pad: [u8; 24],
    pub request: ZlbBreakerRequest,
    pub response: ZlbBreakerResponse,
}

// Compile-time ABI Drift Guards (must match zerolabz-ai-breaker-chip/include/zlb_breaker_abi.h)
const _: () = assert!(std::mem::size_of::<ZlbBreakerRequest>() == 128);
const _: () = assert!(std::mem::align_of::<ZlbBreakerRequest>() == 64);
const _: () = assert!(std::mem::size_of::<ZlbBreakerResponse>() == 128);
const _: () = assert!(std::mem::align_of::<ZlbBreakerResponse>() == 64);
const _: () = assert!(std::mem::size_of::<ZlbShmSlot>() == 320);
const _: () = assert!(std::mem::align_of::<ZlbShmSlot>() == 64);

#[derive(Debug, Clone, Serialize)]
pub struct BreakerDecision {
    pub allowed: bool,
    pub enforced: bool,
    pub state: u32,
    pub trip_reason: u32,
    pub active_epoch: u64,
    pub remaining_tokens: u64,
    pub remaining_tool_calls: u64,
    pub permit_hex: String,
}

impl BreakerDecision {
    fn passthrough() -> Self {
        Self {
            allowed: true,
            enforced: false,
            state: ZLB_STATE_CLOSED,
            trip_reason: 0,
            active_epoch: 0,
            remaining_tokens: 0,
            remaining_tool_calls: 0,
            permit_hex: String::new(),
        }
    }

    fn denied(state: u32, trip_reason: u32, active_epoch: u64) -> Self {
        Self {
            allowed: false,
            enforced: true,
            state,
            trip_reason,
            active_epoch,
            remaining_tokens: 0,
            remaining_tool_calls: 0,
            permit_hex: String::new(),
        }
    }
}

#[cfg(target_os = "linux")]
mod shm_linux {
    use super::*;
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_SHARED: i32 = 1;

    extern "C" {
        fn mmap(
            addr: *mut c_void,
            length: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, length: usize) -> i32;
    }

    pub struct MappedSlot {
        ptr: *mut ZlbShmSlot,
        seq: u64,
    }

    // SAFETY: Access to MappedSlot is serialized behind BreakerRuntime's Mutex.
    unsafe impl Send for MappedSlot {}

    impl MappedSlot {
        pub fn attach(shm_name: &str) -> Result<Self, String> {
            let clean = shm_name.trim_start_matches('/');
            let path = format!("/dev/shm/{clean}");
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| format!("failed to open {path}: {e}"))?;

            let len = std::mem::size_of::<ZlbShmSlot>();
            let raw = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    len,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            if raw.is_null() || raw as isize == -1 {
                return Err(format!("mmap failed for {path}"));
            }

            let ptr = raw as *mut ZlbShmSlot;
            let (magic, ver) = unsafe { ((*ptr).abi_magic, (*ptr).abi_version) };
            if magic != ZLB_BREAKER_ABI_MAGIC || ver != ZLB_BREAKER_ABI_VERSION {
                unsafe {
                    let _ = munmap(raw, len);
                }
                return Err(format!(
                    "ABI mismatch on {path}: magic=0x{magic:08x}, version={ver}"
                ));
            }
            Ok(Self { ptr, seq: 0 })
        }

        #[allow(clippy::too_many_arguments)]
        pub fn gate(
            &mut self,
            session_id: u64,
            requested_caps: u32,
            token_delta: u64,
            tool_call_delta: u64,
            barrier_margin_fp: i64,
            payload: &[u8],
            timeout_us: u64,
        ) -> BreakerDecision {
            let slot = unsafe { &mut *self.ptr };
            let pub_state = slot.published_state.load(Ordering::Acquire);
            if pub_state != ZLB_STATE_CLOSED {
                let pub_epoch = slot.published_epoch.load(Ordering::Acquire);
                return BreakerDecision::denied(pub_state, 0, pub_epoch);
            }

            self.seq = self.seq.wrapping_add(1);
            let epoch = slot.published_epoch.load(Ordering::Acquire);
            let digest = sha256(payload);

            let req = ZlbBreakerRequest {
                magic: ZLB_BREAKER_ABI_MAGIC,
                abi_version: ZLB_BREAKER_ABI_VERSION,
                seq: self.seq,
                expected_epoch: epoch,
                session_id,
                requested_caps,
                flags: 0,
                token_delta,
                tool_call_delta,
                barrier_margin_fp,
                monotonic_ns: 0,
                payload_sha256: digest,
                reserved: [0u8; 24],
            };

            let deadline = Instant::now() + Duration::from_micros(timeout_us);

            while slot.doorbell.load(Ordering::Acquire) != ZLB_DOORBELL_IDLE {
                if Instant::now() >= deadline {
                    return BreakerDecision::denied(ZLB_STATE_TRIPPED_OPEN, 0, epoch);
                }
                std::thread::yield_now();
            }

            slot.request = req;
            slot.doorbell
                .store(ZLB_DOORBELL_REQ_READY, Ordering::Release);

            while slot.doorbell.load(Ordering::Acquire) != ZLB_DOORBELL_RESP_READY {
                if Instant::now() >= deadline {
                    return BreakerDecision::denied(ZLB_STATE_TRIPPED_OPEN, 0, epoch);
                }
                std::thread::yield_now();
            }

            let resp = slot.response;
            slot.doorbell.store(ZLB_DOORBELL_IDLE, Ordering::Release);

            let allowed = resp.magic == ZLB_BREAKER_ABI_MAGIC
                && resp.abi_version == ZLB_BREAKER_ABI_VERSION
                && resp.seq == self.seq
                && resp.state == ZLB_STATE_CLOSED
                && resp.decision == ZLB_DECISION_ALLOW_WITH_PERMIT;

            BreakerDecision {
                allowed,
                enforced: true,
                state: resp.state,
                trip_reason: resp.trip_reason,
                active_epoch: resp.active_epoch,
                remaining_tokens: resp.remaining_tokens,
                remaining_tool_calls: resp.remaining_tool_calls,
                permit_hex: if allowed {
                    hex_encode(&resp.permit_mac)
                } else {
                    String::new()
                },
            }
        }
    }

    impl Drop for MappedSlot {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    let _ = munmap(self.ptr as *mut c_void, std::mem::size_of::<ZlbShmSlot>());
                }
                self.ptr = std::ptr::null_mut();
            }
        }
    }
}

pub struct BreakerRuntime {
    enabled: bool,
    #[cfg(target_os = "linux")]
    slot: Mutex<Option<shm_linux::MappedSlot>>,
    #[cfg(not(target_os = "linux"))]
    _stub: Mutex<()>,
}

impl BreakerRuntime {
    pub fn from_env() -> Self {
        let enabled = matches!(
            std::env::var("ZLB_BREAKER_ENABLED").as_deref(),
            Ok("true") | Ok("1") | Ok("TRUE")
        );
        let shm_name =
            std::env::var("ZLB_BREAKER_SHM").unwrap_or_else(|_| "/zlb_ai_breaker_v1".to_string());

        #[cfg(target_os = "linux")]
        {
            if !enabled {
                tracing::info!("ZeroLabz AI Circuit Breaker disabled (set ZLB_BREAKER_ENABLED=true to enforce)");
                return Self {
                    enabled: false,
                    slot: Mutex::new(None),
                };
            }

            match shm_linux::MappedSlot::attach(&shm_name) {
                Ok(mapped) => {
                    tracing::info!(shm = %shm_name, "ZeroLabz AI Circuit Breaker attached (/dev/shm)");
                    Self {
                        enabled: true,
                        slot: Mutex::new(Some(mapped)),
                    }
                }
                Err(err) => {
                    tracing::error!(
                        shm = %shm_name,
                        error = %err,
                        "ZeroLabz AI Circuit Breaker unreachable — failing CLOSED on all gated routes"
                    );
                    Self {
                        enabled: true,
                        slot: Mutex::new(None),
                    }
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            if enabled {
                tracing::warn!(
                    shm = %shm_name,
                    "ZLB_BREAKER_ENABLED=true on non-Linux host — failing CLOSED (Linux /dev/shm required)"
                );
            }
            Self {
                enabled,
                _stub: Mutex::new(()),
            }
        }
    }

    pub fn gate(
        &self,
        session_id: u64,
        requested_caps: u32,
        token_delta: u64,
        tool_call_delta: u64,
        barrier_margin_fp: i64,
        payload: &[u8],
    ) -> BreakerDecision {
        if !self.enabled {
            return BreakerDecision::passthrough();
        }

        #[cfg(target_os = "linux")]
        {
            let Ok(mut guard) = self.slot.lock() else {
                return BreakerDecision::denied(ZLB_STATE_TRIPPED_OPEN, 0, 0);
            };
            match guard.as_mut() {
                Some(mapped) => mapped.gate(
                    session_id,
                    requested_caps,
                    token_delta,
                    tool_call_delta,
                    barrier_margin_fp,
                    payload,
                    2000,
                ),
                None => BreakerDecision::denied(ZLB_STATE_TRIPPED_OPEN, 0, 0),
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                session_id,
                requested_caps,
                token_delta,
                tool_call_delta,
                barrier_margin_fp,
                payload,
            );
            BreakerDecision::denied(ZLB_STATE_TRIPPED_OPEN, 0, 0)
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Self-contained FIPS 180-4 SHA-256 (zero external crate dependencies).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_abc_vector() {
        let digest = sha256(b"abc");
        assert_eq!(
            hex_encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn abi_layout_matches_cpp20_header() {
        assert_eq!(std::mem::size_of::<ZlbBreakerRequest>(), 128);
        assert_eq!(std::mem::size_of::<ZlbBreakerResponse>(), 128);
        assert_eq!(std::mem::size_of::<ZlbShmSlot>(), 320);
    }
}
