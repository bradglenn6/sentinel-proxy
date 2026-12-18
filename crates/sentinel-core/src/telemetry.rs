use bytemuck::{Pod, Zeroable};
use crossbeam_queue::ArrayQueue;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[repr(C)]
#[derive(Copy, Clone, Debug, Pod, Zeroable)]
pub struct ThreatEvent {
    pub timestamp_ns: u64,
    pub latency_ns: u32,
    pub status_code: u16,
    pub rule_id: u16,
    pub threat_score_bps: u16,
    pub vector_type: u8,
    pub _pad: u8,
    pub src_ip_hash: u32,
    pub region_asn: u64,
}

pub struct TelemetryRing {
    queue: ArrayQueue<ThreatEvent>,
    dropped_events: AtomicU64,
}

impl TelemetryRing {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            queue: ArrayQueue::new(capacity),
            dropped_events: AtomicU64::new(0),
        })
    }

    #[inline(always)]
    pub fn emit(&self, event: ThreatEvent) {
        if self.queue.push(event).is_err() {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn drain_batch(&self, batch: &mut Vec<ThreatEvent>) {
        batch.clear();
        while batch.len() < batch.capacity() {
            match self.queue.pop() {
                Some(ev) => batch.push(ev),
                None => break,
            }
        }
    }

    pub fn take_dropped_count(&self) -> u64 {
        self.dropped_events.swap(0, Ordering::Relaxed)
    }
}
