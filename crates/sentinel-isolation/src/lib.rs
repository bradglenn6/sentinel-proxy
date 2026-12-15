#[path = "../firecracker/protocol.rs"]
pub mod protocol;

#[cfg(target_os = "linux")]
#[path = "../firecracker/pool_manager.rs"]
pub mod pool_manager;

#[cfg(target_os = "linux")]
#[path = "../bpf/loader.rs"]
pub mod bpf_loader;
