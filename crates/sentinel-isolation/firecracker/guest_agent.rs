#![cfg_attr(not(target_os = "linux"), allow(unused))]

#[path = "protocol.rs"]
mod protocol;

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux_guest {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;
    use tokio::time::timeout;
    use tokio_vsock::{VsockAddr, VsockListener, VsockStream, VMADDR_CID_ANY};

    use crate::protocol::{
        read_frame, write_frame, ToolRequest, ToolResponse, ToolRuntime, GUEST_VSOCK_PORT,
    };

    #[tokio::main(flavor = "current_thread")]
    pub async fn main() -> Result<()> {
        tokio::fs::create_dir_all("/work")
            .await
            .context("create /work scratch dir")?;

        let addr = VsockAddr::new(VMADDR_CID_ANY, GUEST_VSOCK_PORT);
        let listener = VsockListener::bind(addr)
            .with_context(|| format!("bind AF_VSOCK listener on port {}", GUEST_VSOCK_PORT))?;

        loop {
            let (stream, _peer) = listener.accept().await.context("accept vsock connection")?;
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream).await {
                    eprintln!("[guest_agent] connection error: {:#}", e);
                }
            });
        }
    }

    async fn handle_connection(mut stream: VsockStream) -> Result<()> {
        let req: ToolRequest = read_frame(&mut stream).await?;
        let resp = execute_sandboxed(req).await;
        write_frame(&mut stream, &resp).await?;
        Ok(())
    }

    async fn execute_sandboxed(req: ToolRequest) -> ToolResponse {
        let start = Instant::now();
        let (program, mut full_args) = match req.runtime {
            ToolRuntime::Python3 => (
                "/usr/bin/python3",
                vec!["-I".to_string(), "-B".to_string(), req.entrypoint],
            ),
            ToolRuntime::Sh => ("/bin/sh", vec!["-c".to_string(), req.entrypoint]),
            ToolRuntime::Binary => (req.entrypoint.as_str(), Vec::new()),
        };
        full_args.extend(req.args);

        let mut cmd = Command::new(program);
        cmd.args(&full_args)
            .current_dir("/work")
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", "/work")
            .env("TMPDIR", "/work")
            .stdin(if req.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mem_limit = libc::rlimit {
                    rlim_cur: 96 * 1024 * 1024,
                    rlim_max: 96 * 1024 * 1024,
                };
                libc::setrlimit(libc::RLIMIT_AS, &mem_limit);

                let proc_limit = libc::rlimit {
                    rlim_cur: 32,
                    rlim_max: 32,
                };
                libc::setrlimit(libc::RLIMIT_NPROC, &proc_limit);
                Ok(())
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return ToolResponse {
                    request_id: req.request_id,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("spawn error: {}", e),
                    timed_out: false,
                    duration_ms: start.elapsed().as_millis() as u64,
                };
            }
        };

        if let (Some(stdin_data), Some(mut child_stdin)) = (req.stdin, child.stdin.take()) {
            let _ = child_stdin.write_all(stdin_data.as_bytes()).await;
            let _ = child_stdin.shutdown().await;
        }

        let exec_timeout = Duration::from_millis(req.timeout_ms.max(50));
        match timeout(exec_timeout, child.wait_with_output()).await {
            Ok(Ok(output)) => ToolResponse {
                request_id: req.request_id,
                exit_code: output.status.code().unwrap_or(-1),
                stdout: truncate_utf8(&output.stdout, 512 * 1024),
                stderr: truncate_utf8(&output.stderr, 256 * 1024),
                timed_out: false,
                duration_ms: start.elapsed().as_millis() as u64,
            },
            Ok(Err(e)) => ToolResponse {
                request_id: req.request_id,
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("execution I/O error: {}", e),
                timed_out: false,
                duration_ms: start.elapsed().as_millis() as u64,
            },
            Err(_) => ToolResponse {
                request_id: req.request_id,
                exit_code: 124,
                stdout: String::new(),
                stderr: format!("tool execution exceeded {} ms timeout", req.timeout_ms),
                timed_out: true,
                duration_ms: start.elapsed().as_millis() as u64,
            },
        }
    }

    fn truncate_utf8(bytes: &[u8], max_bytes: usize) -> String {
        if bytes.len() <= max_bytes {
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            let mut s = String::from_utf8_lossy(&bytes[..max_bytes]).into_owned();
            s.push_str("\n...[truncated]");
            s
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux_guest::main()
}
