# Linux runner eBPF observer

This Linux-only daemon counts process executions only for cgroup IDs explicitly
listed in its root-owned allowlist. It does not read process arguments, files,
network payloads, or secrets; it does not block or isolate processes. It is
telemetry, not a substitute for runner isolation or a complete EDR.

## Build and install

Build on the Linux runner host with a kernel that supports BPF tracepoints,
clang/LLVM with the BPF target, libbpf development headers, `pkg-config`, and
the systemd development headers/tools:

```sh
make
sudo install -d -o root -g root -m 0750 /opt/zerolabz/runner-agent
sudo install -o root -g root -m 0750 runner-agent /opt/zerolabz/runner-agent/
sudo install -o root -g root -m 0640 runner.bpf.o /opt/zerolabz/runner-agent/
sudo install -d -o root -g root -m 0750 /etc/zerolabz/runner-agent
sudo install -o root -g root -m 0600 /dev/null /etc/zerolabz/runner-agent/tracked-cgroups
```

The trusted runner provisioner must atomically write the numeric cgroup IDs for
currently active jobs to `tracked-cgroups` before a job starts. Get a cgroup ID
from the cgroup-v2 directory inode (`stat -c %i <job-cgroup>`). Remove IDs when
the job ends; the daemon reloads this file every five seconds and drops counters
for removed IDs. An empty initial allowlist or malformed update makes the daemon
exit instead of observing the whole host.

Install the systemd unit from this directory, then run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now zerolabz-runner-agent.service
```

The service needs BPF/perf capabilities on a kernel that supports delegating
those capabilities. If a legacy host requires `CAP_SYS_ADMIN`, add it only
after a security review and compatibility test. Do not expose the privileged
daemon over a network socket.

## Multi-tenant boundary

This observer intentionally does not claim to make a shared runner safe. A
job running as the same user or with access to the host can read other jobs'
files, environment, credentials, or agent state regardless of eBPF telemetry.
Use one disposable VM or equivalent hard isolation boundary per job, destroy it
afterward, and scope the allowlist to that VM's job cgroup. Never run untrusted
fork/PR code on a persistent privileged runner or pass it deployment secrets.
