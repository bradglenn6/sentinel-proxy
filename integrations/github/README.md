# ZeroLabz Sentinel for GitHub

This integration adds a signed GitHub webhook proxy, a reusable workflow action,
and an optional Linux eBPF runner observer while leaving GitHub repositories,
checks, and workflows as the primary user interface.

## Components and trust boundaries

1. **Webhook proxy** (`npm run start:github`) verifies GitHub's raw-body
   `X-Hub-Signature-256`, restricts event types, rejects duplicate deliveries,
   applies the existing Sentinel strict inspection policy, and forwards only to
   the fixed administrator-configured HTTPS destination. It accepts payloads up
   to 64 KiB, matching the current inspection engine's limit.
2. **Reusable action** (`action.yml`) reads the current event file and submits
   it over HTTPS to `/v1/github/check`. The proxy checks a repository-scoped
   bearer token before inspecting the payload. This action is a policy gate; its
   submitted event JSON is not independently signed by GitHub.
3. **Linux runner observer** (`runner-agent/`) attaches a tracepoint and counts
   process executions only for explicitly configured cgroup IDs. It does not
   inspect payload bytes or enforce process/network isolation.

The proxy currently uses GitHub's HMAC-SHA256 webhook authentication. The
`PqcSignatureVerifier` / `PqcKeyResolver` types in `src/pqc-provider.ts` define
an integration boundary for future ML-DSA verification, but no PQC provider is
implemented or enabled. The health endpoint reports `pqc: not_configured`.
Neither cryptography nor the Node/network lifecycle is claimed to be
sub-microsecond; benchmark the complete deployment before setting latency SLAs.

## Proxy setup

Configure these values in a secret manager, not in source control:

| Variable | Required | Description |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET` | yes | Random GitHub webhook secret, at least 32 characters |
| `GITHUB_WEBHOOK_FORWARD_URL` | yes | Fixed HTTPS receiver URL (HTTP allowed only on localhost for tests) |
| `GITHUB_WORKFLOW_TOKENS` | yes | JSON object mapping `owner/repo` to distinct random tokens of at least 32 characters |
| `GITHUB_ALLOWED_EVENTS` | no | Comma-separated webhook event allowlist; default `push,pull_request,workflow_run` |
| `GITHUB_PROXY_HOST` | no | Bind address; default `127.0.0.1` |
| `GITHUB_PROXY_PORT` | no | Listen port; default `8090` |

Build and run:

```sh
npm ci
npm run build
npm run start:github
```

Expose `/webhooks/github` through a TLS-terminating reverse proxy and point the
GitHub repository webhook at that endpoint. Configure the same webhook secret
in GitHub and the service. The process binds to loopback by default; change the
bind address only when network ACLs and TLS termination are configured.

## Reusable Action

Add a repository-specific token as an Actions secret, and use the action from a
protected workflow:

```yaml
name: Sentinel payload gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: bradglenn6/sentinel-proxy/integrations/github@<PINNED_COMMIT_SHA>
        with:
          proxy-url: ${{ vars.ZEROLOLABZ_SENTINEL_URL }}
          token: ${{ secrets.ZEROLOLABZ_SENTINEL_TOKEN }}
```

Pin third-party actions to immutable commit SHAs. Keep the token repository
scoped, do not expose it to fork pull requests or untrusted jobs, and protect
the workflow definition with branch rules/CODEOWNERS. The action fails closed
on transport, authorization, payload, and policy errors.

Configure a webhook delivery endpoint and the action inspection endpoint on the
same proxy. Do not reuse the webhook signing secret as a workflow token.

## Multi-tenant runner security

The eBPF observer is not a tenant boundary. Use ephemeral self-hosted runners
with a disposable VM per job, destroy the VM afterward, and keep untrusted
PR/fork code away from persistent runners and deployment secrets. The eBPF
allowlist must be populated by a trusted host provisioner with only the active
job cgroup IDs. The daemon emits aggregate execution counts only; its privileged
access must remain local to the host.

The webhook proxy's inspection is a guardrail, not a substitute for GitHub
webhook signature validation at downstream systems, commit provenance checks,
artifact attestations, branch protection, dependency review, or sandboxing.
Configure the downstream receiver to validate signatures as well.

## Validation

```sh
npm run test:github
```

The webhook replay cache is process-local and bounded; run a single proxy
instance or add a shared replay store before horizontal scaling.
