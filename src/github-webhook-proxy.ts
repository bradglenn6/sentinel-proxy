import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { createServer, IncomingMessage, Server, ServerResponse } from 'node:http';
import { StatelessInspectionEngine } from './engine';

const MAX_PAYLOAD_BYTES = 64 * 1024;
const REPLAY_WINDOW_MS = 10 * 60 * 1000;
const MAX_REPLAY_ENTRIES = 10_000;
const WEBHOOK_PATH = '/webhooks/github';
const CHECK_PATH = '/v1/github/check';
const NON_CONTENT_FIELDS = new Set([
  'email',
  'login',
  'avatar_url',
  'gravatar_id',
  'html_url',
  'url',
  'clone_url',
  'ssh_url',
  'git_url'
]);

export interface GitHubProxyConfig {
  webhookSecret: string;
  forwardUrl: string;
  workflowTokens: Record<string, string>;
  allowedEvents?: string[];
  engine?: StatelessInspectionEngine;
}

interface GitHubWebhookHeaders {
  signature: string;
  delivery: string;
  event: string;
}

class RequestError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number
  ) {
    super(message);
  }
}

function isLocalhost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

function validateHttpsUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${label} must be a valid absolute URL`);
  }

  if (url.username || url.password) {
    throw new Error(`${label} must not contain URL credentials`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocalhost(url.hostname))) {
    throw new Error(`${label} must use HTTPS (HTTP is allowed only for localhost)`);
  }
  return url;
}

function readConfigFromEnvironment(): GitHubProxyConfig {
  const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET || '';
  const forwardUrl = process.env.GITHUB_WEBHOOK_FORWARD_URL || '';
  const tokenJson = process.env.GITHUB_WORKFLOW_TOKENS || '';

  if (webhookSecret.length < 32) {
    throw new Error('GITHUB_WEBHOOK_SECRET must contain at least 32 characters');
  }
  if (!forwardUrl) {
    throw new Error('GITHUB_WEBHOOK_FORWARD_URL is required');
  }
  validateHttpsUrl(forwardUrl, 'GITHUB_WEBHOOK_FORWARD_URL');
  if (!tokenJson) {
    throw new Error('GITHUB_WORKFLOW_TOKENS is required');
  }

  const workflowTokens: unknown = JSON.parse(tokenJson);
  if (!workflowTokens || typeof workflowTokens !== 'object' || Array.isArray(workflowTokens)) {
    throw new Error('GITHUB_WORKFLOW_TOKENS must be a JSON object mapping repository names to tokens');
  }

  for (const [repository, token] of Object.entries(workflowTokens)) {
    if (!/^[^/\s]+\/[^/\s]+$/.test(repository) || typeof token !== 'string' || token.length < 32) {
      throw new Error('GITHUB_WORKFLOW_TOKENS contains an invalid repository or token');
    }
  }
  if (Object.keys(workflowTokens).length === 0) {
    throw new Error('GITHUB_WORKFLOW_TOKENS must contain at least one repository token');
  }

  const configuredEvents = process.env.GITHUB_ALLOWED_EVENTS;
  const allowedEvents = configuredEvents
    ? configuredEvents.split(',').map(event => event.trim()).filter(Boolean)
    : ['push', 'pull_request', 'workflow_run'];
  if (allowedEvents.length === 0 || allowedEvents.some(event => !/^[a-z_]+$/.test(event))) {
    throw new Error('GITHUB_ALLOWED_EVENTS must be a comma-separated list of GitHub event names');
  }

  return {
    webhookSecret,
    forwardUrl,
    workflowTokens: workflowTokens as Record<string, string>,
    allowedEvents
  };
}

function safeEqual(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left);
  const rightBytes = Buffer.from(right);
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

function collectInspectionText(value: unknown, key?: string): string[] {
  if (key && NON_CONTENT_FIELDS.has(key)) {
    return [];
  }
  if (typeof value === 'string') {
    return [value];
  }
  if (Array.isArray(value)) {
    return value.flatMap(item => collectInspectionText(item));
  }
  if (value && typeof value === 'object') {
    return Object.entries(value).flatMap(([childKey, childValue]) =>
      collectInspectionText(childValue, childKey)
    );
  }
  return [];
}

function replyJson(reply: ServerResponse, statusCode: number, data: object): void {
  const body = JSON.stringify(data);
  reply.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  });
  reply.end(body);
}

async function readJsonBody(request: IncomingMessage): Promise<{ raw: Buffer; value: Record<string, unknown> }> {
  const contentType = request.headers['content-type']?.split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') {
    throw new RequestError('Content-Type must be application/json', 415);
  }

  const chunks: Buffer[] = [];
  let size = 0;
  let exceeded = false;
  for await (const chunk of request) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += data.length;
    if (size > MAX_PAYLOAD_BYTES) {
      exceeded = true;
    } else if (!exceeded) {
      chunks.push(data);
    }
  }

  if (exceeded) {
    throw new RequestError(`Payload exceeds ${MAX_PAYLOAD_BYTES} bytes`, 413);
  }

  const raw = Buffer.concat(chunks);
  let value: unknown;
  try {
    value = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new RequestError('Request body is not valid JSON', 400);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new RequestError('Request body must be a JSON object', 400);
  }
  return { raw, value: value as Record<string, unknown> };
}

function getWebhookHeaders(request: IncomingMessage, allowedEvents: Set<string>): GitHubWebhookHeaders {
  const signature = request.headers['x-hub-signature-256'];
  const delivery = request.headers['x-github-delivery'];
  const event = request.headers['x-github-event'];

  if (typeof signature !== 'string' || !/^sha256=[a-f0-9]{64}$/i.test(signature)) {
    throw new RequestError('Missing or invalid GitHub signature', 401);
  }
  if (typeof delivery !== 'string' || !/^[a-f0-9-]{36}$/i.test(delivery)) {
    throw new RequestError('Missing or invalid GitHub delivery ID', 400);
  }
  if (typeof event !== 'string' || !allowedEvents.has(event)) {
    throw new RequestError('GitHub event is not allowed', 400);
  }

  return { signature, delivery, event };
}

function verifySignature(raw: Buffer, supplied: string, secret: string): boolean {
  const expected = `sha256=${createHmac('sha256', secret).update(raw).digest('hex')}`;
  return safeEqual(expected, supplied.toLowerCase());
}

export function createGitHubProxyServer(config: GitHubProxyConfig): Server {
  if (config.webhookSecret.length < 32) {
    throw new Error('Webhook secret must contain at least 32 characters');
  }
  validateHttpsUrl(config.forwardUrl, 'Webhook forward URL');
  const allowedEvents = new Set(config.allowedEvents ?? ['push', 'pull_request', 'workflow_run']);
  const engine = config.engine ?? new StatelessInspectionEngine();
  const workflowTokens = config.workflowTokens;
  if (Object.keys(workflowTokens).length === 0) {
    throw new Error('At least one repository workflow token must be configured');
  }
  for (const [repository, token] of Object.entries(workflowTokens)) {
    if (!/^[^/\s]+\/[^/\s]+$/.test(repository) || token.length < 32) {
      throw new Error('Workflow tokens must map repository names to tokens of at least 32 characters');
    }
  }
  const replayed = new Map<string, number>();
  const inFlight = new Set<string>();

  const server = createServer((request, reply) => {
    void handleRequest(request, reply).catch(error => {
      if (reply.headersSent || reply.destroyed) {
        return;
      }
      if (error instanceof RequestError) {
        replyJson(reply, error.statusCode, { error: error.message });
        return;
      }
      console.error(JSON.stringify({ component: 'github-webhook-proxy', event: 'request_failed' }));
      replyJson(reply, 500, { error: 'Internal request failure' });
    });
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;

  async function handleRequest(request: IncomingMessage, reply: ServerResponse): Promise<void> {
    const path = new URL(request.url || '/', 'http://localhost').pathname;
    if (request.method === 'GET' && path === '/healthz') {
      replyJson(reply, 200, { status: 'ok', engine: 'sentinel-v1', pqc: 'not_configured' });
      return;
    }

    if (request.method === 'POST' && path === WEBHOOK_PATH) {
      await handleWebhook(request, reply);
      return;
    }
    if (request.method === 'POST' && path === CHECK_PATH) {
      await handleWorkflowCheck(request, reply);
      return;
    }

    replyJson(reply, 404, { error: 'Not found' });
  }

  async function handleWebhook(request: IncomingMessage, reply: ServerResponse): Promise<void> {
    const headers = getWebhookHeaders(request, allowedEvents);
    const { raw, value } = await readJsonBody(request);

    if (!verifySignature(raw, headers.signature, config.webhookSecret)) {
      throw new RequestError('GitHub signature verification failed', 401);
    }

    const digest = createHash('sha256').update(raw).digest('hex');
    const now = Date.now();
    for (const [key, expiresAt] of replayed) {
      if (expiresAt <= now) replayed.delete(key);
    }
    if (replayed.has(digest) || inFlight.has(digest)) {
      throw new RequestError('Duplicate GitHub delivery rejected', 409);
    }
    if (replayed.size + inFlight.size >= MAX_REPLAY_ENTRIES) {
      throw new RequestError('Replay cache is at capacity; refusing webhook', 503);
    }

    const inspectionText = collectInspectionText(value).join('\n');
    const inspection = engine.inspect(inspectionText, 'strict');
    if (inspection.action === 'BLOCK') {
      console.warn(JSON.stringify({
        component: 'github-webhook-proxy',
        event: 'webhook_blocked',
        delivery: headers.delivery,
        violations: inspection.violations
      }));
      replyJson(reply, 422, { error: 'Webhook payload rejected by Sentinel policy', violations: inspection.violations });
      return;
    }

    inFlight.add(digest);
    try {
      const signature = `sha256=${createHmac('sha256', config.webhookSecret).update(raw).digest('hex')}`;
      const upstream = await fetch(config.forwardUrl, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
        headers: {
          'content-type': 'application/json',
          'x-github-event': headers.event,
          'x-github-delivery': headers.delivery,
          'x-hub-signature-256': signature,
          'x-sentinel-verified': 'true'
        },
        body: raw
      });
      await upstream.body?.cancel();
      if (!upstream.ok) {
        console.error(JSON.stringify({
          component: 'github-webhook-proxy',
          event: 'upstream_rejected',
          delivery: headers.delivery,
          status: upstream.status
        }));
        replyJson(reply, 502, { error: 'Configured webhook destination rejected the delivery' });
        return;
      }

      replayed.set(digest, Date.now() + REPLAY_WINDOW_MS);
      console.log(JSON.stringify({
        component: 'github-webhook-proxy',
        event: 'webhook_forwarded',
        delivery: headers.delivery,
        githubEvent: headers.event,
        payloadSha256: digest
      }));
      replyJson(reply, 202, { status: 'accepted', delivery: headers.delivery });
    } catch (error) {
      console.error(JSON.stringify({
        component: 'github-webhook-proxy',
        event: 'upstream_unavailable',
        delivery: headers.delivery,
        error: error instanceof Error ? error.name : 'UnknownError'
      }));
      replyJson(reply, 502, { error: 'Configured webhook destination is unavailable' });
    } finally {
      inFlight.delete(digest);
    }
  }

  async function handleWorkflowCheck(request: IncomingMessage, reply: ServerResponse): Promise<void> {
    const authorization = request.headers.authorization;
    if (typeof authorization !== 'string' || !authorization.startsWith('Bearer ')) {
      throw new RequestError('Bearer token is required', 401);
    }

    const { raw, value } = await readJsonBody(request);
    const repository = value.repository;
    const repositoryName =
      repository && typeof repository === 'object' && !Array.isArray(repository)
        ? (repository as Record<string, unknown>).full_name
        : undefined;
    if (typeof repositoryName !== 'string' || !/^[^/\s]+\/[^/\s]+$/.test(repositoryName)) {
      throw new RequestError('Payload must include repository.full_name', 400);
    }

    const expectedToken = workflowTokens[repositoryName];
    if (!expectedToken || !safeEqual(expectedToken, authorization.slice('Bearer '.length))) {
      throw new RequestError('Workflow token is not authorized for this repository', 401);
    }

    const inspection = engine.inspect(collectInspectionText(value).join('\n'), 'strict');
    const status = inspection.action === 'BLOCK' ? 422 : 200;
    console.log(JSON.stringify({
      component: 'github-webhook-proxy',
      event: 'workflow_payload_inspected',
      repository: repositoryName,
      action: inspection.action,
      violations: inspection.violations
    }));
    replyJson(reply, status, {
      status: inspection.action === 'BLOCK' ? 'blocked' : 'passed',
      violations: inspection.violations
    });
  }

  return server;
}

if (require.main === module) {
  let config: GitHubProxyConfig;
  try {
    config = readConfigFromEnvironment();
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Invalid GitHub proxy configuration');
    process.exitCode = 1;
    throw error;
  }

  const host = process.env.GITHUB_PROXY_HOST || '127.0.0.1';
  const port = Number(process.env.GITHUB_PROXY_PORT || '8090');
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('GITHUB_PROXY_PORT must be an integer between 1 and 65535');
  }

  createGitHubProxyServer(config).listen(port, host, () => {
    console.log(JSON.stringify({
      component: 'github-webhook-proxy',
      event: 'listening',
      host,
      port,
      pqc: 'not_configured'
    }));
  });
}
