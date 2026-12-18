'use strict';

const fs = require('node:fs');

const isLoopback = hostname =>
  hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';

function setOutput(name, value) {
  const outputFile = process.env.GITHUB_OUTPUT;
  if (!outputFile) {
    return;
  }
  fs.appendFileSync(outputFile, `${name}=${value}\n`, { encoding: 'utf8', mode: 0o600 });
}

async function run() {
  const baseUrlValue = process.env['INPUT_PROXY-URL'] || process.env.INPUT_PROXY_URL;
  const token = process.env.INPUT_TOKEN;
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!baseUrlValue || !token || !eventPath) {
    throw new Error('proxy-url, token, and GITHUB_EVENT_PATH are required');
  }
  if (token.length < 32) {
    throw new Error('The repository token must contain at least 32 characters');
  }

  const baseUrl = new URL(baseUrlValue);
  if (baseUrl.username || baseUrl.password) {
    throw new Error('proxy-url must not contain URL credentials');
  }
  if (baseUrl.protocol !== 'https:' && !(baseUrl.protocol === 'http:' && isLoopback(baseUrl.hostname))) {
    throw new Error('proxy-url must use HTTPS (HTTP is allowed only for localhost)');
  }

  const payload = fs.readFileSync(eventPath);
  if (payload.length > 64 * 1024) {
    throw new Error('GitHub event payload exceeds the 64 KiB inspection limit');
  }
  JSON.parse(payload.toString('utf8'));

  const endpoint = new URL('/v1/github/check', baseUrl);
  const response = await fetch(endpoint, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json'
    },
    body: payload
  });
  let result;
  try {
    result = await response.json();
  } catch {
    setOutput('status', 'failed');
    throw new Error('Sentinel verifier returned an invalid response');
  }
  if (!response.ok) {
    const status = result && typeof result.status === 'string' ? result.status : 'unavailable';
    setOutput('status', status === 'blocked' ? 'blocked' : 'failed');
    throw new Error(`Sentinel verification failed (HTTP ${response.status})`);
  }
  if (!result || result.status !== 'passed') {
    setOutput('status', 'blocked');
    throw new Error('Sentinel did not approve the GitHub event payload');
  }

  setOutput('status', 'passed');
  console.log('Sentinel approved the GitHub event payload.');
}

run().catch(error => {
  console.error(error instanceof Error ? error.message : 'Sentinel verification failed');
  process.exitCode = 1;
});
