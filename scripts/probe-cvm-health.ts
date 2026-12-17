#!/usr/bin/env bun

import https from 'node:https';
import tls from 'node:tls';

export const INSTANCE_ID_REGEX = /^[0-9a-f]{40}$/;
export const GATEWAY_DOMAIN_REGEX = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
export const COMMIT_SHA_REGEX = /^[0-9a-f]{40}$/;
export const MAX_BODY_BYTES = 65_536;
export const DEFAULT_TIMEOUT_MS = 10_000;

export interface ProbeCliArgs {
  instanceId: string;
  gatewayDomain: string;
  ingressUrl: string;
  expectedCommit: string;
  timeoutMs: number;
}

export interface ProbeCvmHealthOptions extends ProbeCliArgs {
  // Programmatic overrides for local TLS tests only; never exposed via CLI flags.
  connectHost?: string;
  port?: number;
  ca?: string | Buffer | Array<string | Buffer>;
}

export type ProbeCvmHealthResult =
  | {
      ok: true;
      status: 'ok';
      tee_mode: 'production';
      commit: string;
      version: string | null;
    }
  | {
      ok: false;
      reason: string;
    };

export function validateIngressUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('ingress-url must be a valid https URL');
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
    throw new Error('ingress-url must use https without credentials');
  }
  return parsed.hostname;
}

export function validateProbeInputs(args: {
  instanceId: string;
  gatewayDomain: string;
  ingressUrl: string;
  expectedCommit: string;
  timeoutMs: number;
}): { ingressHost: string } {
  if (!INSTANCE_ID_REGEX.test(args.instanceId)) {
    throw new Error('instance-id must be a 40-character lowercase hex string');
  }
  if (!GATEWAY_DOMAIN_REGEX.test(args.gatewayDomain)) {
    throw new Error('gateway-domain must be a valid lowercase DNS hostname');
  }
  if (!COMMIT_SHA_REGEX.test(args.expectedCommit)) {
    throw new Error('expected-commit must be a 40-character lowercase hex SHA');
  }
  if (!Number.isInteger(args.timeoutMs) || args.timeoutMs < 100 || args.timeoutMs > 60_000) {
    throw new Error('timeout-ms must be an integer between 100 and 60000');
  }
  return { ingressHost: validateIngressUrl(args.ingressUrl) };
}

export function parseCliArgs(argv: string[]): ProbeCliArgs {
  const values = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (!flag || !flag.startsWith('--')) {
      throw new Error(`Unexpected argument: ${flag ?? ''}`);
    }
    const eqIndex = flag.indexOf('=');
    if (eqIndex !== -1) {
      const key = flag.slice(2, eqIndex);
      const val = flag.slice(eqIndex + 1);
      values.set(key, val);
      continue;
    }
    const key = flag.slice(2);
    const next = argv[i + 1];
    if (next === undefined) {
      throw new Error(`Missing value for --${key}`);
    }
    values.set(key, next);
    i += 1;
  }

  for (const key of values.keys()) {
    if (
      key !== 'instance-id' &&
      key !== 'gateway-domain' &&
      key !== 'ingress-url' &&
      key !== 'expected-commit' &&
      key !== 'timeout-ms'
    ) {
      throw new Error(`Unknown flag: --${key}`);
    }
  }

  const instanceId = values.get('instance-id');
  const gatewayDomain = values.get('gateway-domain');
  const ingressUrl = values.get('ingress-url');
  const expectedCommit = values.get('expected-commit');
  const timeoutRaw = values.get('timeout-ms');

  if (!instanceId || !gatewayDomain || !ingressUrl || !expectedCommit) {
    throw new Error(
      'Required flags: --instance-id, --gateway-domain, --ingress-url, --expected-commit',
    );
  }

  const timeoutMs = timeoutRaw === undefined ? DEFAULT_TIMEOUT_MS : Number(timeoutRaw);
  const parsed: ProbeCliArgs = {
    instanceId,
    gatewayDomain,
    ingressUrl,
    expectedCommit,
    timeoutMs,
  };
  validateProbeInputs(parsed);
  return parsed;
}

export function buildPerInstanceTargetHost(instanceId: string, gatewayDomain: string): string {
  return `${instanceId}-443s.${gatewayDomain}`;
}

export function evaluateHealthResponse(
  statusCode: number,
  bodyText: string,
  expectedCommit: string,
): ProbeCvmHealthResult {
  if (statusCode !== 200) {
    return { ok: false, reason: `HTTP ${statusCode}` };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return { ok: false, reason: 'invalid JSON response' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'invalid JSON response' };
  }
  const payload = parsed as Record<string, unknown>;
  if (payload.status !== 'ok') {
    return { ok: false, reason: `status=${String(payload.status ?? 'missing')}` };
  }
  if (payload.tee_mode !== 'production') {
    return { ok: false, reason: `tee_mode=${String(payload.tee_mode ?? 'missing')}` };
  }
  if (payload.commit !== expectedCommit) {
    return {
      ok: false,
      reason: `commit=${String(payload.commit ?? 'missing')}, expected ${expectedCommit}`,
    };
  }
  return {
    ok: true,
    status: 'ok',
    tee_mode: 'production',
    commit: expectedCommit,
    version: typeof payload.version === 'string' ? payload.version : null,
  };
}

export async function probeCvmHealth(
  options: ProbeCvmHealthOptions,
): Promise<ProbeCvmHealthResult> {
  const { ingressHost } = validateProbeInputs(options);
  const targetHost = buildPerInstanceTargetHost(options.instanceId, options.gatewayDomain);
  const connectHost = options.connectHost ?? targetHost;
  const port = options.port ?? 443;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: ProbeCvmHealthResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const req = https.request(
      {
        host: connectHost,
        port,
        path: '/health',
        method: 'GET',
        servername: targetHost,
        headers: {
          Host: ingressHost,
          Accept: 'application/json',
          Connection: 'close',
        },
        rejectUnauthorized: true,
        agent: false,
        ca: options.ca,
        timeout: options.timeoutMs,
        checkServerIdentity: (_host, cert) => tls.checkServerIdentity(ingressHost, cert),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on('data', (chunk: Buffer | string) => {
          const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
          totalBytes += buf.length;
          if (totalBytes > MAX_BODY_BYTES) {
            finish({ ok: false, reason: `response exceeded ${MAX_BODY_BYTES} bytes` });
            res.destroy();
            req.destroy();
            return;
          }
          chunks.push(buf);
        });

        res.on('end', () => {
          const bodyText = Buffer.concat(chunks).toString('utf8');
          finish(
            evaluateHealthResponse(res.statusCode ?? 0, bodyText, options.expectedCommit),
          );
        });

        res.on('aborted', () => {
          finish({ ok: false, reason: 'response aborted' });
        });

        res.on('error', (err: NodeJS.ErrnoException) => {
          finish({ ok: false, reason: err.code || err.message || 'response error' });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy();
      finish({ ok: false, reason: `timeout after ${options.timeoutMs}ms` });
    });

    req.on('error', (err: NodeJS.ErrnoException) => {
      finish({ ok: false, reason: err.code || err.message || 'request error' });
    });

    req.end();
  });
}

if (import.meta.main) {
  (async () => {
    const args = parseCliArgs(process.argv.slice(2));
    const result = await probeCvmHealth(args);
    if (!result.ok) {
      console.error(result.reason);
      process.exitCode = 1;
      return;
    }
    console.log(
      JSON.stringify({
        status: result.status,
        tee_mode: result.tee_mode,
        commit: result.commit,
        version: result.version,
      }),
    );
  })().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : 'probe failed';
    console.error(message);
    process.exitCode = 1;
  });
}
