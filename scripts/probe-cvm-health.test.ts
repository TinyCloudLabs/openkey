import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import type tls from 'node:tls';
import {
  buildPerInstanceTargetHost,
  evaluateHealthResponse,
  MAX_BODY_BYTES,
  parseCliArgs,
  probeCvmHealth,
} from './probe-cvm-health';

const INSTANCE_ID = '1'.repeat(40);
const GATEWAY_DOMAIN = 'dstack-pha-prod5.phala.network';
const INGRESS_URL = 'https://api.openkey.so';
const EXPECTED_COMMIT = 'a'.repeat(40);
const OTHER_COMMIT = 'b'.repeat(40);

function generateSelfSignedCert(dir: string, prefix: string, sanDns: string) {
  const keyPath = resolve(dir, `${prefix}.key`);
  const certPath = resolve(dir, `${prefix}.crt`);
  const confPath = resolve(dir, `${prefix}.cnf`);

  writeFileSync(
    confPath,
    `[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = ${sanDns}

[v3_req]
subjectAltName = @alt_names
basicConstraints = CA:TRUE
keyUsage = digitalSignature, keyEncipherment, keyCertSign
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = ${sanDns}
`,
  );

  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    keyPath,
    '-out',
    certPath,
    '-days',
    '1',
    '-config',
    confPath,
  ]);

  return {
    key: readFileSync(keyPath, 'utf8'),
    cert: readFileSync(certPath, 'utf8'),
  };
}

describe('probe-cvm-health unit validation', () => {
  test('parseCliArgs accepts valid flags (both space-separated and =) and rejects bad inputs', () => {
    const parsed = parseCliArgs([
      '--instance-id',
      INSTANCE_ID,
      `--gateway-domain=${GATEWAY_DOMAIN}`,
      '--ingress-url',
      INGRESS_URL,
      '--expected-commit',
      EXPECTED_COMMIT,
      '--timeout-ms',
      '2500',
    ]);
    expect(parsed).toEqual({
      instanceId: INSTANCE_ID,
      gatewayDomain: GATEWAY_DOMAIN,
      ingressUrl: INGRESS_URL,
      expectedCommit: EXPECTED_COMMIT,
      timeoutMs: 2500,
    });

    expect(buildPerInstanceTargetHost(INSTANCE_ID, GATEWAY_DOMAIN)).toBe(
      `${INSTANCE_ID}-443s.${GATEWAY_DOMAIN}`,
    );

    expect(() =>
      parseCliArgs([
        '--instance-id',
        'bad',
        '--gateway-domain',
        GATEWAY_DOMAIN,
        '--ingress-url',
        INGRESS_URL,
        '--expected-commit',
        EXPECTED_COMMIT,
      ]),
    ).toThrow(/instance-id/);

    expect(() =>
      parseCliArgs([
        '--instance-id',
        INSTANCE_ID,
        '--gateway-domain',
        'localhost',
        '--ingress-url',
        INGRESS_URL,
        '--expected-commit',
        EXPECTED_COMMIT,
      ]),
    ).toThrow(/gateway-domain/);

    expect(() =>
      parseCliArgs([
        '--instance-id',
        INSTANCE_ID,
        '--gateway-domain',
        GATEWAY_DOMAIN,
        '--ingress-url',
        'http://api.openkey.so',
        '--expected-commit',
        EXPECTED_COMMIT,
      ]),
    ).toThrow(/https/);

    expect(() =>
      parseCliArgs([
        '--instance-id',
        INSTANCE_ID,
        '--gateway-domain',
        GATEWAY_DOMAIN,
        '--ingress-url',
        'https://user:pass@api.openkey.so',
        '--expected-commit',
        EXPECTED_COMMIT,
      ]),
    ).toThrow(/https/);

    expect(() =>
      parseCliArgs([
        '--instance-id',
        INSTANCE_ID,
        '--gateway-domain',
        GATEWAY_DOMAIN,
        '--ingress-url',
        INGRESS_URL,
        '--expected-commit',
        'not-a-sha',
      ]),
    ).toThrow(/expected-commit/);

    expect(() =>
      parseCliArgs([
        '--instance-id',
        INSTANCE_ID,
        '--gateway-domain',
        GATEWAY_DOMAIN,
        '--ingress-url',
        INGRESS_URL,
        '--expected-commit',
        EXPECTED_COMMIT,
        '--unknown',
        '1',
      ]),
    ).toThrow(/Unknown flag/);
  });

  test('evaluateHealthResponse checks statusCode, JSON, status, tee_mode, and commit', () => {
    const ok = evaluateHealthResponse(
      200,
      JSON.stringify({
        status: 'ok',
        tee_mode: 'production',
        os_image: 'unknown',
        version: '0.0.4',
        commit: EXPECTED_COMMIT,
      }),
      EXPECTED_COMMIT,
    );
    expect(ok).toEqual({
      ok: true,
      status: 'ok',
      tee_mode: 'production',
      commit: EXPECTED_COMMIT,
      version: '0.0.4',
    });

    expect(
      evaluateHealthResponse(503, JSON.stringify({ status: 'not_ready' }), EXPECTED_COMMIT),
    ).toEqual({ ok: false, reason: 'HTTP 503' });

    expect(evaluateHealthResponse(502, 'bad gateway', EXPECTED_COMMIT)).toEqual({
      ok: false,
      reason: 'HTTP 502',
    });

    expect(evaluateHealthResponse(200, '{not-json', EXPECTED_COMMIT)).toEqual({
      ok: false,
      reason: 'invalid JSON response',
    });

    expect(
      evaluateHealthResponse(
        200,
        JSON.stringify({ status: 'ok', tee_mode: 'production', commit: OTHER_COMMIT }),
        EXPECTED_COMMIT,
      ),
    ).toEqual({
      ok: false,
      reason: `commit=${OTHER_COMMIT}, expected ${EXPECTED_COMMIT}`,
    });

    expect(
      evaluateHealthResponse(
        200,
        JSON.stringify({ status: 'ok', tee_mode: 'development', commit: EXPECTED_COMMIT }),
        EXPECTED_COMMIT,
      ),
    ).toEqual({
      ok: false,
      reason: 'tee_mode=development',
    });

    expect(
      evaluateHealthResponse(
        200,
        JSON.stringify({ status: 'not_ready', tee_mode: 'production', commit: EXPECTED_COMMIT }),
        EXPECTED_COMMIT,
      ),
    ).toEqual({
      ok: false,
      reason: 'status=not_ready',
    });
  });
});

function extractClientHelloSni(buf: Buffer): string | null {
  if (buf.length < 9 || buf[0] !== 0x16 || buf[5] !== 0x01) return null;
  let offset = 9;
  if (offset + 34 > buf.length) return null;
  offset += 2 + 32; // client_version + random

  const sessionIdLen = buf[offset];
  if (sessionIdLen === undefined) return null;
  offset += 1 + sessionIdLen;
  if (offset + 2 > buf.length) return null;

  const cipherSuitesLen = buf.readUInt16BE(offset);
  offset += 2 + cipherSuitesLen;
  if (offset + 1 > buf.length) return null;

  const compressionLen = buf[offset];
  if (compressionLen === undefined) return null;
  offset += 1 + compressionLen;
  if (offset + 2 > buf.length) return null;

  const extTotalLen = buf.readUInt16BE(offset);
  offset += 2;
  const extEnd = Math.min(buf.length, offset + extTotalLen);

  while (offset + 4 <= extEnd) {
    const extType = buf.readUInt16BE(offset);
    const extLen = buf.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + extLen > extEnd) break;

    if (extType === 0x0000 && extLen >= 2) {
      const listLen = buf.readUInt16BE(offset);
      let pos = offset + 2;
      const listEnd = Math.min(offset + extLen, pos + listLen);
      while (pos + 3 <= listEnd) {
        const nameType = buf[pos];
        const nameLen = buf.readUInt16BE(pos + 1);
        pos += 3;
        if (pos + nameLen > listEnd) break;
        if (nameType === 0x00) {
          return buf.subarray(pos, pos + nameLen).toString('ascii');
        }
        pos += nameLen;
      }
    }
    offset += extLen;
  }

  return null;
}

describe('probe-cvm-health real TLS SNI + cert verification', () => {
  let tmpDir: string;
  let validCert: { key: string; cert: string };
  let wrongCert: { key: string; cert: string };
  let server: https.Server;
  let wrongCertServer: https.Server;
  let sniProxyServer: net.Server;
  const proxySockets = new Set<net.Socket>();
  let port: number;
  let wrongCertPort: number;
  let sniProxyPort: number;
  let nextMode: 'ok' | '503' | 'wrong-commit' | 'oversized' = 'ok';
  let observedSnis: Array<string | null> = [];
  let observedRequests: Array<{ hostHeader: string | undefined; url: string | undefined }> = [];

  beforeAll(async () => {
    tmpDir = mkdtempSync(resolve(tmpdir(), 'openkey-probe-cvm-tls-'));
    validCert = generateSelfSignedCert(tmpDir, 'valid', 'api.openkey.so');
    wrongCert = generateSelfSignedCert(tmpDir, 'wrong', 'wrong.example.com');

    server = https.createServer(
      {
        key: validCert.key,
        cert: validCert.cert,
      },
      (req, res) => {
        observedRequests.push({
          hostHeader: req.headers.host,
          url: req.url,
        });
        if (nextMode === '503') {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'not_ready' }));
          return;
        }
        if (nextMode === 'wrong-commit') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              tee_mode: 'production',
              version: '0.0.4',
              commit: OTHER_COMMIT,
            }),
          );
          return;
        }
        if (nextMode === 'oversized') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('x'.repeat(MAX_BODY_BYTES + 128));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'ok',
            tee_mode: 'production',
            version: '0.0.4',
            commit: EXPECTED_COMMIT,
          }),
        );
      },
    );

    wrongCertServer = https.createServer(
      {
        key: wrongCert.key,
        cert: wrongCert.cert,
      },
      (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'ok',
            tee_mode: 'production',
            version: '0.0.4',
            commit: EXPECTED_COMMIT,
          }),
        );
      },
    );

    await new Promise<void>((resolveListen) => {
      server.listen(0, '127.0.0.1', () => {
        port = (server.address() as AddressInfo).port;
        resolveListen();
      });
    });

    await new Promise<void>((resolveListen) => {
      wrongCertServer.listen(0, '127.0.0.1', () => {
        wrongCertPort = (wrongCertServer.address() as AddressInfo).port;
        resolveListen();
      });
    });

    sniProxyServer = net.createServer((client) => {
      proxySockets.add(client);
      client.on('close', () => proxySockets.delete(client));

      const chunks: Buffer[] = [];
      let totalLen = 0;
      let forwarded = false;

      const onData = (chunk: Buffer) => {
        chunks.push(chunk);
        totalLen += chunk.length;
        const buf = Buffer.concat(chunks, totalLen);
        if (buf.length < 5) return;
        const recordLen = buf.readUInt16BE(3);
        if (buf.length < 5 + recordLen) return;

        forwarded = true;
        client.off('data', onData);
        client.pause();
        observedSnis.push(extractClientHelloSni(buf));

        const upstream = net.connect(port, '127.0.0.1', () => {
          upstream.write(buf);
          client.pipe(upstream);
          upstream.pipe(client);
          client.resume();
        });
        proxySockets.add(upstream);
        upstream.on('close', () => proxySockets.delete(upstream));
        upstream.on('error', () => client.destroy());
        client.on('error', () => upstream.destroy());
      };

      client.on('data', onData);
      client.on('error', () => {
        if (!forwarded) client.destroy();
      });
    });

    await new Promise<void>((resolveListen) => {
      sniProxyServer.listen(0, '127.0.0.1', () => {
        sniProxyPort = (sniProxyServer.address() as AddressInfo).port;
        resolveListen();
      });
    });
  });

  afterAll(async () => {
    for (const sock of proxySockets) {
      sock.destroy();
    }
    server.closeAllConnections?.();
    wrongCertServer.closeAllConnections?.();
    await new Promise<void>((resolveClose) => sniProxyServer.close(() => resolveClose()));
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    await new Promise<void>((resolveClose) => wrongCertServer.close(() => resolveClose()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  test('verifies valid api.openkey.so cert while sending per-instance SNI and Host header', async () => {
    nextMode = 'ok';
    observedSnis = [];
    observedRequests = [];

    const result = await probeCvmHealth({
      instanceId: INSTANCE_ID,
      gatewayDomain: GATEWAY_DOMAIN,
      ingressUrl: INGRESS_URL,
      expectedCommit: EXPECTED_COMMIT,
      timeoutMs: 5000,
      connectHost: '127.0.0.1',
      port: sniProxyPort,
      ca: validCert.cert,
    });

    expect(result).toEqual({
      ok: true,
      status: 'ok',
      tee_mode: 'production',
      commit: EXPECTED_COMMIT,
      version: '0.0.4',
    });
    expect(observedSnis).toEqual([`${INSTANCE_ID}-443s.${GATEWAY_DOMAIN}`]);
    expect(observedRequests).toEqual([
      {
        hostHeader: 'api.openkey.so',
        url: '/health',
      },
    ]);
  });

  test('rejects wrong certificate SAN via checkServerIdentity', async () => {
    const result = await probeCvmHealth({
      instanceId: INSTANCE_ID,
      gatewayDomain: GATEWAY_DOMAIN,
      ingressUrl: INGRESS_URL,
      expectedCommit: EXPECTED_COMMIT,
      timeoutMs: 5000,
      connectHost: '127.0.0.1',
      port: wrongCertPort,
      ca: wrongCert.cert,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toContain('ERR_TLS_CERT_ALTNAME_INVALID');
    }
  });

  test('rejects untrusted CA when rejectUnauthorized validates chain', async () => {
    nextMode = 'ok';
    const result = await probeCvmHealth({
      instanceId: INSTANCE_ID,
      gatewayDomain: GATEWAY_DOMAIN,
      ingressUrl: INGRESS_URL,
      expectedCommit: EXPECTED_COMMIT,
      timeoutMs: 5000,
      connectHost: '127.0.0.1',
      port,
    });

    expect(result.ok).toBe(false);
  });

  test('rejects HTTP 503, mismatched commit, and oversized bodies over valid TLS', async () => {
    nextMode = '503';
    expect(
      await probeCvmHealth({
        instanceId: INSTANCE_ID,
        gatewayDomain: GATEWAY_DOMAIN,
        ingressUrl: INGRESS_URL,
        expectedCommit: EXPECTED_COMMIT,
        timeoutMs: 5000,
        connectHost: '127.0.0.1',
        port,
        ca: validCert.cert,
      }),
    ).toEqual({ ok: false, reason: 'HTTP 503' });

    nextMode = 'wrong-commit';
    expect(
      await probeCvmHealth({
        instanceId: INSTANCE_ID,
        gatewayDomain: GATEWAY_DOMAIN,
        ingressUrl: INGRESS_URL,
        expectedCommit: EXPECTED_COMMIT,
        timeoutMs: 5000,
        connectHost: '127.0.0.1',
        port,
        ca: validCert.cert,
      }),
    ).toEqual({
      ok: false,
      reason: `commit=${OTHER_COMMIT}, expected ${EXPECTED_COMMIT}`,
    });

    nextMode = 'oversized';
    expect(
      await probeCvmHealth({
        instanceId: INSTANCE_ID,
        gatewayDomain: GATEWAY_DOMAIN,
        ingressUrl: INGRESS_URL,
        expectedCommit: EXPECTED_COMMIT,
        timeoutMs: 5000,
        connectHost: '127.0.0.1',
        port,
        ca: validCert.cert,
      }),
    ).toEqual({
      ok: false,
      reason: `response exceeded ${MAX_BODY_BYTES} bytes`,
    });
  });
});
