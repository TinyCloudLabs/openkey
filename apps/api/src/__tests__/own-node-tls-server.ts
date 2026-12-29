// A loopback HTTPS server standing in for an owner's node (TC-4436), for tests of the own-node egress guard. Its
// certificate is made per run for the names a test gives, so the guard's real TLS checks run against it. Every
// request is recorded with the SNI name it arrived under; a test answers with raw bytes, so it can send what a
// hostile node would (redirects, oversize or chunked bodies, a stalled body).
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';

export interface RecordedNodeRequest {
  sni: string | undefined;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}

/** Answers one request by writing to the socket; it may end it, or leave it open to stall. */
export type NodeResponder = (request: RecordedNodeRequest, socket: tls.TLSSocket) => void;

export interface OwnNodeTlsServer {
  port: number;
  /** The self-signed certificate: the trust root a test passes to `connectPinned`. */
  ca: string;
  requests: RecordedNodeRequest[];
  respond: NodeResponder;
  stop: () => void;
}

/** A self-signed certificate and key for `names`. */
export function selfSignedCertificate(names: readonly string[]): { cert: string; key: string } {
  const directory = mkdtempSync(join(tmpdir(), 'openkey-own-node-cert-'));
  try {
    const result = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
      '-keyout', join(directory, 'key.pem'), '-out', join(directory, 'cert.pem'),
      '-subj', `/CN=${names[0]}`, '-addext', `subjectAltName=${names.map((name) => `DNS:${name}`).join(',')}`,
    ]);
    if (result.status !== 0) throw new Error(`openssl failed: ${result.stderr.toString()}`);
    return { cert: readFileSync(join(directory, 'cert.pem'), 'utf8'), key: readFileSync(join(directory, 'key.pem'), 'utf8') };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

/** A raw HTTP/1.1 answer. */
export function rawAnswer(status: number, body: string | Buffer = '', headers: Record<string, string> = {}): Buffer {
  const bytes = Buffer.from(body);
  const head = [`HTTP/1.1 ${status} X`, ...Object.entries({ 'content-length': String(bytes.length), ...headers }).map(([name, value]) => `${name}: ${value}`)];
  return Buffer.concat([Buffer.from(`${head.join('\r\n')}\r\n\r\n`), bytes]);
}

export function jsonAnswer(value: unknown): Buffer {
  return rawAnswer(200, JSON.stringify(value), { 'content-type': 'application/json' });
}

export async function startOwnNodeTlsServer(
  names: readonly string[],
  respond: NodeResponder,
  { cert, key } = selfSignedCertificate(names),
): Promise<OwnNodeTlsServer> {
  const sockets = new Set<tls.TLSSocket>();
  const state: OwnNodeTlsServer = { port: 0, ca: cert, requests: [], respond, stop: () => {} };
  const server = tls.createServer({ cert, key }, (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => {});
    let data = Buffer.alloc(0);
    let answered = false;
    socket.on('data', (chunk: Buffer) => {
      data = Buffer.concat([data, chunk]);
      const headEnd = data.indexOf('\r\n\r\n');
      if (answered || headEnd === -1) return;
      const [requestLine, ...lines] = data.subarray(0, headEnd).toString('latin1').split('\r\n');
      const headers = Object.fromEntries(lines.map((line) => {
        const colon = line.indexOf(':');
        return [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()];
      }));
      const length = Number(headers['content-length'] ?? 0);
      if (data.length < headEnd + 4 + length) return;
      answered = true;
      const [method = '', path = ''] = (requestLine ?? '').split(' ');
      // Node sets `servername` on a server-side socket to the client's SNI; @types/node doesn't declare it.
      const sni = (socket as tls.TLSSocket & { servername?: string | false }).servername || undefined;
      const request = { sni, method, path, headers, body: data.subarray(headEnd + 4, headEnd + 4 + length).toString('utf8') };
      state.requests.push(request);
      state.respond(request, socket);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  state.port = (server.address() as { port: number }).port;
  state.stop = () => {
    for (const socket of sockets) socket.destroy();
    server.close();
  };
  return state;
}
