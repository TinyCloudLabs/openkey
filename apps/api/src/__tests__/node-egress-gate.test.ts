import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { connect as netConnect, type AddressInfo } from 'node:net';
import {
  NodeEgressError,
  isNodeProtocolPath,
  parseUserNodeHost,
  uninstallNodeEgressGate,
  vetUserNodeHost,
  withUserNodeEgress,
  withVettedUserNode,
  type NodeEgressConnector,
  type VettedNodeHost,
} from '../services/node-egress-gate';

const PUBLIC_IP = '93.184.216.34';

let server: Server;
let port = 0;
let handler: (req: IncomingMessage, res: ServerResponse) => void = (_req, res) => res.end('ok');
const seen: Array<{ method: string; url: string; host: string | undefined; body: string }> = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      seen.push({ method: req.method ?? '', url: req.url ?? '', host: req.headers.host, body: Buffer.concat(chunks).toString() });
      handler(req, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  uninstallNodeEgressGate();
  server.closeAllConnections?.();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

afterEach(() => {
  seen.length = 0;
  handler = (_req, res) => res.end('ok');
});

/** Plain TCP to the local test server, recording the address the gate asked for. */
function recordingConnector(targets: string[]): NodeEgressConnector {
  return async ({ address }) => {
    targets.push(address);
    return await new Promise((resolve, reject) => {
      const socket = netConnect({ host: '127.0.0.1', port });
      socket.once('connect', () => resolve(socket));
      socket.once('error', reject);
    });
  };
}

const vetted: VettedNodeHost = { origin: 'https://node.example.com', hostname: 'node.example.com', port: 443, address: PUBLIC_IP };

describe('host vetting', () => {
  test('accepts only a bare https origin', () => {
    expect(parseUserNodeHost('https://node.example.com')?.origin).toBe('https://node.example.com');
    expect(parseUserNodeHost('https://node.example.com/')?.origin).toBe('https://node.example.com');
    for (const raw of [
      'http://node.example.com',
      'https://node.example.com/api',
      'https://node.example.com?x=1',
      'https://u:p@node.example.com',
      'https://localhost',
      'https://foo.localhost',
      'https://[::1]',
      'ftp://node.example.com',
      ' https://node.example.com',
      'HTTPS://NODE.EXAMPLE.COM',
    ]) {
      expect(parseUserNodeHost(raw)).toBeNull();
    }
  });

  test.each([
    '127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1',
    '255.255.255.255', '::', '::1', 'fc00::1', 'fd12::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
  ])('refuses a host that resolves to %s', async (address) => {
    const result = await vetUserNodeHost('https://node.example.com', { lookup: async () => [PUBLIC_IP, address] });
    expect(result).toEqual({ ok: false, reason: 'private_address' });
  });

  test('refuses a private IP literal and a failed or empty lookup', async () => {
    expect(await vetUserNodeHost('https://10.0.0.1')).toEqual({ ok: false, reason: 'private_address' });
    expect(await vetUserNodeHost('https://node.example.com', { lookup: async () => [] })).toEqual({ ok: false, reason: 'dns_failed' });
    expect(await vetUserNodeHost('https://node.example.com', { lookup: async () => { throw new Error('nx'); } }))
      .toEqual({ ok: false, reason: 'dns_failed' });
  });

  test('pins the first public address', async () => {
    const result = await vetUserNodeHost('https://node.example.com', { lookup: async () => [PUBLIC_IP, '1.1.1.1'] });
    expect(result).toEqual({ ok: true, host: { origin: 'https://node.example.com', hostname: 'node.example.com', port: 443, address: PUBLIC_IP } });
  });

  test('port 443 only, named by the bare origin', async () => {
    let lookups = 0;
    const lookup = async () => { lookups += 1; return [PUBLIC_IP]; };
    for (const host of ['https://node.example.com:8443', 'https://node.example.com:443', 'https://node.example.com:80', 'https://node.example.com:22/']) {
      expect(await vetUserNodeHost(host, { lookup })).toEqual({ ok: false, reason: 'invalid_host' });
    }
    expect(lookups).toBe(0);
  });

  test('only node protocol paths are allowed', () => {
    for (const path of ['/invoke', '/delegate', '/info', '/version', '/revoke', '/delegation/status', '/encryption/networks', '/encryption/networks/abc', '/peer/generate/space']) {
      expect(isNodeProtocolPath(path)).toBe(true);
    }
    for (const path of ['/', '/admin', '/invoke/x', '/peer/generate/', '/encryption/networks/../x', '/.well-known/x']) {
      expect(isNodeProtocolPath(path)).toBe(false);
    }
  });
});

describe('requests in a node session', () => {
  test('go to the vetted address with the hostname as Host', async () => {
    const targets: string[] = [];
    const response = await withUserNodeEgress(vetted, async () => await fetch('https://node.example.com/invoke', {
      method: 'POST', body: '{"a":1}', headers: { 'content-type': 'application/json' },
    }), { connect: recordingConnector(targets) });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('ok');
    expect(targets).toEqual([PUBLIC_IP]);
    expect(seen).toEqual([{ method: 'POST', url: '/invoke', host: 'node.example.com', body: '{"a":1}' }]);
  });

  test('a second DNS answer is never used: the vetted address stays pinned', async () => {
    const answers = [[PUBLIC_IP], ['127.0.0.1']];
    let lookups = 0;
    const targets: string[] = [];
    await withVettedUserNode('https://node.example.com', async () => {
      await fetch('https://node.example.com/info');
      await fetch('https://node.example.com/info');
    }, { lookup: async () => answers[lookups++]!, connect: recordingConnector(targets) });
    expect(lookups).toBe(1);
    expect(targets).toEqual([PUBLIC_IP, PUBLIC_IP]);
  });

  test('a host that fails vetting opens no connection', async () => {
    const targets: string[] = [];
    await expect(withVettedUserNode('https://node.example.com', async () => await fetch('https://node.example.com/info'), {
      lookup: async () => ['169.254.169.254'], connect: recordingConnector(targets),
    })).rejects.toBeInstanceOf(NodeEgressError);
    expect(targets).toEqual([]);
  });

  test('redirects are returned, not followed', async () => {
    handler = (req, res) => {
      if (req.url === '/invoke') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data' });
        res.end();
        return;
      }
      res.end('followed');
    };
    const targets: string[] = [];
    const response = await withUserNodeEgress(vetted, async () => await fetch('https://node.example.com/invoke', { method: 'POST', body: 'x' }), {
      connect: recordingConnector(targets),
    });
    expect(response.status).toBe(302);
    expect(response.headers.get('location')).toBe('http://169.254.169.254/latest/meta-data');
    expect(seen.map((r) => r.url)).toEqual(['/invoke']);
  });

  test('other origins, other paths and other methods are refused', async () => {
    const targets: string[] = [];
    const options = { connect: recordingConnector(targets) };
    await withUserNodeEgress(vetted, async () => {
      await expect(fetch('https://other.example.com/invoke')).rejects.toMatchObject({ code: 'origin_not_allowed' });
      await expect(fetch('http://node.example.com/invoke')).rejects.toMatchObject({ code: 'origin_not_allowed' });
      await expect(fetch('https://node.example.com/admin')).rejects.toMatchObject({ code: 'path_not_allowed' });
      await expect(fetch('https://node.example.com/invoke', { method: 'PUT', body: 'x' })).rejects.toMatchObject({ code: 'method_not_allowed' });
    }, options);
    expect(targets).toEqual([]);
    expect(seen).toEqual([]);
  });

  test('a response over the size cap is refused', async () => {
    handler = (_req, res) => res.end('x'.repeat(4096));
    await expect(withUserNodeEgress(vetted, async () => await fetch('https://node.example.com/info'), {
      connect: recordingConnector([]), maxResponseBytes: 1024,
    })).rejects.toMatchObject({ code: 'response_too_large' });
  });

  test('a request body over the size cap is refused before connecting', async () => {
    const targets: string[] = [];
    await expect(withUserNodeEgress(vetted, async () => await fetch('https://node.example.com/invoke', { method: 'POST', body: 'x'.repeat(4096) }), {
      connect: recordingConnector(targets), maxRequestBytes: 1024,
    })).rejects.toMatchObject({ code: 'request_too_large' });
    expect(targets).toEqual([]);
  });

  test('a node that never answers times out', async () => {
    handler = () => { /* never answers */ };
    const started = Date.now();
    await expect(withUserNodeEgress(vetted, async () => await fetch('https://node.example.com/info'), {
      connect: recordingConnector([]), requestTimeoutMs: 200,
    })).rejects.toMatchObject({ code: 'timeout' });
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  test('a connection that never opens times out', async () => {
    await expect(withUserNodeEgress(vetted, async () => await fetch('https://node.example.com/info'), {
      connect: () => new Promise(() => { /* never connects */ }), connectTimeoutMs: 100,
    })).rejects.toBeInstanceOf(NodeEgressError);
  });

  test('a request the session left running after it ended is refused', async () => {
    let later: Promise<unknown> | undefined;
    await withUserNodeEgress(vetted, async () => {
      later = new Promise((resolve) => setTimeout(() => resolve(fetch('https://node.example.com/info').catch((error) => error)), 20));
    }, { connect: recordingConnector([]) });
    expect(await later).toMatchObject({ code: 'session_closed' });
  });

  test('a user node is never reached outside its session', async () => {
    await withUserNodeEgress(vetted, async () => undefined, { connect: recordingConnector([]) });
    await expect(fetch('https://node.example.com/info')).rejects.toMatchObject({ code: 'outside_session' });
  });

  test('requests outside a session pass through unchanged', async () => {
    await withUserNodeEgress(vetted, async () => undefined, { connect: recordingConnector([]) });
    const response = await fetch(`http://127.0.0.1:${port}/anything`);
    expect(await response.text()).toBe('ok');
    expect(seen.map((r) => r.url)).toEqual(['/anything']);
  });
});
