// TC-4436: the egress guard for a node the owner typed on OpenKey's account setup page. The address rules, the
// non-public address ranges, the pin (one resolution, one address, SNI and certificate for the name), and what the
// HTTP/1.1 client accepts from the node. A fake resolver stands in for DNS; requests go over real TLS to a loopback
// server whose certificate names the node.
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import tls from 'node:tls';
import { jsonAnswer, rawAnswer, startOwnNodeTlsServer, type NodeResponder, type OwnNodeTlsServer } from './own-node-tls-server';

const guard = await import('../services/own-node-egress?own-node-egress' as string) as typeof import('../services/own-node-egress');
const { OwnNodeError, canonicalOwnNodeOrigin, connectPinned, isPublicAddress, openOwnNode } = guard;

const NODE = 'https://node.example.com';
const PUBLIC_V4 = '93.184.216.34';
const PUBLIC_V6 = '2606:2800:220:1:248:1893:25c8:1946';
const OWN_SERVER_V4 = '66.220.6.105';

let server: OwnNodeTlsServer;
let dialed: string[];
let lookups: string[];
/** The addresses each name resolves to, in order of the lookups: the last entry repeats. */
let dns: Record<string, string[][]>;
const originalEnv = { auth: process.env.BETTER_AUTH_URL, webauthn: process.env.WEBAUTHN_ORIGIN, cors: process.env.CORS_ORIGIN };

function resolveFake(hostname: string): Promise<string[]> {
  lookups.push(hostname);
  const answers = dns[hostname];
  if (!answers) return Promise.reject(new Error('ENOTFOUND'));
  const count = lookups.filter((name) => name === hostname).length;
  return Promise.resolve(answers[Math.min(count, answers.length) - 1] ?? []);
}

async function start(respond: NodeResponder, names: readonly string[] = ['node.example.com']) {
  server = await startOwnNodeTlsServer(names, respond);
  guard.setOwnNodeNetworkForTests({
    resolve: resolveFake,
    // Whatever address the guard pinned, the test dials the loopback server under the guard's SNI name.
    connect: (address, servername) => {
      dialed.push(address);
      return connectPinned('127.0.0.1', servername, { port: server.port, ca: server.ca });
    },
  });
}

beforeEach(() => {
  dialed = [];
  lookups = [];
  process.env.BETTER_AUTH_URL = 'https://api.openkey.test';
  process.env.WEBAUTHN_ORIGIN = 'https://openkey.test';
  process.env.CORS_ORIGIN = 'https://openkey.test';
  dns = {
    'node.example.com': [[PUBLIC_V4]],
    // OpenKey's and TinyCloud's own servers.
    'openkey.so': [['104.21.74.20']],
    'api.openkey.so': [[OWN_SERVER_V4]],
    'registry.tinycloud.xyz': [[OWN_SERVER_V4]],
    'node.tinycloud.xyz': [['104.21.84.24', '2606:4700:3030::6815:5418']],
    'tee.node.tinycloud.xyz': [[OWN_SERVER_V4]],
    'api.openkey.test': [['198.51.100.7']],
    'openkey.test': [['198.51.100.8']],
  };
  guard.resetOwnNodeLimitsForTests();
});

afterEach(() => {
  server?.stop();
  guard.setOwnNodeNetworkForTests();
  for (const [name, value] of Object.entries({ BETTER_AUTH_URL: originalEnv.auth, WEBAUTHN_ORIGIN: originalEnv.webauthn, CORS_ORIGIN: originalEnv.cors })) {
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
  }
});

async function refusal(work: Promise<unknown>): Promise<string> {
  try {
    await work;
  } catch (error) {
    expect(error).toBeInstanceOf(OwnNodeError);
    return (error as InstanceType<typeof OwnNodeError>).code;
  }
  throw new Error('expected a refusal');
}

describe('TC-4436 own node address', () => {
  test('an exact https origin is taken, lowercased, with at most one trailing slash', () => {
    expect(canonicalOwnNodeOrigin('https://node.example.com')).toBe(NODE);
    expect(canonicalOwnNodeOrigin('https://Node.Example.COM/')).toBe(NODE);
    expect(canonicalOwnNodeOrigin('https://xn--nxasmq6b.example')).toBe('https://xn--nxasmq6b.example');
  });

  test.each([
    'http://node.example.com', 'ftp://node.example.com', 'file:///etc/passwd', 'data:text/plain,x', 's3://bucket/key',
    'https://node.example.com:443', 'https://node.example.com:8443', 'https://user@node.example.com',
    'https://user:pass@node.example.com', 'https://node.example.com/path', 'https://node.example.com//',
    'https://node.example.com?x=1', 'https://node.example.com#x', 'https://node.example.com.', 'https://localhost',
    'https://127.1', 'https://2130706433', 'https://0x7f000001', 'https://[::1]', 'https://[::ffff:127.0.0.1]',
    'https://169.254.169.254', 'https://93.184.216.34', 'https://nöde.example.com', 'https://-node.example.com',
    'https://node_x.example.com', ' https://node.example.com', 'https://node.example.com ', '', 'https://', 42,
  ])('%p is refused', (raw) => {
    expect(canonicalOwnNodeOrigin(raw)).toBeNull();
  });
});

describe('TC-4436 public addresses', () => {
  test.each([
    '0.0.0.0', '0.1.2.3', '10.0.0.1', '100.64.0.1', '100.127.255.254', '127.0.0.1', '127.255.255.255', '169.254.169.254',
    '172.16.0.1', '172.31.255.255', '192.0.0.8', '192.0.2.1', '192.88.99.1', '192.168.1.1', '198.18.0.1',
    '198.51.100.1', '203.0.113.9', '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:93.184.216.34', '::127.0.0.1', '64:ff9b::7f00:1',
    '64:ff9b::5db8:d822', '2002:7f00:1::', '2001::1', '2001:0:4136:e378:8000:63bf:3fff:fdd2', '2001:db8::1',
    'fc00::1', 'fd00:ec2::254', 'fe80::1', 'fec0::1', 'ff02::1', '3fff::1', 'fe80::1%eth0', 'not-an-ip', '',
  ])('%p is not public', (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  test.each([PUBLIC_V4, '8.8.8.8', '1.1.1.1', '100.63.255.255', '100.128.0.1', '172.32.0.1', PUBLIC_V6, '2a00:1450:4001:81b::200e'])(
    '%p is public', (address) => {
      expect(isPublicAddress(address)).toBe(true);
    },
  );
});

describe('TC-4436 resolving the node', () => {
  test.each([
    ['a private address', ['10.0.0.5']],
    ['loopback', ['127.0.0.1']],
    ['the metadata address', ['169.254.169.254']],
    ['a v4-mapped loopback', ['::ffff:127.0.0.1']],
    ['one public and one private address', [PUBLIC_V4, '192.168.0.10']],
    ['an address of our own servers', [OWN_SERVER_V4]],
    ['our own node address in another spelling', ['2606:4700:3030:0:0:0:6815:5418']],
    ['no address', []],
  ])('a name that resolves to %s is refused before any connection', async (_, addresses) => {
    await start(() => {});
    dns['node.example.com'] = [addresses];
    expect(await refusal(openOwnNode(NODE))).toBe('own_node_refused');
    expect(dialed).toEqual([]);
    expect(server.requests).toEqual([]);
  });

  test('a name that does not resolve is refused', async () => {
    await start(() => {});
    delete dns['node.example.com'];
    expect(await refusal(openOwnNode(NODE))).toBe('own_node_refused');
    expect(dialed).toEqual([]);
  });

  test('a lookup that fails for one of our own names refuses too', async () => {
    await start(() => {});
    delete dns['registry.tinycloud.xyz'];
    expect(await refusal(openOwnNode(NODE))).toBe('own_node_refused');
  });

  test.each([
    'https://openkey.so', 'https://evil.openkey.so', 'https://api.openkey.so', 'https://registry.tinycloud.xyz',
    'https://x.node.tinycloud.xyz', 'https://openkey.test', 'https://deep.api.openkey.test',
  ])('%p, a name of our own, is refused before any lookup', async (origin) => {
    await start(() => {});
    expect(await refusal(openOwnNode(origin))).toBe('own_node_refused');
    expect(lookups).not.toContain(new URL(origin).hostname);
    expect(dialed).toEqual([]);
  });

  test('an origin that is not canonical is refused', async () => {
    await start(() => {});
    expect(await refusal(openOwnNode('https://Node.example.com'))).toBe('own_node_refused');
    expect(lookups).toEqual([]);
  });
});

describe('TC-4436 the pin', () => {
  test('rebinding: the name is resolved once, and every request goes to the vetted address', async () => {
    await start((_, socket) => socket.end(jsonAnswer({ ok: true })));
    // The first answer is public; every later answer is loopback.
    dns['node.example.com'] = [[PUBLIC_V4], ['127.0.0.1']];
    const node = await openOwnNode(NODE);
    expect(node.address).toBe(PUBLIC_V4);

    for (const path of ['/info', '/.well-known/tinycloud/node-keys', '/delegate']) {
      expect((await node.fetch(`${NODE}${path}`)).status).toBe(200);
    }

    expect(lookups.filter((name) => name === 'node.example.com')).toEqual(['node.example.com']);
    expect(dialed).toEqual([PUBLIC_V4, PUBLIC_V4, PUBLIC_V4]);
    expect(server.requests.map((request) => [request.sni, request.headers.host, request.path])).toEqual([
      ['node.example.com', 'node.example.com', '/info'],
      ['node.example.com', 'node.example.com', '/.well-known/tinycloud/node-keys'],
      ['node.example.com', 'node.example.com', '/delegate'],
    ]);
  });

  test('a fetch for any other origin is refused without a connection', async () => {
    await start(() => {});
    const node = await openOwnNode(NODE);
    for (const url of ['https://other.example.com/info', 'http://node.example.com/info', 'https://node.example.com:8443/info', 'https://user@node.example.com/info']) {
      expect(await refusal(node.fetch(url))).toBe('own_node_refused');
    }
    expect(dialed).toEqual([]);
  });

  test('the real connection dials the address, sends the name as SNI and checks the certificate for the name', async () => {
    await start((_, socket) => socket.end(jsonAnswer({ ok: true })));
    // The production connector, against the loopback server: "node.example.com" is never resolved by anyone.
    const answer = (servername: string) => new Promise<string>((resolve) => {
      const socket = connectPinned('127.0.0.1', servername, { port: server.port, ca: server.ca });
      socket.on('secureConnect', () => { socket.destroy(); resolve('connected'); });
      socket.on('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'));
    });
    expect(await answer('node.example.com')).toBe('connected');
    expect(await answer('other.example.com')).toBe('ERR_TLS_CERT_ALTNAME_INVALID');
    expect(server.requests).toEqual([]);
  });

  test('a node whose certificate is for another name is refused', async () => {
    await start((_, socket) => socket.end(jsonAnswer({ ok: true })), ['other.example.com']);
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_unreachable');
    expect(server.requests).toEqual([]);
  });

  test('an untrusted (self-signed, no CA given) certificate is refused', async () => {
    await start((_, socket) => socket.end(jsonAnswer({ ok: true })));
    guard.setOwnNodeNetworkForTests({ resolve: resolveFake, connect: (_, servername) => tls.connect({ host: '127.0.0.1', port: server.port, servername }) });
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_unreachable');
  });

  test('the request carries the method, headers and body, and no redirect is followed', async () => {
    await start((_, socket) => socket.end(rawAnswer(201, '{"activated":[]}')));
    const node = await openOwnNode(NODE);
    const response = await node.fetch(`${NODE}/delegate?x=1`, { method: 'POST', headers: { Authorization: 'sig', 'Content-Type': 'application/json' }, body: '{"a":1}' });
    expect(response.status).toBe(201);
    expect(await response.json()).toEqual({ activated: [] });
    expect(server.requests[0]).toMatchObject({
      method: 'POST', path: '/delegate?x=1', body: '{"a":1}',
      headers: { host: 'node.example.com', authorization: 'sig', 'content-type': 'application/json', 'content-length': '7', connection: 'close' },
    });
  });
});

describe('TC-4436 what the node may answer', () => {
  test.each([300, 301, 302, 303, 304, 307, 308])('a %p is refused and its location is not requested', async (status) => {
    await start((_, socket) => socket.end(rawAnswer(status, '', { location: 'https://node.example.com/elsewhere' })));
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/delegate`, { method: 'POST', body: 'signed' }))).toBe('own_node_redirect');
    expect(server.requests.map((request) => request.path)).toEqual(['/delegate']);
  });

  test('a 100 Continue is followed by the real answer', async () => {
    await start((_, socket) => socket.end(Buffer.concat([Buffer.from('HTTP/1.1 100 Continue\r\n\r\n'), jsonAnswer({ ok: 1 })])));
    const node = await openOwnNode(NODE);
    expect(await (await node.fetch(`${NODE}/info`)).json()).toEqual({ ok: 1 });
  });

  test('a body that declares more than 64 KiB is refused', async () => {
    await start((_, socket) => socket.end(rawAnswer(200, 'x'.repeat(64 * 1024 + 1))));
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_response_too_large');
  });

  test('a chunked body that crosses 64 KiB is refused', async () => {
    const chunk = 'y'.repeat(16 * 1024);
    await start((_, socket) => {
      socket.write('HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n');
      for (let index = 0; index < 5; index += 1) socket.write(`${chunk.length.toString(16)}\r\n${chunk}\r\n`);
      socket.end('0\r\n\r\n');
    });
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_response_too_large');
  });

  test('a body with no length that crosses 64 KiB before the node closes is refused', async () => {
    await start((_, socket) => socket.end(Buffer.concat([Buffer.from('HTTP/1.1 200 OK\r\n\r\n'), Buffer.alloc(64 * 1024 + 1, 0x7a)])));
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_response_too_large');
  });

  test('headers over 16 KiB are refused', async () => {
    await start((_, socket) => socket.end(rawAnswer(200, '{}', { 'x-big': 'h'.repeat(16 * 1024 + 1) })));
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_response_too_large');
  });

  test('a chunked body within the limit is read whole', async () => {
    await start((_, socket) => socket.end('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{"a"\r\n3;ext=1\r\n:1}\r\n0\r\nx-trailer: 1\r\n\r\n'));
    const node = await openOwnNode(NODE);
    expect(await (await node.fetch(`${NODE}/info`)).json()).toEqual({ a: 1 });
  });

  test('a body cut short is refused', async () => {
    await start((_, socket) => socket.end(Buffer.concat([Buffer.from('HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n'), Buffer.from('{}')])));
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_unreachable');
  });

  test('an answer that is not HTTP/1.1 is refused', async () => {
    await start((_, socket) => socket.end('SSH-2.0-OpenSSH\r\n\r\n'));
    const node = await openOwnNode(NODE);
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_unreachable');
  });

  // A real (short) wait: the limit is the client's own timer running against a socket.
  test("a node that stalls its body hits the connection's time limit", async () => {
    await start((_, socket) => socket.write('HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{"slow":'));
    const node = await openOwnNode(NODE, { requestTimeoutMs: 300 });
    const started = Date.now();
    expect(await refusal(node.fetch(`${NODE}/info`))).toBe('own_node_timeout');
    expect(Date.now() - started).toBeGreaterThanOrEqual(290);
  });

  test("the caller's signal ends a request early", async () => {
    await start(() => {});
    const node = await openOwnNode(NODE);
    const reason = new Error('caller gave up');
    const controller = new AbortController();
    const pending = node.fetch(`${NODE}/info`, { signal: controller.signal });
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });

  test('no node text reaches an error message', async () => {
    const text = 'node-text-91b2-do-not-store';
    for (const answer of [rawAnswer(302, text, { location: text }), rawAnswer(200, text.repeat(5000)), Buffer.from(`${text}\r\n\r\n`)]) {
      await start((_, socket) => socket.end(answer));
      const node = await openOwnNode(NODE);
      const error = await node.fetch(`${NODE}/info`).catch((caught: unknown) => caught);
      expect(String((error as Error).message)).not.toContain(text);
      server.stop();
    }
  });
});

describe('TC-4436 own-node limits', () => {
  test('an owner gets five prepares a minute and twenty an hour', () => {
    const now = Date.now();
    for (let index = 0; index < 5; index += 1) expect(guard.takeOwnNodeAttempt('owner-a', now)).toBe(true);
    expect(guard.takeOwnNodeAttempt('owner-a', now)).toBe(false);
    expect(guard.takeOwnNodeAttempt('owner-b', now)).toBe(true);
    let at = now;
    for (let minute = 1; minute < 4; minute += 1) {
      at = now + minute * 61_000;
      for (let index = 0; index < 5; index += 1) expect(guard.takeOwnNodeAttempt('owner-a', at)).toBe(true);
    }
    expect(guard.takeOwnNodeAttempt('owner-a', at + 61_000)).toBe(false);
    expect(guard.takeOwnNodeAttempt('owner-a', now + 60 * 60_000 + 1)).toBe(true);
  });

  test('at most four own-node setups run at once', async () => {
    const release = Promise.withResolvers<void>();
    const running = Array.from({ length: 4 }, () => guard.withOwnNodeSlot(() => release.promise));
    expect(await refusal(guard.withOwnNodeSlot(async () => {}))).toBe('own_node_busy');
    release.resolve();
    await Promise.all(running);
    await guard.withOwnNodeSlot(async () => {});
  });
});
