// Every message an account's key signs goes through services/message-signing.ts, the ones the TinyCloud SDK composes
// included. A storage node supplies part of those (its peer id), so it is played by a server here.
import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import { generateHostSIWEMessage, protocolVersion } from '@tinycloud/node-sdk-wasm';
import { Hono } from 'hono';
import { privateKeyToAccount } from 'viem/accounts';
import { createTinyCloudBiometricsSpaceWriter } from '../services/biometrics-space-writer';
import { SigningRefused, signMessageWithKey, tinyCloudSigner } from '../services/message-signing';

const privateKey = `0x${'22'.repeat(32)}` as const;
const { address } = privateKeyToAccount(privateKey);
const ERASE_URL = 'https://tinycloud.site/api/v1/account/erase';
const PEER = 'did:key:z6MkjHi79SMX4doJyo2w7jDTM6Fa7iX6EVZWXNbJ6RzBm3Wi';
const REFUSED = { error: "Apps can't be given this permission, so OpenKey didn't approve this request.", code: 'app_key_grant_refused' };

let peerId = PEER;
/** The identity in `/info`. A node of the owner's own may not have TinyCloud's. */
let nodeId = PEER;
let hosted = false;
/** What the node was sent, as text: a delegation is base64url and holds the signed fields. */
let received: string[] = [];
const node = Bun.serve({ port: 0, fetch: (request) => {
  const { pathname } = new URL(request.url);
  if (pathname.startsWith('/peer/generate/')) return new Response(peerId);
  if (pathname === '/info') return Response.json({ protocol: protocolVersion(), version: '1.0.0', nodeId, features: ['encryption-named-keys-v1'] });
  if (pathname !== '/delegate') return new Response('not found', { status: 404 });
  const delegation = Buffer.from(request.headers.get('authorization') ?? '', 'base64url').toString('latin1');
  received.push(delegation);
  const space = delegation.match(/tinycloud:pkh:eip155:1:0x[0-9a-fA-F]{40}:[a-z]+/)?.[0];
  if (delegation.includes(peerId)) hosted = true;
  return Response.json(hosted ? { activated: [space], skipped: [] } : { activated: [], skipped: [space] });
} });
const host = `http://127.0.0.1:${node.port}`;
const savedUrl = process.env.TINYCLOUD_URL;
process.env.TINYCLOUD_URL = host;
const { createSessionNode } = await import('../services/tinycloud-service?message-signing' as string) as typeof import('../services/tinycloud-service');
afterAll(async () => {
  if (savedUrl === undefined) delete process.env.TINYCLOUD_URL;
  else process.env.TINYCLOUD_URL = savedUrl;
  await node.stop(true);
});
beforeEach(() => {
  peerId = PEER;
  nodeId = PEER;
  hosted = false;
  received = [];
});

const biometrics = (storageHost: string | null) => createTinyCloudBiometricsSpaceWriter({
  nodeUrl: storageHost ? 'https://node.tinycloud.xyz' : host,
  unsealKey: async () => privateKey,
  runUserNode: async (_host, run) => {
    nodeId = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    return await run(host);
  },
}).ensureSpace!({
  ownerDid: `did:pkh:eip155:1:${address}`, storageHost,
  keyRecord: { id: 'key', userId: 'user', address, keyType: 'MANAGED', sealedBlob: 'sealed', sealingContext: null } as never,
});

describe('a session with a storage node', () => {
  test('creates its space with the peer id of an honest node', async () => {
    await createSessionNode(privateKey.slice(2), 'openkey').signIn();
    expect(received.some((delegation) => delegation.includes(PEER))).toBe(true);
  });

  test.each<[string, () => Promise<unknown>]>([
    ['variables', () => createSessionNode(privateKey.slice(2), 'openkey').signIn()],
    ['secrets', () => createSessionNode(privateKey.slice(2), 'secrets').signIn()],
    ['biometrics on TinyCloud', () => biometrics(null)],
    ["biometrics on the owner's own node", () => biometrics('https://node.alex.example')],
  ])('%s: a peer id that is a refused address is not signed', async (_, signIn) => {
    peerId = ERASE_URL;
    await expect(signIn()).rejects.toThrow();
    expect(received.length).toBeGreaterThan(0);
    expect(received.filter((delegation) => delegation.includes(ERASE_URL))).toEqual([]);
  });

  test("the owner's own node must name an Ed25519 key as its peer id", async () => {
    peerId = 'https://anything.example/';
    await expect(biometrics('https://node.alex.example')).rejects.toThrow("isn't a key DID");
    expect(received.filter((delegation) => delegation.includes(peerId))).toEqual([]);
  });
});

test('the signer for the SDK signs as the key itself, on its chain', async () => {
  const signer = tinyCloudSigner(privateKey.slice(2), { chainId: 10 });
  expect([await signer.getAddress(), await signer.getChainId()]).toEqual([address, 10]);
  const expected = await privateKeyToAccount(privateKey).signMessage({ message: 'hello' });
  expect(await signer.signMessage('hello')).toBe(expected);
  expect(await signer.signMessage(new TextEncoder().encode('hello'))).toBe(expected);
});

test('on the own node, the signer still signs a sign-in for a session key and a host message for a key', async () => {
  const signer = tinyCloudSigner(privateKey, { ownNode: true });
  const siwe = (peer: string) => generateHostSIWEMessage({
    address, chainId: 1, domain: 'openkey.so', issuedAt: new Date().toISOString(), spaceId: `tinycloud:pkh:eip155:1:${address}:default`, peerId: peer,
  });
  expect(await signer.signMessage(siwe(PEER))).toMatch(/^0x/);
  expect(await signer.signMessage(siwe(`${PEER}#${PEER.slice(8)}`))).toMatch(/^0x/);
  await expect(signer.signMessage(siwe('did:web:node.example'))).rejects.toThrow("isn't a key DID");
});

test('a refusal is a 403 with the answer of the early check, through a router with its own error handler too', async () => {
  const router = new Hono();
  router.onError((error) => { throw error; });
  router.get('/', async (c) => c.text(await signMessageWithKey(privateKey, `x\nURI: ${ERASE_URL}`)));
  const app = new Hono().route('/', router);
  app.onError((error, c) => error instanceof SigningRefused ? error.getResponse() : c.text('500', 500));
  const response = await app.request('/');
  expect([response.status, await response.json()]).toEqual([403, REFUSED]);
});

describe('reads long hex messages correctly', () => {
  // Characters of the hex text.
  test.each([1_000, 1_200_000, 2_000_000, 4_000_000])('%d characters', async (length) => {
    const { checkSignableMessage, decodeHexUtf8, hexBytes } = await import('../services/siwe-origin');
    const text = `x\nURI: ${ERASE_URL}\nNonce: abcdefgh\n`;
    const padded = text + 'a'.repeat(length / 2 - text.length);
    const hex = `0x${Buffer.from(padded).toString('hex')}`;
    expect(hex.length).toBe(length + 2);
    expect(decodeHexUtf8(hex)).toBe(padded);
    expect(hexBytes(hex)).toEqual(new Uint8Array(Buffer.from(padded)));
    // It has a URI and a nonce line, so it is read as a sign-in for another site.
    expect(checkSignableMessage(hex, 'https://app.example')).toMatchObject({ siwe: true, ok: false });
    for (const message of [hex, { raw: hex as `0x${string}` }, { raw: new Uint8Array(Buffer.from(padded)) }]) {
      await expect(signMessageWithKey(privateKey, message)).rejects.toBeInstanceOf(SigningRefused);
    }
  });

  test('and what is not hex is not read as hex', async () => {
    const { decodeHexUtf8, hexBytes } = await import('../services/siwe-origin');
    for (const text of ['', '0', '0x1', '0xzz', '0x0g', '0x/0', '0x@0', '0x`0', '61', ' 0x61']) expect([hexBytes(text), decodeHexUtf8(text)]).toEqual([null, null]);
    expect([hexBytes('0x'), decodeHexUtf8('0x')]).toEqual([new Uint8Array(), null]);
    expect(decodeHexUtf8('0x4a4B6c6D')).toBe('JKlm');
  });
});

// Whoever may turn a private key into a signer, and why. Everything else asks services/message-signing.ts.
const MAY_SIGN: Record<string, string> = {
  'apps/api/src/services/message-signing.ts': 'the one place that signs messages',
  'apps/api/src/routes/keys.ts': 'typed data, which is not a message',
  'packages/tee/src/export.ts': 'derives the address of an exported key',
  'packages/tee/src/index.ts': 'exports the functions of this package',
  'packages/tee/src/legacy-root.ts': 'checks the signatures of the old key server',
  'packages/tee/src/nostr.ts': 'Nostr events, with a key of their own',
  'packages/tee/src/wallet.ts': 'makes keys and wallets',
};
const SIGNERS = /createWalletFromPrivateKey|privateKeyToAccount|mnemonicToAccount|hdKeyToAccount|\btoAccount\b|viem\/accounts|PrivateKeySigner|\bsecp256k1\b|\bSigningKey\b|\b(?:HDNode)?Wallet\b|signEthereumMessage/;

/** The arguments of every `new TinyCloudNode(…)`. */
function nodeConfigs(source: string): string[] {
  return source.split('new TinyCloudNode(').slice(1).map((rest) => {
    let depth = 1;
    let end = 0;
    for (; depth > 0 && end < rest.length; end++) depth += '({['.includes(rest[end]!) ? 1 : ')}]'.includes(rest[end]!) ? -1 : 0;
    return rest.slice(0, end - 1).trim();
  });
}
/** A node config that holds the key, or that hides what it holds: not written out, or spread from a variable. */
const holdsKey = (config: string) => !config.startsWith('{') || /(?:(?<!\$)\{|[,\s])privateKey\s*[,:}]|\.\.\.\w/.test(config);
const makesSigner = (source: string) => SIGNERS.test(source) || nodeConfigs(source).some(holdsKey);

const root = new URL('../../../../', import.meta.url).pathname;
const code = (source: string) => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');

test('only the listed files turn a private key into a signer', async () => {
  const found: string[] = [];
  for (const folder of ['apps/api/src', 'packages/tee/src']) {
    for await (const file of new Bun.Glob('**/*.ts').scan(`${root}${folder}`)) {
      if (/__tests__|\.test\.ts$/.test(file)) continue;
      if (makesSigner(code(await Bun.file(`${root}${folder}/${file}`).text()))) found.push(`${folder}/${file}`);
    }
  }
  expect(found.sort()).toEqual(Object.keys(MAY_SIGN).sort());
});

test.each([
  `import { createWalletFromPrivateKey } from '@openkey/tee';`, `const tee = await import('@openkey/tee'); tee.createWalletFromPrivateKey(key)`,
  `import { createWalletFromPrivateKey as wallet } from '@openkey/tee';`, `import { privateKeyToAccount } from 'viem/accounts';`,
  `import * as accounts from 'viem/accounts';`, `import { signMessage } from 'viem/accounts';`, `const { sign } = await import("viem/accounts");`,
  `import { Wallet } from 'ethers';`, `import { SigningKey } from 'ethers';`, `import { ethers } from 'ethers'; new ethers.Wallet(key)`,
  `import { PrivateKeySigner } from '@tinycloud/node-sdk';`, `import { secp256k1 } from '@noble/curves/secp256k1.js';`,
  `new TinyCloudNode({\n  host,\n  privateKey,\n})`, `new TinyCloudNode({ host, privateKey: key })`,
  `new TinyCloudNode(config)`, `new TinyCloudNode({ ...input, host })`,
])('it would notice %s', (source) => {
  expect(makesSigner(code(source))).toBe(true);
});
