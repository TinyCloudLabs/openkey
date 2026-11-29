// TC-4472: `/api/keys/:keyId/sign` and its passkey offer refuse a revoke (a SIWE whose URI is ucan:<CID>) with no end
// time or one more than ten minutes after it was made, before a passkey is offered and before the key is unsealed.

import './tc1777-test-env';
import { beforeEach, describe, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import { privateKeyToAccount } from 'viem/accounts';
import { mockModules, replaceModules } from './mock-module';

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const address = privateKeyToAccount(privateKey).address;
const user = { id: 'user_1', email: 'test@example.com' };

let calls: string[] = [];
const unseal = mock(async () => privateKey);
const ensureTinyCloudBootstrapForApprovedSign = mock(async () => ({ status: 'complete' as const }));
const keyRecord = { id: 'key_1', userId: user.id, address, keyType: 'MANAGED', sealedBlob: 'sealed-private-key', archivedAt: null };
const prisma = {
  ethereumKey: {
    findFirst: mock(async ({ where }: { where: Record<string, unknown> }) =>
      where.userId === user.id && where.id === keyRecord.id && where.archivedAt === null ? keyRecord : null),
  },
};

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'session_1', userId: user.id, expiresAt: new Date(Date.now() + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => prisma }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({ deriveKey: mock(async () => new Uint8Array(32)), getQuote: mock(async () => 'quote'), isInTee: () => false }),
    seal: mock(async () => 'sealed-private-key'),
    unseal,
    createWalletFromPrivateKey: (key: string) => {
      const wallet = privateKeyToAccount(key as `0x${string}`);
      return {
        ...wallet,
        signMessage: async (args: { message: string }) => {
          calls.push('sign');
          return wallet.signMessage(args);
        },
      };
    },
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => address,
  }),
  '../services/tinycloud-bootstrap': () => ({ ensureTinyCloudBootstrapForApprovedSign }),
});

beforeEach(() => {
  calls = [];
  unseal.mockClear();
  prisma.ethereumKey.findFirst.mockClear();
  ensureTinyCloudBootstrapForApprovedSign.mockClear();
});

async function post(path: string, body: Record<string, unknown>, headers: Record<string, string | null> = {}) {
  const { keysRouter } = await import('../routes/keys?keys-sign-owner-revocation-window' as string);
  const sent: Record<string, string> = { 'content-type': 'application/json', origin: 'http://localhost:5173' };
  for (const [name, value] of Object.entries(headers)) {
    if (value === null) delete sent[name];
    else sent[name] = value;
  }
  return keysRouter.request(path, { method: 'POST', headers: sent, body: JSON.stringify(body) });
}
const sign = (body: Record<string, unknown>) => post('/key_1/sign', body);


const CID = 'bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgzz7nazxe';
const ORIGIN = 'https://account.tinycloud.xyz';
const revoke = (expiry: string | null, uri = `ucan:${CID}`) => [
  'account.tinycloud.xyz wants you to sign in with your Ethereum account:', address, '', '',
  `URI: ${uri}`, 'Version: 1', 'Chain ID: 1', 'Nonce: 0123456789abcdef0123456789abcdef',
  'Issued At: 2026-10-26T12:00:00.000Z', ...(expiry === null ? [] : [`Expiration Time: ${expiry}`]),
].join('\n');
const hex = (text: string) => `0x${Buffer.from(text, 'utf8').toString('hex')}`;
const withResources = (message: string, resources: string[]) => [message, 'Resources:', ...resources.map((r) => `- ${r}`)].join('\n');
const REFUSAL = {
  error: 'A request to remove access must end within 10 minutes of when it was made and carry no other permissions. This one does not, so it was not signed.',
  code: 'owner_revocation_window_refused',
};

describe('a revoke that could be held and sent later is refused', () => {
  const refused: Array<[string, string, 'raw' | undefined]> = [
    ['no end time', revoke(null), undefined],
    ['an end far away', revoke('2099-01-01T00:00:00.000Z'), undefined],
    ['an end 10 minutes and a millisecond away', revoke('2026-10-26T12:10:00.001Z'), undefined],
    ['an upper-case CID', revoke('2099-01-01T00:00:00.000Z', `ucan:${CID.toUpperCase()}`), undefined],
    ['0x hex of a far end', hex(revoke('2099-01-01T00:00:00.000Z')), 'raw'],
    ['a ReCap, though it ends in time', withResources(revoke('2026-10-26T12:05:00.000Z'), ['urn:recap:eyJhdHQiOnt9fQ']), undefined],
    ['any other resource, though it ends in time', withResources(revoke('2026-10-26T12:05:00.000Z'), ['https://example.com/']), undefined],
    ['0x hex of a ReCap', hex(withResources(revoke('2026-10-26T12:05:00.000Z'), ['urn:recap:eyJhdHQiOnt9fQ'])), 'raw'],
  ];

  test.each(refused)('%s', async (_label, message, format) => {
    const res = await sign({ message, ...(format ? { format } : {}), requestOrigin: ORIGIN });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual(REFUSAL);
    const passkey = await post('/key_1/sign/passkey', { message, ...(format ? { format } : {}), requestOrigin: ORIGIN });
    expect(passkey.status).toBe(403);
    expect(await passkey.json()).toEqual(REFUSAL);
    expect(calls).toEqual([]);
    expect(unseal).not.toHaveBeenCalled();
    expect(prisma.ethereumKey.findFirst).not.toHaveBeenCalled();
  });
});

describe('a revoke that ends within ten minutes is signed', () => {
  test.each([
    ['exactly ten minutes', revoke('2026-10-26T12:10:00.000Z')],
    ['two minutes', revoke('2026-10-26T12:02:00.000Z')],
  ])('%s', async (_label, message) => {
    const res = await sign({ message, requestOrigin: ORIGIN });
    expect(res.status).toBe(200);
    expect(calls).toEqual(['sign']);
  });

  test('another sign-in message with no end time is signed as before', async () => {
    const res = await sign({ message: revoke(null, ORIGIN), requestOrigin: ORIGIN });
    expect(res.status).toBe(200);
  });
});
