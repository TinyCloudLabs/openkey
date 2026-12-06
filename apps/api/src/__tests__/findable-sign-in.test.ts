// "Make your TinyCloud findable": what the API publishes, and when. The record is chosen by the server, create-only and
// sequence 0; any answer but a canonical absence in BOTH registry tables, or a node that does not confirm hosting,
// publishes nothing.
import { describe, expect, test } from 'bun:test';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  REGISTRY_NOT_FOUND_BODY,
  registryOwnerKeyV2,
  registryOwnerSubjectV1,
  verifyLocationRecord,
} from '@tinycloud/sdk-core';
import { approvalRequestDigest } from '../services/approval-passkey';
import {
  FINDABLE_NODE_HOST,
  findablePasskeyBinding,
  publishFindableRecord,
  readRegistryAbsence,
} from '../services/findable-sign-in';

const account = privateKeyToAccount(generatePrivateKey());
const subject = registryOwnerSubjectV1(account.address, 1);
const REGISTRY = 'https://registry.tinycloud.xyz';
const V1_URL = `${REGISTRY}/v1/locations/${encodeURIComponent(subject)}`;
const V2_URL = `${REGISTRY}/v2/locations/${encodeURIComponent(registryOwnerKeyV2(subject))}`;

const db = (row: { chainId: number } | null) => ({
  tinyCloudBootstrapState: { findFirst: async () => row },
}) as never;
const signMessage = (message: string) => account.signMessage({ message });
const notFound = () => new Response(REGISTRY_NOT_FOUND_BODY, { status: 404 });

type Call = { url: string; init?: RequestInit };
/** A registry double: answers per URL, records every call. */
function registry(answers: { v1?: () => Response; v2?: () => Response; put?: () => Response }) {
  const calls: Call[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    if (init?.method === 'PUT') return (answers.put ?? (() => new Response('', { status: 201 })))();
    if (url === V2_URL) return (answers.v2 ?? notFound)();
    if (url === V1_URL) return (answers.v1 ?? notFound)();
    throw new Error(`unexpected request ${url}`);
  }) as typeof fetch;
  return { calls, fetchImpl, puts: () => calls.filter((call) => call.init?.method === 'PUT') };
}

const hosted = async () => true;
const run = (fetchImpl: typeof fetch, extra: Partial<Parameters<typeof publishFindableRecord>[0]> = {}) =>
  publishFindableRecord({
    address: account.address, db: db({ chainId: 1 }), keyId: 'key-1', signMessage, fetchImpl, probe: hosted,
    now: () => new Date('2026-12-05T12:00:00.000Z'), ...extra,
  });

describe('the record the server publishes', () => {
  test('is the default node only, v1, sequence 0, signed by the owner, sent once with redirects refused', async () => {
    const { puts, fetchImpl } = registry({});
    expect(await run(fetchImpl)).toBe('published');
    const [put] = puts();
    expect(puts()).toHaveLength(1);
    expect(put!.url).toBe(V1_URL);
    expect(put!.init!.redirect).toBe('error');
    const record = JSON.parse(String(put!.init!.body));
    expect(Object.keys(record).sort()).toEqual(['multiaddrs', 'sequence', 'signature', 'subject', 'updated_at', 'version']);
    expect(record).toMatchObject({
      version: 1, subject, sequence: 0, multiaddrs: ['/dns/node.tinycloud.xyz/tcp/443/tls/http'],
      updated_at: '2026-12-05T12:00:00.000Z',
    });
    expect(await verifyLocationRecord(record)).toBe(true);
    expect(FINDABLE_NODE_HOST).toBe('https://node.tinycloud.xyz');
  });

  test('is never written over a v1 or a v2 record, or on an answer that is not a canonical absence', async () => {
    const cases: Array<[string, Parameters<typeof registry>[0]]> = [
      ['a v1 record', { v1: () => new Response('{}', { status: 200 }) }],
      ['a v2 record', { v2: () => new Response('{}', { status: 200 }) }],
      ['a 404 with another body', { v2: () => new Response('nope', { status: 404 }) }],
      ['a registry error on v1', { v1: () => new Response('', { status: 500 }) }],
      ['a registry error on v2', { v2: () => new Response('', { status: 503 }) }],
      ['a refusal', { v1: () => new Response('', { status: 403 }) }],
    ];
    for (const [name, answers] of cases) {
      const { puts, fetchImpl } = registry(answers);
      expect(await run(fetchImpl), name).toMatch(/^skipped_registry_/);
      expect(puts(), name).toHaveLength(0);
    }
    const unreachable = registry({});
    const refused = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === V2_URL) throw new Error('offline');
      return unreachable.fetchImpl(input, init);
    }) as typeof fetch;
    expect(await run(refused)).toBe('skipped_registry_unreachable');
    expect(unreachable.puts()).toHaveLength(0);
  });

  test('is not sent when the node does not confirm hosting, or the setup row is not complete', async () => {
    const asked = registry({});
    expect(await run(asked.fetchImpl, { probe: async () => false })).toBe('skipped_not_hosted');
    expect(await run(asked.fetchImpl, { probe: async () => { throw new Error('boom'); } })).toBe('skipped_not_hosted');
    expect(await run(asked.fetchImpl, { db: db(null) })).toBe('skipped_not_hosted');
    expect(asked.calls).toHaveLength(0);
  });

  test('rereads both tables after the node answers: a record that appears meanwhile stops the publish', async () => {
    const order: string[] = [];
    const { puts, fetchImpl } = registry({
      v1: () => { order.push('v1'); return new Response('{}', { status: 200 }); },
    });
    const outcome = await run(fetchImpl, { probe: async () => { order.push('probe'); return true; } });
    expect(outcome).toBe('skipped_registry_exists');
    expect(order[0]).toBe('probe');
    expect(puts()).toHaveLength(0);
  });

  test('a registry that rejects the create (a record won the race in the v1 table) is final: no retry, no second write', async () => {
    const { puts, fetchImpl } = registry({ put: () => new Response('conflict', { status: 409 }) });
    expect(await run(fetchImpl)).toBe('failed_409');
    expect(puts()).toHaveLength(1);
  });

  test('a registry that fails the create leaves no exception and no retry', async () => {
    const { puts, fetchImpl } = registry({ put: () => { throw new Error('socket closed'); } });
    expect(await run(fetchImpl)).toBe('failed_error');
    expect(puts()).toHaveLength(1);
  });
});

describe('absence', () => {
  test('is read from both tables', async () => {
    const { calls, fetchImpl } = registry({});
    expect(await readRegistryAbsence(account.address, fetchImpl)).toBe('absent');
    expect(calls.map((call) => call.url).sort()).toEqual([V1_URL, V2_URL].sort());
  });
});

describe('the passkey binding', () => {
  const base = { purpose: 'key_sign', requestDigest: approvalRequestDigest('key-1', 'personal_sign', 'message', 'https://app.example') };

  test('differs from the plain request, keeps its purpose, and depends on the owner address', () => {
    const ticked = findablePasskeyBinding(base, account.address);
    expect(ticked.purpose).toBe(base.purpose);
    expect(ticked.requestDigest).not.toBe(base.requestDigest);
    const other = privateKeyToAccount(generatePrivateKey()).address;
    expect(findablePasskeyBinding(base, other).requestDigest).not.toBe(ticked.requestDigest);
    const changed = { ...base, requestDigest: approvalRequestDigest('key-1', 'personal_sign', 'other message', 'https://app.example') };
    expect(findablePasskeyBinding(changed, account.address).requestDigest).not.toBe(ticked.requestDigest);
  });
});
