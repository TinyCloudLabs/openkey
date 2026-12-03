// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  TINYCLOUD_MCP_REQUESTER_DIDS,
  TINYCLOUD_MCP_REQUESTER_POLICY,
  VERIFIED_REQUESTERS,
  isVerifiedRequesterEntry,
  tinycloudMcpRequesters,
  verifiedApprovalRequester,
} from './delegate-link-policy';
import { requesterRefusalLine } from './requester-refusal-line';
import { signedScopeOfMessage as scopeOfMessage, type RequesterScopeRequest } from './requester-scope-policy';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';

// The hosted MCP's connection request, as `@tinycloud/mcp` builds it (packages/mcp remote-store.ts): signed by the
// address's requester key, naming the account's own delegate key as the target. The DIDs are the ones
// `tinycloud-mcp-http --print-requester-dids` prints for the secret the MCP's own tests use; no production key is here.
const DIDS = {
  hosted: 'did:key:z6MksBJXNyUpE9XueJfoi6vqJroFN59QxbMdS7MwzZxbG1Fq',
  chatgpt: 'did:key:z6MktnACg8dQdjZ6wMPHBoVoK7LqSXoUCzy3s6Wa5ToDXTXL',
  claude: 'did:key:z6MkmSMoaYiw76SsxPmGLkbZDoMuh2yMPyCHnFM1wZxxk8nB',
  grok: 'did:key:z6MkuYV34jiHRuSpG8weTWnFEQqR9cbiEz1NKLKQe7Z51Ueg',
  muse: 'did:key:z6MkmB4mEQsPKYCjPJJqr1gnhnPozBGCia4eeBHgmaR6UfeV',
};
const entries = tinycloudMcpRequesters(DIDS);
const TENANT_A = 'did:key:z6Mkm7pWmPt7DDUanxuPcqVpxjfQwbL4z5FYNJQc7UG85YbU';
const TENANT_B = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const DAY = 86_400;
const OWNER_ADDRESS = '0x5B38Da6a701c568545dCfcB03FcB875f56beddC4';
const SPACE = `tinycloud:pkh:eip155:1:${OWNER_ADDRESS}`;
const KV_READ = ['tinycloud.kv/get', 'tinycloud.kv/list'];

/** The parts of an approval request the policy reads, plus the issuer and target. */
interface McpRequest {
  issuer: string;
  requesterDid: string;
  requestVersion: number;
  targetDid: string;
  permissions: { service: string; space: string; path: string; actions: string[] }[];
  grantLifetimeSeconds: number;
  purpose: string;
  renewal?: unknown;
}

function bootstrapRequest(requester: string, target = TENANT_A): McpRequest {
  return {
    issuer: requester,
    requesterDid: requester,
    requestVersion: 1,
    targetDid: target,
    permissions: [
      { service: 'tinycloud.kv', space: 'account', path: 'spaces/', actions: KV_READ },
      { service: 'tinycloud.kv', space: 'account', path: 'applications/', actions: KV_READ },
    ],
    grantLifetimeSeconds: 30 * DAY,
    purpose: 'standing',
    renewal: { version: 1, leaseLifetimeSeconds: 90 * DAY } as unknown,
  };
}

// The message the approval page prepares for the request: the same grants as a recap, issued now for 30 days.
const PREPARED_AT = Date.parse('2030-01-01T00:00:00.000Z');
const SIGNER = { label: 'Key 0', address: OWNER_ADDRESS, chainId: 1, provenance: 'managed' as const };
function preparedMessage(permissions: { service: string; space: string; path: string; actions: string[] }[], target: string, seconds: number) {
  const att: Record<string, Record<string, unknown[]>> = {};
  for (const permission of permissions) {
    const short = permission.service.slice('tinycloud.'.length);
    att[`${SPACE}:${permission.space}/${short}/${permission.path}`] = Object.fromEntries(permission.actions.map((action) => [action, [{}]]));
  }
  const issued = new Date(PREPARED_AT);
  return [
    'mcp.tinycloud.xyz wants you to sign in with your Ethereum account:', OWNER_ADDRESS, '', '',
    `URI: ${target}#${target.slice('did:key:'.length)}`, 'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456',
    `Issued At: ${issued.toISOString()}`, `Expiration Time: ${new Date(issued.getTime() + seconds * 1000).toISOString()}`,
    'Resources:', `- ${makeRecapResource(att)}`,
  ].join('\n');
}
function signedOf(request: McpRequest, seconds = request.grantLifetimeSeconds): RequesterScopeRequest | null {
  return scopeOfMessage(preparedMessage(request.permissions, request.targetDid, seconds), SIGNER, PREPARED_AT);
}
const name = (request: McpRequest, signed = signedOf(request)) =>
  verifiedApprovalRequester(request.issuer, [], entries, request, signed);

describe('the hosted MCP connection request', () => {
  test('a new account\'s connection link is named TinyCloud MCP', () => {
    const request = bootstrapRequest(DIDS.hosted);
    expect(signedOf(request)).not.toBeNull();
    expect(name(request)).toEqual({ displayName: 'TinyCloud MCP', returnTo: 'your MCP client' });
  });

  test('every account is named, whichever delegate key it targets', () => {
    for (const target of [TENANT_A, TENANT_B]) {
      expect(name(bootstrapRequest(DIDS.hosted, target))).toEqual({ displayName: 'TinyCloud MCP', returnTo: 'your MCP client' });
    }
  });

  test('each address is named for itself', () => {
    expect(name(bootstrapRequest(DIDS.chatgpt))).toEqual({ displayName: 'ChatGPT via TinyCloud', returnTo: 'ChatGPT' });
    expect(name(bootstrapRequest(DIDS.claude))).toEqual({ displayName: 'Claude via TinyCloud', returnTo: 'Claude' });
    expect(name(bootstrapRequest(DIDS.grok))).toEqual({ displayName: 'Grok via TinyCloud', returnTo: 'Grok' });
    expect(name(bootstrapRequest(DIDS.muse))).toEqual({ displayName: 'Muse via TinyCloud', returnTo: 'Muse' });
  });

  test('a link signed by the account\'s own key is not named, which is what 0.12.0 sent', () => {
    expect(name(bootstrapRequest(TENANT_A))).toBeNull();
  });

  test('the 90 day lease is accepted, a shorter one too, and a request with no lease is a plain finite grant', () => {
    const shorter = { ...bootstrapRequest(DIDS.hosted), renewal: { version: 1, leaseLifetimeSeconds: 30 * DAY } };
    expect(name(shorter)).not.toBeNull();
    const { renewal: _lease, ...finite } = bootstrapRequest(DIDS.hosted);
    expect(name(finite)).not.toBeNull();
  });

  test('a longer lease, another renewal version or an extra renewal field is not named', () => {
    for (const renewal of [
      { version: 1, leaseLifetimeSeconds: 90 * DAY + 1 },
      { version: 2, leaseLifetimeSeconds: 90 * DAY },
      { version: 1, leaseLifetimeSeconds: 90 * DAY, forever: true },
      { version: 1, leaseLifetimeSeconds: 0 },
      { version: 1, leaseLifetimeSeconds: '7776000' },
      { leaseLifetimeSeconds: 90 * DAY },
      null,
    ]) {
      const request = { ...bootstrapRequest(DIDS.hosted), renewal };
      expect(name(request), JSON.stringify(renewal)).toBeNull();
      expect(requesterRefusalLine(DIDS.hosted, [], entries, request, signedOf(request))).toBe('This link asks to renew access, which TinyCloud MCP is not allowed to ask for.');
    }
  });

  test('a grant longer than 30 days is not named, whether asked or signed', () => {
    const longer = { ...bootstrapRequest(DIDS.hosted), grantLifetimeSeconds: 30 * DAY + 1 };
    expect(name(longer)).toBeNull();
    const request = bootstrapRequest(DIDS.hosted);
    expect(name(request, signedOf(request, 31 * DAY))).toBeNull();
  });

  test('anything beyond the two index listings is not named', () => {
    const base = bootstrapRequest(DIDS.hosted);
    const [spaces, applications] = base.permissions as [(typeof base.permissions)[number], (typeof base.permissions)[number]];
    for (const permissions of [
      [{ ...spaces, actions: [...KV_READ, 'tinycloud.kv/put'] }, applications],
      [{ ...spaces, actions: ['tinycloud.kv/del'] }, applications],
      [{ ...spaces, path: 'spaces/a/' }, applications],
      [{ ...spaces, path: 'spaces' }, applications],
      [{ ...spaces, path: '' }, applications],
      [{ ...spaces, space: 'secrets' }, applications],
      [spaces, { ...applications, service: 'tinycloud.sql', path: 'applications/' }],
      [spaces, applications, { service: 'tinycloud.kv', space: 'account', path: 'vault/secrets/', actions: ['tinycloud.kv/get'] }],
    ]) {
      const request = { ...base, permissions };
      expect(name(request), JSON.stringify(permissions)).toBeNull();
    }
  });

  test('a prepared message wider than the request is not named', () => {
    const request = bootstrapRequest(DIDS.hosted);
    const wider = scopeOfMessage(preparedMessage([...request.permissions, { service: 'tinycloud.kv', space: 'account', path: 'vault/', actions: KV_READ }], TENANT_A, 30 * DAY), SIGNER, PREPARED_AT);
    expect(wider).not.toBeNull();
    expect(name(request, wider)).toBeNull();
  });

  test('a scoped task request is not named: an assistant chooses it, so no policy covers it', () => {
    const task = {
      ...bootstrapRequest(DIDS.hosted),
      permissions: [{ service: 'tinycloud.kv', space: 'applications', path: 'agents/demo', actions: ['tinycloud.kv/get'] }],
      grantLifetimeSeconds: 3600,
      renewal: undefined,
    };
    expect(name(task)).toBeNull();
  });
});

describe('the hosted MCP requester entries', () => {
  test('every entry is well formed and carries the bounded policy', () => {
    expect(entries.map((entry) => entry.did)).toEqual(Object.values(DIDS));
    for (const entry of entries) {
      expect(isVerifiedRequesterEntry(entry), entry.displayName).toBe(true);
      expect(entry.policy).toBe(TINYCLOUD_MCP_REQUESTER_POLICY);
    }
  });

  test('an address with no DID is not listed', () => {
    expect(tinycloudMcpRequesters({ chatgpt: DIDS.chatgpt }).map((entry) => entry.displayName)).toEqual(['ChatGPT via TinyCloud']);
    expect(tinycloudMcpRequesters({})).toEqual([]);
  });

  test('the registry lists no key that is not a reviewed Ed25519 did:key', () => {
    for (const entry of VERIFIED_REQUESTERS) expect(isVerifiedRequesterEntry(entry)).toBe(true);
  });

  test('the production list holds none of the DIDs of the MCP test secret used above', () => {
    const listed = Object.values(TINYCLOUD_MCP_REQUESTER_DIDS);
    for (const did of Object.values(DIDS)) expect(listed).not.toContain(did);
  });

  test('the registry names the five production addresses, each by its own key and name', () => {
    expect(VERIFIED_REQUESTERS.map((entry) => [entry.displayName, entry.did])).toEqual([
      ['TinyCloud MCP', 'did:key:z6Mknt1jSFc5eFRnLTVTABHwb4UDkSiZhjDXYGzebpgmx5mV'],
      ['ChatGPT via TinyCloud', 'did:key:z6Mkugd97WNmyY1cBzm3rdvCXof9a8c65aC6KSjjSmorDGyb'],
      ['Claude via TinyCloud', 'did:key:z6Mkrmakacx63nvWQYgAp3wxoiME93KTWJjsEU8nmLMQkmmi'],
      ['Grok via TinyCloud', 'did:key:z6MkiE75zVgH9u3da9qRZK6X8b6DF5BhRLF1HrdDiViUTL15'],
      ['Muse via TinyCloud', 'did:key:z6MkqGPswYuq3fT76vZDduXeHLF4Xxc8XFjFC9guA5mHjYY9'],
    ]);
    expect(new Set(VERIFIED_REQUESTERS.map((entry) => entry.did)).size).toBe(5);
  });

  test('a production-listed key is named for the bootstrap request and not for a wider one', () => {
    const production = VERIFIED_REQUESTERS.find((entry) => entry.displayName === 'TinyCloud MCP')!;
    const request = bootstrapRequest(production.did);
    const named = verifiedApprovalRequester(production.did, [], VERIFIED_REQUESTERS, request, signedOf(request));
    expect(named).toEqual({ displayName: 'TinyCloud MCP', returnTo: 'your MCP client' });
    const wider = { ...request, grantLifetimeSeconds: 31 * DAY };
    expect(verifiedApprovalRequester(production.did, [], VERIFIED_REQUESTERS, wider, signedOf(wider))).toBeNull();
  });
});
