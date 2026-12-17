// The delegate page activates on the nodes the owner's signed location record lists read-write for the requested
// space (as the API reports them); with no record, no place for the space, or no answer it activates on the requested
// host as before.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { delegateActivationPlan } from './delegate-activation-hosts';

const ADDRESS = '0xFCAd0B19bB29D4674531d6f115237E16AfCE377c';
const SPACE = `tinycloud:pkh:eip155:1:${ADDRESS}:default`;
const TINYCLOUD = 'https://node.tinycloud.xyz';
const OWN_NODE = 'https://tc.owner.example';
const API = 'https://api.openkey.example';

function api(answer: { status: number; body?: unknown } | 'down') {
  const requests: Array<{ url: string; init?: RequestInit }> = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    requests.push({ url: String(input), init });
    if (answer === 'down') throw new TypeError('fetch failed');
    return new Response(JSON.stringify(answer.body ?? {}), { status: answer.status, headers: { 'content-type': 'application/json' } });
  }) as typeof globalThis.fetch;
  return { fetch, requests };
}

function plan(fetch: typeof globalThis.fetch, hostActivated = false) {
  return delegateActivationPlan({ spaceId: SPACE, requestedHost: TINYCLOUD, hostActivated, apiUrl: API, fetch });
}

describe('delegateActivationPlan', () => {
  test('asks the API for the space, with the session', async () => {
    const { fetch, requests } = api({ status: 200, body: { hosts: [TINYCLOUD, OWN_NODE] } });
    expect(await plan(fetch)).toEqual({ hosts: [TINYCLOUD, OWN_NODE], source: 'registry' });
    expect(requests).toHaveLength(1);
    expect(requests[0]!.url).toBe(`${API}/api/delegate/activation-hosts?space=${encodeURIComponent(SPACE)}`);
    expect(requests[0]!.init?.credentials).toBe('include');
  });

  test('the server already activated on the requested host: only the other listed nodes', async () => {
    const { fetch } = api({ status: 200, body: { hosts: [TINYCLOUD, OWN_NODE] } });
    expect(await plan(fetch, true)).toEqual({ hosts: [OWN_NODE], source: 'registry' });
  });

  test('space only on the owner\'s node: activates there, not on the requested default', async () => {
    const { fetch } = api({ status: 200, body: { hosts: [OWN_NODE] } });
    expect(await plan(fetch)).toEqual({ hosts: [OWN_NODE], source: 'registry' });
    expect(await plan(fetch, true)).toEqual({ hosts: [OWN_NODE], source: 'registry' });
  });

  test('origins only, once each', async () => {
    const { fetch } = api({ status: 200, body: { hosts: [`${OWN_NODE}/`, OWN_NODE, 'ftp://x.example', 'not a url', 7] } });
    expect(await plan(fetch)).toEqual({ hosts: [OWN_NODE], source: 'registry' });
  });

  test('no record (no hosts): the requested host, as before', async () => {
    const { fetch } = api({ status: 200, body: { hosts: [] } });
    expect(await plan(fetch)).toEqual({ hosts: [TINYCLOUD], source: 'requested-host' });
    expect(await plan(fetch, true)).toEqual({ hosts: [], source: 'requested-host' });
  });

  test('an API refusal or no answer: the requested host', async () => {
    expect(await plan(api({ status: 403, body: { error: 'Forbidden' } }).fetch)).toEqual({ hosts: [TINYCLOUD], source: 'requested-host' });
    expect(await plan(api({ status: 200, body: 'nope' }).fetch)).toEqual({ hosts: [TINYCLOUD], source: 'requested-host' });
    expect(await plan(api('down').fetch)).toEqual({ hosts: [TINYCLOUD], source: 'requested-host' });
  });

  test('no space id: the requested host, without asking', async () => {
    const { fetch, requests } = api({ status: 200, body: { hosts: [OWN_NODE] } });
    for (const spaceId of [undefined, '', 'not-a-space']) {
      expect(await delegateActivationPlan({ spaceId, requestedHost: TINYCLOUD, hostActivated: false, apiUrl: API, fetch }))
        .toEqual({ hosts: [TINYCLOUD], source: 'requested-host' });
    }
    expect(requests).toHaveLength(0);
  });
});
