// Where the delegate page activates a new delegation. An owner whose signed location record (registry v2) places the
// requested space gets the delegation activated on every node the record lists read-write for that space — for example
// TinyCloud hosting and the owner's own node, which sync. An owner with no record, a space the record does not place,
// or no answer keeps the page's existing behaviour: the requested host.
//
// The API reads and verifies the record (GET /api/delegate/activation-hosts); this module only turns its answer into
// the hosts to activate on.

const SPACE_ID = /^tinycloud:pkh:eip155:[1-9][0-9]*:0x[a-fA-F0-9]{40}:[^/?#\s]+$/;
const LOOKUP_TIMEOUT_MS = 5_000;

export type ActivationPlan = {
  /** Origins to POST the delegation to; never the host the server already activated on. */
  hosts: string[];
  /** `registry`: the owner's record placed the space. `requested-host`: the existing behaviour. */
  source: 'registry' | 'requested-host';
};

export type ActivationPlanInput = {
  spaceId: unknown;
  requestedHost: string;
  /** The server already activated the delegation on `requestedHost`. */
  hostActivated: boolean;
  /** The OpenKey API origin ('' for the page's own origin). */
  apiUrl: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
};

function origin(url: unknown): string | null {
  if (typeof url !== 'string') return null;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.origin : null;
  } catch {
    return null;
  }
}

/** The read-write nodes the API found in the owner's verified record, or null for "the requested host". */
async function recordedHosts(input: ActivationPlanInput): Promise<string[] | null> {
  if (typeof input.spaceId !== 'string' || !SPACE_ID.test(input.spaceId)) return null;
  const fetchImpl = input.fetch ?? globalThis.fetch.bind(globalThis);
  const res = await fetchImpl(`${input.apiUrl}/api/delegate/activation-hosts?space=${encodeURIComponent(input.spaceId)}`, {
    credentials: 'include',
    signal: AbortSignal.timeout(input.timeoutMs ?? LOOKUP_TIMEOUT_MS),
  });
  if (!res.ok) return null;
  const body: unknown = await res.json();
  const hosts = body && typeof body === 'object' && Array.isArray((body as { hosts?: unknown }).hosts)
    ? (body as { hosts: unknown[] }).hosts.map(origin).filter((host): host is string => host !== null)
    : [];
  return hosts.length > 0 ? [...new Set(hosts)] : null;
}

export async function delegateActivationPlan(input: ActivationPlanInput): Promise<ActivationPlan> {
  let recorded: string[] | null;
  try {
    recorded = await recordedHosts(input);
  } catch {
    recorded = null;
  }
  if (!recorded) return { hosts: input.hostActivated ? [] : [input.requestedHost], source: 'requested-host' };
  const activated = input.hostActivated ? origin(input.requestedHost) : null;
  return { hosts: recorded.filter((host) => host !== activated), source: 'registry' };
}
