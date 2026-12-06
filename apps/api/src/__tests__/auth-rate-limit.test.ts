import { describe, expect, test } from 'bun:test';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { hasUsableClientAddress, CLIENT_ADDRESS_LIMIT_RULES } from '../services/auth-rate-limit';
import { EMAIL_OTP_ADDRESS_LIMIT_OFF } from '../middleware/email-otp-rate-limit';

const ORIGIN = 'https://api.test';
const PATH = '/api/auth/get-session';
const MAX = 3;

// Better Auth keeps its counters in a process-wide store keyed by address and path, so each test uses its own addresses.
function authWithLimit() {
  return betterAuth({
    baseURL: `${ORIGIN}/api/auth`,
    secret: 'better-auth-secret-that-is-long-enough-for-a-runtime-test',
    database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
    logger: { disabled: true },
    rateLimit: { enabled: true, window: 60, max: MAX, customRules: { ...EMAIL_OTP_ADDRESS_LIMIT_OFF, ...CLIENT_ADDRESS_LIMIT_RULES } },
  });
}

async function statuses(auth: ReturnType<typeof authWithLimit>, count: number, forwardedFor?: string): Promise<number[]> {
  const out: number[] = [];
  for (let i = 0; i < count; i += 1) {
    const headers: Record<string, string> = { origin: ORIGIN };
    if (forwardedFor !== undefined) headers['x-forwarded-for'] = forwardedFor;
    out.push((await auth.handler(new Request(`${ORIGIN}${PATH}`, { headers }))).status);
  }
  return out;
}

describe('Better Auth rate limit and client addresses', () => {
  test('two clients with different addresses have separate buckets', async () => {
    const auth = authWithLimit();
    expect(await statuses(auth, MAX + 1, '203.0.113.1')).toEqual([...Array(MAX).fill(200), 429]);
    expect(await statuses(auth, MAX + 1, '203.0.113.2')).toEqual([...Array(MAX).fill(200), 429]);
  });

  test('one client exhausting its bucket does not limit another', async () => {
    const auth = authWithLimit();
    await statuses(auth, MAX + 5, '203.0.113.11');
    expect(await statuses(auth, 1, '203.0.113.12')).toEqual([200]);
  });

  test('requests without a usable address are not pooled into one bucket', async () => {
    const auth = authWithLimit();
    expect(await statuses(auth, MAX * 4)).toEqual(Array(MAX * 4).fill(200));
    expect(await statuses(auth, MAX * 4, '203.0.113.9, 10.0.0.1')).toEqual(Array(MAX * 4).fill(200));
    expect(await statuses(auth, MAX * 4, 'not-an-address')).toEqual(Array(MAX * 4).fill(200));
    // A noisy anonymous caller leaves addressed clients their own budget.
    expect(await statuses(auth, MAX, '203.0.113.3')).toEqual(Array(MAX).fill(200));
  });

  test('address detection follows the single-value rule of the limiter', () => {
    const request = (forwarded?: string) =>
      new Request(`${ORIGIN}${PATH}`, { headers: forwarded === undefined ? {} : { 'x-forwarded-for': forwarded } });
    expect(hasUsableClientAddress(request('203.0.113.1'))).toBe(true);
    expect(hasUsableClientAddress(request('2001:db8::1'))).toBe(true);
    expect(hasUsableClientAddress(request())).toBe(false);
    expect(hasUsableClientAddress(request(''))).toBe(false);
    expect(hasUsableClientAddress(request('203.0.113.1, 203.0.113.2'))).toBe(false);
    expect(hasUsableClientAddress(request('example.test'))).toBe(false);
  });
});
