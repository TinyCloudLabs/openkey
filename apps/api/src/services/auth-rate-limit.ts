import { getIPFromHeader } from '@better-auth/core/utils/ip';

// Better Auth keys its per-path rate limit on a client address read from `x-forwarded-for`, and accepts only a header
// with a single valid address. Production has no authenticated client-address header (docs/deployment.md): requests
// reach the API without one, or with a value the caller chose. Better Auth 1.6.10 skipped the limit for a request
// without a usable address. From 1.6.35 onward (including 1.7.29) such requests share one bucket per path, so a single
// noisy client would exhaust `/get-session` and `/oauth2/token` for every user. This rule keeps the 1.6.10 behavior:
// the limit applies to a request with a usable address (its own bucket) and is skipped for one without.

/** True when Better Auth can derive a client address from the request, so its limit has a bucket of its own. */
export function hasUsableClientAddress(request: Request): boolean {
  const forwarded = request.headers.get('x-forwarded-for');
  return forwarded !== null && getIPFromHeader(forwarded) !== null;
}

/** A Better Auth `rateLimit.customRules` entry that skips the limit for requests without a usable client address. */
export async function skipLimitWithoutClientAddress(
  request: Request,
  current: { window: number; max: number },
): Promise<{ window: number; max: number } | false> {
  return hasUsableClientAddress(request) ? current : false;
}

/** Matches every Better Auth path; listed after the specific entries, because the first matching entry wins. */
export const CLIENT_ADDRESS_LIMIT_RULES = { '/**': skipLimitWithoutClientAddress } as const;
