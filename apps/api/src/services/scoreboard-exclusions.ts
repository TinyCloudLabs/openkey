export const SCOREBOARD_EXCLUSION_CRITERIA = 'Excludes team, QA, agent/service and throwaway-mailbox accounts on the shared test-identity list (v1). Entries marked unsure are kept.';

// TC-4561: rules that apply without any list. Shared by GET /api/internal/metrics (the 12-bucket
// classifier) and every /api/internal/scoreboard/* count.
//
// Our bot, agent and test accounts use `<name>@bot.tinycloud.xyz` (the canonical format for any
// new one). tinycloud.xyz itself, qa-mail.tinycloud.xyz and every other *.tinycloud.xyz subdomain
// are ours too, so the whole tree is excluded.
export const INTERNAL_BOT_EMAIL_DOMAIN = /(^|\.)tinycloud\.xyz$/;

/** True for an email at tinycloud.xyz or any subdomain of it (`<name>@bot.tinycloud.xyz` and friends). */
export function isInternalBotEmail(email: string): boolean {
  return INTERNAL_BOT_EMAIL_DOMAIN.test(email.slice(email.lastIndexOf('@') + 1).toLowerCase());
}

// Probe, smoke and preview OAuth clients: their tokens, consents and grants are ours, not a user's.
// Matched case-insensitively on the client's display name or client id.
const PROBE_CLIENT_PATTERN = /test probe|^qa-|-probe$|-reauth|deploy smoke|\(test\)|\(preview\)/;

export function isProbeOAuthClient(name: string | null | undefined, clientId?: string | null): boolean {
  return [name, clientId].some((value) => typeof value === 'string' && PROBE_CLIENT_PATTERN.test(value.trim().toLowerCase()));
}

// Internal and preview app origins in app_sign_in_day: Cloudflare previews, our own dashboards and
// nodes, and local development. `unknown` and anything that is not a URL are kept (most real sign-ins
// still record `unknown`, see TC-4561).
const INTERNAL_ORIGIN_HOST = /(^|\.)(pages\.dev|workers\.dev|localhost)$|^(sitrep\.gbafa\.com|gk\.gbafa\.com|127\.0\.0\.1|\[::1\])$|^lightning-node-1\./;

export function isInternalAppOrigin(origin: string | null | undefined): boolean {
  if (typeof origin !== 'string' || !origin.includes('://')) return false;
  let hostname: string;
  try {
    hostname = new URL(origin).hostname.toLowerCase();
  } catch {
    return false;
  }
  return INTERNAL_ORIGIN_HOST.test(hostname);
}

type ReviewerRow = { userId: string | null; email: string };
/** Optional in unit-test stubs; the Prisma client always has it. */
export type ReviewerAccountTable = { findMany(args: { select: { userId: true; email: true } }): Promise<ReviewerRow[]> };

/**
 * App-review fixture accounts: bound in `reviewer_account` (by user id or by email) or held
 * (`user.reviewerHoldAt` set). A database without the table (a test stub) has no reviewer rows.
 */
export async function reviewerUserIds(
  database: { reviewerAccount?: ReviewerAccountTable },
  accounts: ReadonlyArray<{ id: string; email: string; reviewerHoldAt?: Date | null }>,
): Promise<Set<string>> {
  const rows = typeof database.reviewerAccount?.findMany === 'function'
    ? await database.reviewerAccount.findMany({ select: { userId: true, email: true } })
    : [];
  const boundIds = new Set(rows.map((row) => row.userId).filter((id): id is string => typeof id === 'string'));
  const boundEmails = new Set(rows.map((row) => row.email.toLowerCase()));
  const ids = new Set<string>();
  for (const account of accounts) {
    if (account.reviewerHoldAt != null || boundIds.has(account.id) || boundEmails.has(account.email.toLowerCase())) ids.add(account.id);
  }
  return ids;
}

type Account = { id: string; email: string; ethereumKeys: { address: string }[]; reviewerHoldAt?: Date | null };
type Rules = {
  userIds: Set<string>;
  emails: Set<string>;
  domains: Set<string>;
  addresses: Set<string>;
  keyDids: Set<string>;
};
export type ExclusionDatabase = {
  user: {
    findMany(args: { select: { id: true; email: true; reviewerHoldAt?: true; ethereumKeys: { select: { address: true } } } }): Promise<Account[]>;
  };
  reviewerAccount?: ReviewerAccountTable;
  $queryRaw<T>(query: TemplateStringsArray, ...values: unknown[]): Promise<T>;
};

export class InvalidScoreboardExclusionsError extends Error {
  constructor() { super('Invalid scoreboard exclusions'); }
}

export function parseExclusions(raw: string | undefined): Rules {
  const rules: Rules = { userIds: new Set(), emails: new Set(), domains: new Set(), addresses: new Set(), keyDids: new Set() };
  try {
    const entries: unknown = JSON.parse(raw?.trim() || '[]');
    if (!Array.isArray(entries)) throw new Error();
    for (const entry of entries) {
      if (!entry || typeof entry !== 'object') throw new Error();
      if (['status', 'decision'].some((column) =>
        typeof entry[column] === 'string' && entry[column].trim().toLowerCase() === 'unsure')) continue;
      if (typeof entry.value !== 'string' || !entry.value.trim()) throw new Error();
      const value = entry.value.trim();
      switch (entry.kind) {
        case 'user_id': rules.userIds.add(value); break;
        case 'email':
          if (!/^[^@\s]+@[^@\s]+$/.test(value)) throw new Error();
          rules.emails.add(value.toLowerCase());
          break;
        case 'email_domain':
          if (!/^[a-z0-9]+(?:[.-][a-z0-9-]+)*\.[a-z]{2,}$/i.test(value)) throw new Error();
          rules.domains.add(value.toLowerCase());
          break;
        case 'evm_address':
          if (!/^0x[0-9a-f]{40}$/i.test(value)) throw new Error();
          rules.addresses.add(value.toLowerCase());
          break;
        case 'did': {
          const pkh = /^did:pkh:eip155:\d+:(0x[0-9a-f]{40})$/i.exec(value);
          if (pkh) rules.addresses.add(pkh[1]!.toLowerCase());
          else if (/^did:key:z[1-9A-HJ-NP-Za-km-z]+$/.test(value)) rules.keyDids.add(value);
          else throw new Error();
          break;
        }
        default: throw new Error();
      }
    }
  } catch {
    throw new InvalidScoreboardExclusionsError();
  }
  return rules;
}

export function classifyExcludedAccounts(
  accounts: readonly Account[], rules: Rules, mappedKeyUsers?: ReadonlySet<string>,
  emailPrefixes: readonly string[] = [],
): { userIds: Set<string>; domainOnly: number } {
  const userIds = new Set<string>();
  let domainOnly = 0;
  for (const account of accounts) {
    const email = account.email.toLowerCase();
    const exact = rules.userIds.has(account.id) || mappedKeyUsers?.has(account.id)
      || rules.emails.has(email)
      || emailPrefixes.some((prefix) => email.startsWith(prefix))
      || account.ethereumKeys.some((key) => rules.addresses.has(key.address.toLowerCase()));
    const domain = rules.domains.has(email.slice(email.lastIndexOf('@') + 1));
    if (exact || domain) {
      userIds.add(account.id);
      if (!exact) domainOnly += 1;
    }
  }
  return { userIds, domainOnly };
}

export async function resolveScoreboardExclusions(
  database: ExclusionDatabase,
  env: Record<string, string | undefined> = process.env,
  { includeEmailPrefixes = false, includeAutomaticRules = false }: {
    includeEmailPrefixes?: boolean;
    /** Also exclude *.tinycloud.xyz mail and reviewer accounts (the scoreboard routes, TC-4561). */
    includeAutomaticRules?: boolean;
  } = {},
): Promise<{ userIds: ReadonlySet<string>; clientIds: ReadonlySet<string>; domainOnly: number }> {
  // The legacy env remains available for old releases; this resolver never falls back to it. Details: TC-1480
  const rules = parseExclusions(env.SCOREBOARD_EXCLUSIONS);
  const clientIds = new Set((env.SCOREBOARD_EXCLUDE_CLIENT_IDS ?? '').split(',').map((value) => value.trim()).filter(Boolean));
  const emailPrefixes = includeEmailPrefixes
    ? ['qa-sm-smoke-', ...(env.SCOREBOARD_EXCLUDE_EMAIL_PREFIXES ?? '').split(',')]
        .map((prefix) => prefix.trim().toLowerCase()).filter(Boolean)
    : [];
  if (!includeAutomaticRules && emailPrefixes.length === 0 && ![rules.userIds, rules.emails, rules.domains, rules.addresses, rules.keyDids].some((values) => values.size)) {
    return { userIds: new Set(), clientIds, domainOnly: 0 };
  }
  // No archivedAt filter: archived account keys still identify their account. Details: TC-1480
  const accounts = await database.user.findMany({
    select: { id: true, email: true, ...(includeAutomaticRules ? { reviewerHoldAt: true as const } : {}), ethereumKeys: { select: { address: true } } },
  });
  let mappedKeyUsers = new Set<string>();
  if (rules.keyDids.size) {
    const dids = [...rules.keyDids];
    const rows = await database.$queryRaw<{ userId: string }[]>`
      SELECT "approvedByUserId" AS "userId" FROM device_authorization
        WHERE "sessionDid" = ANY(${dids}) AND "approvedByUserId" IS NOT NULL
      UNION SELECT "approvedByUserId" AS "userId" FROM approval_request
        WHERE issuer = ANY(${dids}) AND "approvedByUserId" IS NOT NULL
      UNION SELECT "userId" FROM tinycloud_native_request
        WHERE "sessionDid" = ANY(${dids}) AND "userId" IS NOT NULL
      UNION SELECT "userId" FROM tinycloud_native_grant WHERE "sessionDid" = ANY(${dids})`;
    mappedKeyUsers = new Set(rows.map((row) => row.userId));
  }
  const listed = classifyExcludedAccounts(accounts, rules, mappedKeyUsers, emailPrefixes);
  if (includeAutomaticRules) {
    for (const account of accounts) if (isInternalBotEmail(account.email)) listed.userIds.add(account.id);
    for (const id of await reviewerUserIds(database, accounts)) listed.userIds.add(id);
  }
  return { ...listed, clientIds };
}
