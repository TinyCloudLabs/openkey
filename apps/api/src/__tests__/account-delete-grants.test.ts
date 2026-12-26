import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import { mockModules, replaceModules } from './mock-module';

// In-memory model of the tables POST /api/account/delete touches. `user.delete`
// refuses while any key_grants row still references the user, mirroring the
// ON DELETE RESTRICT foreign key on key_grants.granteeUserId. A throwing
// transaction rolls the model back, as Postgres does.
type Grant = {
  id: string;
  role: 'OWNER' | 'ADMIN';
  granteeUserId: string | null;
  revokedAt: Date | null;
  revokedByUserId: string | null;
};
type Membership = { userId: string; role: 'ADMIN' | 'MEMBER'; status: 'ACTIVE' | 'REVOKED'; revokedAt: Date | null; validUntil: Date | null };
type State = {
  users: Set<string>;
  grants: Grant[];
  memberships: Membership[];
  membershipLookups: number;
  /** Runs while the renewals are being stopped, after the first checks. */
  meanwhile: () => void;
  sessionLastPasskeyAt: Date;
  leaseLookups: number;
  biometricLookups: number;
};
let state: State;

function matchesGrant(grant: Grant, where: Record<string, unknown>): boolean {
  return Object.entries(where).every(([key, value]) => {
    if (key === 'revokedAt') {
      if (value === null) return grant.revokedAt === null;
      return grant.revokedAt !== null; // { not: null }
    }
    return (grant as Record<string, unknown>)[key] === value;
  });
}

const db: any = {
  $queryRaw: async () => [],
  renewalLease: {
    findMany: async () => { state.leaseLookups += 1; state.meanwhile(); return []; },
    count: async () => 0,
  },
  $transaction: async (callback: (tx: any) => Promise<unknown>) => {
    const snapshot = structuredClone({ users: [...state.users], grants: state.grants });
    try {
      return await callback(db);
    } catch (error) {
      state.users = new Set(snapshot.users);
      state.grants = snapshot.grants;
      throw error;
    }
  },
  session: {
    findFirst: async ({ where, select }: { where: { id: string; userId: string }; select: unknown }) => {
      void select;
      return where.id === 'session_1' && where.userId === 'user_1' ? { lastPasskeyAt: state.sessionLastPasskeyAt, lastPasskeyId: 'passkey_1' } : null;
    },
    deleteMany: async () => ({ count: 0 }),
  },
  keyGrant: {
    count: async ({ where }: { where: Record<string, unknown> }) =>
      state.grants.filter((grant) => matchesGrant(grant, where)).length,
    updateMany: async ({ where, data }: { where: Record<string, unknown>; data: Partial<Grant> }) => {
      const matched = state.grants.filter((grant) => matchesGrant(grant, where));
      for (const grant of matched) Object.assign(grant, data);
      return { count: matched.length };
    },
  },
  organizationMembership: {
    count: async ({ where }: { where: Record<string, unknown> }) => {
      state.membershipLookups += 1;
      return state.memberships.filter((row) => Object.entries(where).every(([key, value]) => (row as Record<string, unknown>)[key] === value)).length;
    },
  },
  ethereumKey: { count: async () => 0, deleteMany: async () => ({ count: 0 }) },
  passkey: { count: async () => 1, findFirst: async ({ where }: { where: { id: string; userId: string; countsForStepUp: boolean } }) => where.id === 'passkey_1' && where.userId === 'user_1' && where.countsForStepUp === true ? { id: 'passkey_1' } : null, deleteMany: async () => ({ count: 0 }) },
  account: { findMany: async () => [], deleteMany: async () => ({ count: 0 }) },
  verification: { deleteMany: async () => ({ count: 0 }) },
  biometricConsentRecord: {
    findMany: async () => { state.biometricLookups += 1; return []; },
  },
  user: {
    findUnique: async ({ where }: { where: { id: string } }) => state.users.has(where.id) ? { id: where.id, email: 'one@example.test' } : null,
    delete: async ({ where }: { where: { id: string } }) => {
      if (state.grants.some((grant) => grant.granteeUserId === where.id)) {
        throw new Error('Foreign key constraint failed: key_grants_granteeUserId_fkey (RESTRICT)');
      }
      if (state.memberships.some((row) => row.userId === where.id)) throw new Error('organization_membership is append-only history');
      state.users.delete(where.id);
      return {};
    },
  },
};

// Restored afterwards: other files in the same `bun test` run read these.
const savedEnv = { WEBAUTHN_ORIGIN: process.env.WEBAUTHN_ORIGIN, CORS_ORIGIN: process.env.CORS_ORIGIN, TEE_MODE: process.env.TEE_MODE };

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', { id: 'user_1' });
      c.set('session', { id: 'session_1' });
      return next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => db }),
});

beforeAll(() => {
  process.env.CORS_ORIGIN = 'https://openkey.test';
  process.env.WEBAUTHN_ORIGIN = 'https://openkey.test';
  process.env.TEE_MODE = 'production';
});

afterAll(() => {
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

beforeEach(() => {
  state = {
    users: new Set(['user_1', 'user_2']),
    grants: [],
    memberships: [],
    membershipLookups: 0,
    meanwhile: () => {},
    sessionLastPasskeyAt: new Date(),
    leaseLookups: 0,
    biometricLookups: 0,
  };
});

async function deleteAccount(confirmation = 'DELETE MY ACCOUNT') {
  const { accountRouter } = await import('../routes/account?account-delete-grants-test' as string);
  return accountRouter.request('/delete', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://openkey.test' },
    body: JSON.stringify({ confirmation }),
  });
}

async function deletionRefusal() {
  const { accountRouter } = await import('../routes/account?account-delete-grants-test' as string);
  return (await (await accountRouter.request('/')).json() as { user: { deletionRefusal: string | null } }).user.deletionRefusal;
}

describe('POST /api/account/delete and key_grants', () => {
  test('a grant revoked earlier is detached so deletion succeeds, and its revocation record is kept', async () => {
    const revokedAt = new Date('2026-01-01T00:00:00Z');
    state.grants.push({
      id: 'grant_old', role: 'ADMIN', granteeUserId: 'user_1',
      revokedAt, revokedByUserId: 'user_2',
    });

    const response = await deleteAccount();

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ success: true });
    expect(state.users.has('user_1')).toBe(false);
    expect(state.grants[0]).toEqual({
      id: 'grant_old', role: 'ADMIN', granteeUserId: null,
      revokedAt, revokedByUserId: 'user_2',
    });
  });

  test('an active ADMIN grant is revoked by the deleted user and detached', async () => {
    state.grants.push({
      id: 'grant_admin', role: 'ADMIN', granteeUserId: 'user_1',
      revokedAt: null, revokedByUserId: null,
    });

    const response = await deleteAccount();

    expect(response.status).toBe(200);
    expect(state.users.has('user_1')).toBe(false);
    expect(state.grants[0]).toMatchObject({ granteeUserId: null, revokedByUserId: 'user_1' });
    expect(state.grants[0]!.revokedAt).toBeInstanceOf(Date);
  });

  test('an active OWNER grant returns 409 and leaves the account and grant untouched', async () => {
    state.grants.push({
      id: 'grant_owner', role: 'OWNER', granteeUserId: 'user_1',
      revokedAt: null, revokedByUserId: null,
    });

    const response = await deleteAccount();

    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ error: 'Account owns an organization key' });
    expect(state.leaseLookups).toBe(0);
    expect(state.biometricLookups).toBe(0);
    expect(state.users.has('user_1')).toBe(true);
    expect(state.grants[0]).toEqual({
      id: 'grant_owner', role: 'OWNER', granteeUserId: 'user_1',
      revokedAt: null, revokedByUserId: null,
    });
  });
});

describe('POST /api/account/delete and organization_membership', () => {
  const REFUSAL = `This account can't be deleted yet, because it is or once was a member of an organization in the OpenKey Console. We're working on it.

OpenKey hasn't deleted or changed anything, and no deletion is scheduled.

If you came from TinyCloud One, it may already have removed recordings or transcripts held by its recording services. It may also have removed Fireflies import permissions and any Fireflies sign-in saved on One's server. This step doesn't delete copies saved in TinyCloud or audio still on your device.

Questions? Write to team@tinycloud.xyz.`;
  const past = new Date('2026-01-01T00:00:00Z');
  const memberships: [string, Omit<Membership, 'userId'>][] = [
    ['a present member', { role: 'MEMBER', status: 'ACTIVE', revokedAt: null, validUntil: null }],
    ['a former member', { role: 'MEMBER', status: 'REVOKED', revokedAt: past, validUntil: past }],
    ['a member whose time is over', { role: 'MEMBER', status: 'ACTIVE', revokedAt: null, validUntil: past }],
    ['an administrator', { role: 'ADMIN', status: 'ACTIVE', revokedAt: null, validUntil: null }],
  ];

  test.each(memberships)('%s is refused before anything is changed', async (_name, membership) => {
    state.memberships.push({ userId: 'user_1', ...membership });

    const response = await deleteAccount();

    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({
      error: REFUSAL,
      code: 'organization_membership_exists',
    });
    expect(state.leaseLookups).toBe(0);
    expect(state.biometricLookups).toBe(0);
    expect(state.users.has('user_1')).toBe(true);
    expect(await deletionRefusal()).toBe(REFUSAL);
  });

  test("an account without a membership of its own is deleted, whoever else is a member", async () => {
    state.memberships.push({ userId: 'user_2', role: 'MEMBER', status: 'ACTIVE', revokedAt: null, validUntil: null });
    expect(await deletionRefusal()).toBeNull();

    const response = await deleteAccount();

    expect(response.status).toBe(200);
    expect(state.leaseLookups).toBe(1);
    expect(state.biometricLookups).toBeGreaterThan(0);
    expect(state.users).toEqual(new Set(['user_2']));
  });

  test('a membership that comes while the first steps run ends in a refusal that promises nothing', async () => {
    state.meanwhile = () => { state.memberships.push({ userId: 'user_1', role: 'MEMBER', status: 'ACTIVE', revokedAt: null, validUntil: null }); };
    state.grants.push({ id: 'grant_admin', role: 'ADMIN', granteeUserId: 'user_1', revokedAt: null, revokedByUserId: null });

    const response = await deleteAccount();

    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({
      error: REFUSAL.replace("OpenKey hasn't deleted or changed anything, and no", 'No'),
      code: 'organization_membership_exists',
    });
    expect(state.users.has('user_1')).toBe(true);
    expect(state.grants[0]).toMatchObject({ granteeUserId: 'user_1', revokedAt: null });
  });

  test('without a fresh passkey or the typed confirmation, nothing is asked or said about memberships', async () => {
    state.memberships.push({ userId: 'user_1', role: 'MEMBER', status: 'ACTIVE', revokedAt: null, validUntil: null });

    expect((await deleteAccount('yes')).status).toBe(400);
    state.sessionLastPasskeyAt = new Date(0);
    const stale = await deleteAccount();

    expect(stale.status).toBe(403);
    expect(await stale.json()).toMatchObject({ code: 'passkey_step_up_required' });
    expect(state.membershipLookups).toBe(0);
  });
});
