// TC-1441 Track 4: key export with a mandatory 24-hour timelock and mandatory 2FA, against the tracked migrations
// on PGlite. Covers the database guards (CHECKs, one-active index, invariants trigger, auto-cancel triggers), the
// state machine, 2FA at request AND claim, the TEE receipt, HPKE delivery, cancel links, panic lock, bounce and
// Apple hooks, the sweep and log hygiene.
//
// Time travel: Postgres' own clock cannot be moved, so an "aged" export is seeded the way only a superuser could
// (session_replication_role = replica skips triggers) with timestamps in the past and a receipt the TEE signed for
// those timestamps. A DBA-tampered row is seeded the same way with a receipt that does not match.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { createECDH, createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Hono, type MiddlewareHandler } from 'hono';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import {
  canonicalTimelockReceipt,
  EXPORT_HPKE_INFO,
  hpkeOpenBase,
  macTimelockReceipt,
  seal,
  TIMELOCK_RECEIPT_KEY_PATH,
  type TeeClient,
} from '@openkey/tee';
import { privateKeyToAddress } from 'viem/accounts';
import { createSoftPasskey, type SoftPasskey } from './soft-passkey';
import { createAccountExportRouter, createKeyExportRouter, createPublicExportCancelRouter } from '../routes/key-export';
import type { ExportMail } from '../services/key-export-notifications';
import { runKeyExportSweep } from '../services/key-export-sweep';
import { applyResendEvent, verifySvixSignature, createResendWebhookHandler } from '../services/key-export-webhook';
import { hotp, totpStep, base32Decode } from '../services/totp';
import { isAccountOriginAllowed } from '../origin-policy';
import { writeStepUpMarker } from '../services/email-otp-step-up';
import { processAppleNotification } from '../services/apple-notifications';
import { createSealingContext } from '../services/key-sealing';
import { monotonicEntryForTest } from '../services/key-export';
import { cacheTinyCloudSessionForTest, tinyCloudService } from '../services/tinycloud-service';

const root = resolve(import.meta.dir, '../../../..');
const RP = { rpID: 'openkey.test', origin: 'https://openkey.test' };
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const ORIGIN = ['http://localhost:5173', 'http://localhost:3000', process.env.WEBAUTHN_ORIGIN, ...(process.env.CORS_ORIGIN ?? '').split(',')]
  .find((candidate) => candidate && isAccountOriginAllowed(candidate, 'http://localhost:5173,http://localhost:3000'))!;

const tee: TeeClient = {
  async deriveKey(path) { return new Uint8Array(createHash('sha256').update('key-export-test').update(path).digest()); },
  async getQuote(binding) {
    return { quote: 'test-quote', eventLog: '[]', reportDataSha256: createHash('sha256').update(binding).digest('hex') };
  },
  isInTee: () => false,
};

let directory: string;
let prisma: PrismaClient;
let app: Hono;
const mails: ExportMail[] = [];
let mailerFails = false;
const stoppedLeases: string[] = [];
const endedTinyCloud: string[] = [];

const deps = () => ({
  db: prisma,
  tee,
  rp: RP,
  mailer: async (mail: ExportMail) => {
    if (mailerFails) throw new Error('resend down');
    mails.push(mail);
    return { id: `msg_${randomUUID()}` };
  },
  stopLeases: async (userId: string) => { stoppedLeases.push(userId); },
  // The API's own wiring (index.ts), recorded: a panic lock drops the in-process TinyCloud sessions.
  endTinyCloudSessions: (userId: string) => { endedTinyCloud.push(userId); return tinyCloudService.endSessionForUser(userId); },
});

// Stand-in for requireSession: the session row named by the header, if it exists (deleted sessions are refused).
const testSession: MiddlewareHandler = async (c, next) => {
  const sessionId = c.req.header('x-test-session');
  const session = sessionId ? await prisma.session.findUnique({ where: { id: sessionId }, include: { user: true } }) : null;
  if (!session || session.user.lockedAt) return c.json({ error: 'Unauthorized' }, 401);
  c.set('user' as never, { id: session.user.id, email: session.user.email } as never);
  c.set('session' as never, { id: session.id, userId: session.userId, expiresAt: session.expiresAt } as never);
  await next();
};

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'openkey-key-export-'));
  const database = new PGlite(directory);
  try {
    const migrations = (await readdir(join(root, 'packages/db/prisma/migrations'), { withFileTypes: true }))
      .filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
    for (const migration of migrations) {
      await database.exec(await readFile(join(root, 'packages/db/prisma/migrations', migration, 'migration.sql'), 'utf8'));
    }
  } finally {
    await database.close();
  }
  prisma = createPrismaClient({ connectionString: `pglite:${directory}` });
  const d = { ...deps(), session: testSession as never };
  app = new Hono();
  app.route('/api/keys', createKeyExportRouter(d));
  app.route('/api/account', createAccountExportRouter(d));
  app.route('/api/key-exports', createPublicExportCancelRouter(d));
}, 120_000);

afterAll(async () => {
  await prisma?.$disconnect();
  if (directory) await rm(directory, { recursive: true, force: true });
});

type Account = { userId: string; sessionId: string; email: string; keyId: string; address: string; privateKey: string };

async function account(options: { passkey?: 'mature' | 'fresh' | 'none' | 'not_step_up'; emailVerified?: boolean } = {}) {
  const userId = `kx-user-${randomUUID()}`;
  const sessionId = `kx-session-${randomUUID()}`;
  const email = `${userId}@example.test`;
  await prisma.user.create({ data: { id: userId, email, name: 'x', emailVerified: options.emailVerified ?? true } });
  await prisma.session.create({ data: { id: sessionId, userId, token: randomUUID(), expiresAt: new Date(Date.now() + DAY) } });
  const privateKey = `0x${createHash('sha256').update(userId).digest('hex')}`;
  const address = privateKeyToAddress(privateKey as `0x${string}`);
  const sealingContext = createSealingContext();
  const sealedBlob = await seal(privateKey, await tee.deriveKey(`openkey/key/${sealingContext}`));
  const key = await prisma.ethereumKey.create({ data: { userId, address, publicKey: address, sealedBlob, sealingContext, keyType: 'MANAGED', label: 'Main' } });
  let passkey: SoftPasskey | null = null;
  const kind = options.passkey ?? 'mature';
  if (kind !== 'none') {
    passkey = await createSoftPasskey(prisma, userId, kind !== 'not_step_up', RP.origin);
    if (kind !== 'fresh') await prisma.passkey.update({ where: { id: passkey.id }, data: { createdAt: new Date(Date.now() - 3 * DAY) } });
  }
  return { userId, sessionId, email, keyId: key.id, address, privateKey, passkey };
}

const call = (method: string, path: string, acct: { sessionId: string } | null, body?: unknown, headers: Record<string, string> = {}) =>
  app.fetch(new Request(`https://api.openkey.test${path}`, {
    method,
    headers: {
      origin: ORIGIN, 'content-type': 'application/json',
      ...(acct ? { 'x-test-session': acct.sessionId } : {}), ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  }));

function lastCode(to: string): string {
  const mail = [...mails].reverse().find((m) => m.to === to && /code/i.test(m.subject));
  return /account: (\d{6})/.exec(mail!.text)![1]!;
}

function lastCancelToken(to: string): string {
  const mail = [...mails].reverse().find((m) => m.to === to && m.text.includes('#token='));
  return /#token=([A-Za-z0-9_-]{43})/.exec(mail!.text)![1]!;
}

async function passkeyAssertion(path: string, acct: Awaited<ReturnType<typeof account>>, body?: unknown) {
  const response = await call('POST', path, acct, body ?? {});
  expect(response.status, await response.clone().text()).toBe(200);
  const offer = await response.json() as { challengeToken: string; options: never };
  return { challengeToken: offer.challengeToken, response: acct.passkey!.assert(offer.options) };
}

async function requestWithPasskeyAndEmail(acct: Awaited<ReturnType<typeof account>>) {
  const base = `/api/keys/${acct.keyId}/export/request`;
  const assertion = await passkeyAssertion(`${base}/passkey-options`, acct);
  expect((await call('POST', `${base}/email-otp`, acct, {})).status).toBe(200);
  return call('POST', base, acct, { confirmation: `export ${acct.address.slice(-6)}`, passkeyAssertion: assertion, emailOtp: lastCode(acct.email) });
}

/** An export that (as far as Postgres can tell) was requested `ageMs` ago, with a valid or tampered receipt. */
async function seedAgedExport(acct: Account, options: { ageMs?: number; alertDelayMs?: number; tamper?: boolean; status?: string; factor1?: string } = {}) {
  const ageMs = options.ageMs ?? DAY + 5 * 60 * 1000;
  const requestedAt = new Date(Date.now() - ageMs);
  const initialAlertSentAt = new Date(requestedAt.getTime() + (options.alertDelayMs ?? 0));
  const unlockAt = new Date(requestedAt.getTime() + DAY);
  const claimExpiresAt = new Date(unlockAt.getTime() + DAY);
  const id = `exp_${randomUUID().replace(/-/g, '')}`;
  const factor1 = options.factor1 ?? 'passkey:seeded';
  const receipt = {
    v: 1 as const, exportId: id, userId: acct.userId, keyId: acct.keyId, assetType: 'ETHEREUM' as const, keyAddress: acct.address,
    requestedAt: requestedAt.toISOString(), initialAlertSentAt: initialAlertSentAt.toISOString(), initialAlertMessageId: 'msg_seed',
    unlockAt: unlockAt.toISOString(), claimExpiresAt: claimExpiresAt.toISOString(), requestFactors: [factor1, 'email_otp'] as [string, string],
  };
  const payload = canonicalTimelockReceipt(receipt);
  const mac = macTimelockReceipt(await tee.deriveKey(TIMELOCK_RECEIPT_KEY_PATH), payload);
  // A tampering DBA backdates unlockAt by a day but cannot re-sign the receipt.
  const storedUnlock = options.tamper ? new Date(unlockAt.getTime() - DAY) : unlockAt;
  const storedRequested = options.tamper ? new Date(requestedAt.getTime() - DAY) : requestedAt;
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(`SET LOCAL session_replication_role = replica`);
    await tx.keyExportRequest.create({ data: {
      id, userId: acct.userId, keyId: acct.keyId, keyAddress: acct.address, status: options.status ?? 'PENDING_TIMELOCK',
      requestedAt: storedRequested, unlockAt: storedUnlock, claimExpiresAt: new Date(storedUnlock.getTime() + DAY),
      requestSessionId: acct.sessionId, requestFactor1: factor1, requestFactor2: 'email_otp',
      timelockReceiptPayload: payload, timelockReceiptMac: mac, initialAlertSentAt: options.tamper ? storedRequested : initialAlertSentAt,
      initialAlertMessageId: 'msg_seed',
    } });
  });
  return id;
}

function ephemeral() {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return { ecdh, publicKey: ecdh.getPublicKey(undefined, 'uncompressed').toString('base64url') };
}

async function claim(acct: Awaited<ReturnType<typeof account>>, exportId: string, eph = ephemeral(), extra: Record<string, unknown> = {}) {
  const base = `/api/keys/${acct.keyId}/export/${exportId}/claim`;
  const assertion = await passkeyAssertion(`${base}/passkey-options`, acct, { ephemeralPublicKey: eph.publicKey });
  expect((await call('POST', `${base}/email-otp`, acct, {})).status).toBe(200);
  const response = await call('POST', base, acct, {
    ephemeralPublicKey: eph.publicKey, passkeyAssertion: assertion, emailOtp: lastCode(acct.email), ...extra,
  });
  return { response, eph };
}

/** Prisma promises are lazy thenables; give `expect().rejects` a real Promise. */
const run = <T>(thunk: () => PromiseLike<T>): Promise<T> => (async () => thunk())();
const status = async (id: string) => (await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } })).status;
const asSuperuser = async <T>(sql: string) => prisma.$transaction(async (tx) => {
  await tx.$executeRawUnsafe(`SET LOCAL session_replication_role = replica`);
  return tx.$executeRawUnsafe(sql) as T;
});

describe('database guards', () => {
  test('an export can only be inserted as NOTIFYING, at the current time, with a 24-hour timelock', async () => {
    const acct = await account();
    const now = new Date();
    const row = (over: Record<string, unknown>) => ({
      id: `exp_${randomUUID()}`, userId: acct.userId, keyId: acct.keyId, keyAddress: acct.address, requestFactor1: 'passkey:x', requestFactor2: 'email_otp',
      requestedAt: now, unlockAt: new Date(now.getTime() + DAY), claimExpiresAt: new Date(now.getTime() + 2 * DAY), ...over,
    });
    await expect(run(() => prisma.keyExportRequest.create({ data: row({ status: 'READY_TO_CLAIM' }) as never }))).rejects.toThrow(/key_export_invalid_initial_state/);
    await expect(run(() => prisma.keyExportRequest.create({ data: row({ status: 'COMPLETED', claimedAt: now }) as never }))).rejects.toThrow();
    await expect(run(() => prisma.keyExportRequest.create({ data: row({ requestedAt: new Date(now.getTime() - DAY), unlockAt: now, claimExpiresAt: new Date(now.getTime() + DAY) }) as never })))
      .rejects.toThrow(/key_export_invalid_request_time/);
    await expect(run(() => prisma.keyExportRequest.create({ data: row({ unlockAt: new Date(now.getTime() + DAY - 60_000), claimExpiresAt: new Date(now.getTime() + 2 * DAY - 60_000) }) as never })))
      .rejects.toThrow(/timelock_24h_check/);
    await expect(run(() => prisma.keyExportRequest.create({ data: row({ claimExpiresAt: new Date(now.getTime() + 3 * DAY) }) as never }))).rejects.toThrow(/claim_window_check/);
    const first = row({});
    await prisma.keyExportRequest.create({ data: first as never });
    await expect(run(() => prisma.keyExportRequest.create({ data: row({}) as never }))).rejects.toThrow();
    // NOTIFYING can never jump to READY_TO_CLAIM or COMPLETED.
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: first.id as string }, data: { status: 'READY_TO_CLAIM' } }))).rejects.toThrow(/key_export_alert_required/);
    // The row is append-only while the account exists.
    await expect(run(() => prisma.keyExportRequest.delete({ where: { id: first.id as string } }))).rejects.toThrow(/key_export_append_only/);
  });

  test('unlock and completion need 24 hours past BOTH unlockAt and the T+0 alert (GREATEST), by the database clock', async () => {
    const acct = await account();
    const early = await seedAgedExport(acct, { ageMs: DAY - 60_000 });
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: early }, data: { status: 'READY_TO_CLAIM' } }))).rejects.toThrow(/key_export_timelock_not_elapsed/);
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: early }, data: { status: 'COMPLETED', claimedAt: new Date() } }))).rejects.toThrow(/key_export_timelock_not_elapsed/);
    await prisma.keyExportRequest.update({ where: { id: early }, data: { status: 'CANCELLED', cancelledAt: new Date(), cancelledReason: 'user_session' } });
    // The alert went out 30 minutes late: unlockAt has passed, initialAlertSentAt + 24h has not.
    const delayed = await seedAgedExport(acct, { ageMs: DAY + 60_000, alertDelayMs: 30 * 60_000 });
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: delayed }, data: { status: 'READY_TO_CLAIM' } }))).rejects.toThrow(/key_export_timelock_not_elapsed/);
    await prisma.keyExportRequest.update({ where: { id: delayed }, data: { status: 'CANCELLED', cancelledAt: new Date(), cancelledReason: 'user_session' } });
    const due = await seedAgedExport(acct);
    await prisma.keyExportRequest.update({ where: { id: due }, data: { status: 'READY_TO_CLAIM' } });
    // Timing and receipt fields are frozen; terminal states are terminal.
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: due }, data: { unlockAt: new Date() } }))).rejects.toThrow(/key_export_immutable/);
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: due }, data: { timelockReceiptMac: 'f'.repeat(64) } }))).rejects.toThrow(/key_export_immutable/);
    await prisma.keyExportRequest.update({ where: { id: due }, data: { status: 'CANCELLED', cancelledAt: new Date(), cancelledReason: 'user_session' } });
    await expect(run(() => prisma.keyExportRequest.update({ where: { id: due }, data: { status: 'READY_TO_CLAIM' } }))).rejects.toThrow(/key_export_terminal/);
  });

  test('columns are TIMESTAMPTZ(3), so the guards hold under any session TimeZone', async () => {
    const rows = await prisma.$queryRaw<Array<{ column_name: string; data_type: string }>>`
      SELECT column_name, data_type FROM information_schema.columns
       WHERE table_name IN ('key_export_request', 'key_export_cancel_token', 'key_export_audit_event', 'user_totp_factor')
         AND data_type LIKE 'timestamp%'`;
    expect(rows.length).toBeGreaterThan(10);
    for (const row of rows) expect(row.data_type).toBe('timestamp with time zone');
    const acct = await account();
    const id = await seedAgedExport(acct, { ageMs: DAY - 60 * 60_000 });
    // UTC+14: with TIMESTAMP (no zone) columns this would shift the clock comparison by 14 hours.
    let refused: unknown = null;
    await prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(`SET LOCAL TIME ZONE 'Pacific/Kiritimati'`);
      await tx.$executeRawUnsafe(`UPDATE key_export_request SET status = 'READY_TO_CLAIM' WHERE id = '${id}'`);
    }).catch((error) => { refused = error; });
    expect(String(refused)).toContain('key_export_timelock_not_elapsed');
    expect(await status(id)).toBe('PENDING_TIMELOCK');
  });

  test('audit events are append-only, and deleting the account (keys first) still works with an active export', async () => {
    const acct = await account();
    await seedAgedExport(acct);
    const event = await prisma.keyExportAuditEvent.findFirst({ where: { userId: acct.userId } })
      ?? await prisma.keyExportAuditEvent.create({ data: { id: `kea_${randomUUID()}`, userId: acct.userId, eventType: 'X', actor: 'test' } });
    await expect(run(() => prisma.keyExportAuditEvent.update({ where: { id: event.id }, data: { actor: 'other' } }))).rejects.toThrow(/append_only/);
    await expect(run(() => prisma.keyExportAuditEvent.delete({ where: { id: event.id } }))).rejects.toThrow(/append_only/);
    // POST /api/account/delete's order: keys, then the user.
    await prisma.$transaction(async (tx) => {
      await tx.ethereumKey.deleteMany({ where: { userId: acct.userId } });
      await tx.user.delete({ where: { id: acct.userId } });
    });
    expect(await prisma.keyExportRequest.count({ where: { userId: acct.userId } })).toBe(0);
    expect(await prisma.keyExportAuditEvent.count({ where: { userId: acct.userId } })).toBe(0);
  });

  test('locking the account, changing its email, deleting a passkey or archiving the key cancels the active export', async () => {
    for (const [change, reason] of [
      [(a: Account) => prisma.user.update({ where: { id: a.userId }, data: { lockedAt: new Date() } }), 'account_locked'],
      [(a: Account) => prisma.user.update({ where: { id: a.userId }, data: { email: `new-${a.email}` } }), 'security_factor_changed'],
      [(a: Account) => prisma.passkey.deleteMany({ where: { userId: a.userId } }), 'security_factor_changed'],
      [(a: Account) => prisma.ethereumKey.update({ where: { id: a.keyId }, data: { archivedAt: new Date() } }), 'key_archived'],
    ] as const) {
      const acct = await account();
      const id = await seedAgedExport(acct);
      await change(acct);
      const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } });
      expect({ status: row.status, reason: row.cancelledReason }).toEqual({ status: 'CANCELLED', reason });
      expect(await prisma.keyExportAuditEvent.count({ where: { exportId: id, eventType: 'CANCELLED' } })).toBe(1);
    }
  });
});

describe('request (T=0)', () => {
  test('passkey + email code starts a timelock only after the T+0 alert is accepted, with a valid TEE receipt', async () => {
    const acct = await account();
    const response = await requestWithPasskeyAndEmail(acct);
    expect(response.status, await response.clone().text()).toBe(201);
    expect(response.headers.get('cache-control')).toContain('no-store');
    const body = await response.json() as { export: { id: string; requestedAt: string; unlockAt: string; claimExpiresAt: string } };
    expect(Date.parse(body.export.unlockAt) - Date.parse(body.export.requestedAt)).toBe(DAY);
    const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id: body.export.id } });
    expect(row.status).toBe('PENDING_TIMELOCK');
    expect(row.requestedAt.getTime()).toBe(row.initialAlertSentAt!.getTime());
    expect(row.requestFactor1).toStartWith('passkey:');
    expect(row.requestFactor2).toBe('email_otp');
    // The key page learns the claim needs a passkey again, as the request did.
    const keyStatus = await (await call('GET', `/api/keys/${acct.keyId}/export/status`, acct)).json() as Record<string, unknown>;
    expect(keyStatus).toMatchObject({ claimRequiresPasskey: true, activeExport: { id: body.export.id } });
    const mac = macTimelockReceipt(await tee.deriveKey(TIMELOCK_RECEIPT_KEY_PATH), row.timelockReceiptPayload!);
    expect(mac).toBe(row.timelockReceiptMac!);
    expect(JSON.parse(row.timelockReceiptPayload!)).toMatchObject({ initialAlertMessageId: row.initialAlertMessageId, exportId: row.id });
    const alert = mails.find((m) => m.to === acct.email && m.subject.includes('Key export requested'))!;
    expect(alert.idempotencyKey).toBe(`export-req-${row.id}`);
    expect(alert.html).toContain('#token=');
    expect(monotonicEntryForTest(row.id)).toBeDefined();
    // One active export per account.
    const again = await requestWithPasskeyAndEmail(acct);
    expect(again.status).toBe(409);
    // A claim right away is refused before any factor is spent.
    const early = await call('POST', `/api/keys/${acct.keyId}/export/${row.id}/claim/passkey-options`, acct, { ephemeralPublicKey: ephemeral().publicKey });
    expect(await early.json()).toMatchObject({ code: 'key_export_timelock_not_elapsed' });
  });

  test('no persistent row exists before both factors verify, and every bypass is refused', async () => {
    const acct = await account();
    const base = `/api/keys/${acct.keyId}/export/request`;
    const confirmation = `EXPORT ${acct.address.slice(-6)}`;
    const noPasskey = await call('POST', base, acct, { confirmation, emailOtp: '123456', passkeyUnsupported: true });
    expect(await noPasskey.json()).toMatchObject({ code: 'passkey_required' });
    const noSecond = await call('POST', base, acct, { confirmation, passkeyAssertion: await passkeyAssertion(`${base}/passkey-options`, acct) });
    expect(await noSecond.json()).toMatchObject({ code: 'export_2fa_required' });
    const wrongCode = await call('POST', base, acct, { confirmation, passkeyAssertion: await passkeyAssertion(`${base}/passkey-options`, acct), emailOtp: '000000' });
    expect(await wrongCode.json()).toMatchObject({ code: 'export_2fa_invalid' });
    const noConfirmation = await call('POST', base, acct, {});
    expect(await noConfirmation.json()).toMatchObject({ code: 'confirmation_required' });
    expect(await prisma.keyExportRequest.count({ where: { userId: acct.userId } })).toBe(0);
    expect(await prisma.keyExportAuditEvent.count({ where: { userId: acct.userId, eventType: '2FA_FAILED' } })).toBe(1);
  });

  test('factor policy: email-only accounts need TOTP, new and session-only passkeys never count, undeliverable email blocks', async () => {
    const emailOnly = await account({ passkey: 'none' });
    const r1 = await call('POST', `/api/keys/${emailOnly.keyId}/export/request`, emailOnly, { confirmation: `EXPORT ${emailOnly.address.slice(-6)}`, emailOtp: '123456' });
    expect(await r1.json()).toMatchObject({ code: 'second_factor_required' });

    const fresh = await account({ passkey: 'fresh' });
    const r2 = await call('POST', `/api/keys/${fresh.keyId}/export/request/passkey-options`, fresh, {});
    expect(await r2.json()).toMatchObject({ code: 'factor_maturing' });
    const status = await (await call('GET', `/api/account/exports/active`, fresh)).json() as { eligibility: { blockers: string[]; nextEligibleAt: string } };
    expect(status.eligibility.blockers).toContain('factor_maturing');
    expect(Date.parse(status.eligibility.nextEligibleAt)).toBeGreaterThan(Date.now() + DAY - HOUR);

    const weak = await account({ passkey: 'not_step_up' });
    const r3 = await call('POST', `/api/keys/${weak.keyId}/export/request`, weak, { confirmation: `EXPORT ${weak.address.slice(-6)}`, emailOtp: '123456' });
    expect(await r3.json()).toMatchObject({ code: 'second_factor_required' });

    const unverified = await account({ emailVerified: false });
    const r4 = await call('POST', `/api/keys/${unverified.keyId}/export/request`, unverified, { confirmation: `EXPORT ${unverified.address.slice(-6)}` });
    expect(await r4.json()).toMatchObject({ code: 'email_undeliverable_for_export' });
  });

  test('fail closed: when Resend refuses the T+0 alert, the export is cancelled and nothing is pending', async () => {
    const acct = await account();
    const base = `/api/keys/${acct.keyId}/export/request`;
    const assertion = await passkeyAssertion(`${base}/passkey-options`, acct);
    await call('POST', `${base}/email-otp`, acct, {});
    const code = lastCode(acct.email);
    mailerFails = true;
    let response: Response;
    try {
      response = await call('POST', base, acct, { confirmation: `EXPORT ${acct.address.slice(-6)}`, passkeyAssertion: assertion, emailOtp: code });
    } finally {
      mailerFails = false;
    }
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({ code: 'notification_delivery_failed' });
    const rows = await prisma.keyExportRequest.findMany({ where: { userId: acct.userId } });
    expect(rows.map((r) => [r.status, r.cancelledReason])).toEqual([['CANCELLED', 'initial_alert_failed']]);
  });

  test('cookie session from an OpenKey origin only', async () => {
    const acct = await account();
    const bearer = await call('POST', `/api/keys/${acct.keyId}/export/request`, acct, {}, { authorization: 'Bearer x' });
    expect(bearer.status).toBe(403);
    const foreign = await call('POST', `/api/keys/${acct.keyId}/export/request`, acct, {}, { origin: 'https://evil.example' });
    expect(foreign.status).toBe(403);
    const bearerGet = await call('GET', `/api/account/exports/active`, acct, undefined, { authorization: 'Bearer x' });
    expect(bearerGet.status).toBe(403);
    expect((await call('GET', `/api/account/exports/active`, acct)).status).toBe(200);
  });
});

describe('claim (T>=24h)', () => {
  test('fresh 2FA bound to the ephemeral key releases an HPKE envelope of the exact key, once', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct);
    const { response, eph } = await claim(acct, id);
    expect(response.status, await response.clone().text()).toBe(200);
    for (const [header, value] of [['cache-control', 'no-store'], ['referrer-policy', 'no-referrer'], ['x-content-type-options', 'nosniff']]) {
      expect(response.headers.get(header)).toContain(value);
    }
    const body = await response.json() as { envelope: { enc: string; ciphertext: string; aad: string; info: string } };
    expect(body.envelope.info).toBe(EXPORT_HPKE_INFO);
    const plain = hpkeOpenBase({
      recipientPrivateKey: eph.ecdh.getPrivateKey(), enc: Buffer.from(body.envelope.enc, 'base64url'), info: new TextEncoder().encode(EXPORT_HPKE_INFO),
      aad: new TextEncoder().encode(body.envelope.aad), ciphertext: Buffer.from(body.envelope.ciphertext, 'base64url'),
    });
    const exported = JSON.parse(new TextDecoder().decode(plain));
    expect(exported).toMatchObject({ privateKeyHex: acct.privateKey, address: acct.address, keyId: acct.keyId });
    expect(privateKeyToAddress(exported.privateKeyHex)).toBe(acct.address);
    const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } });
    expect(row.status).toBe('COMPLETED');
    expect(row.claimFactor1).toStartWith('passkey:');
    expect(row.claimEphemeralPubHash).toBe(createHash('sha256').update(Buffer.from(eph.publicKey, 'base64url')).digest('hex'));
    expect((await prisma.ethereumKey.findUniqueOrThrow({ where: { id: acct.keyId } })).exportCount).toBe(1);
    expect(mails.some((m) => m.to === acct.email && m.subject.includes('was exported'))).toBe(true);
    // Single use.
    const replay = await call('POST', `/api/keys/${acct.keyId}/export/${id}/claim/passkey-options`, acct, { ephemeralPublicKey: ephemeral().publicKey });
    expect(replay.status).toBe(410);
    expect(await replay.json()).toMatchObject({ code: 'export_already_completed' });
  });

  test('no 2FA, a swapped ephemeral key, or a request-time proof never claims', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct);
    const base = `/api/keys/${acct.keyId}/export/${id}/claim`;
    const eph = ephemeral();
    const sessionOnly = await call('POST', base, acct, { ephemeralPublicKey: eph.publicKey });
    expect(await sessionOnly.json()).toMatchObject({ code: 'passkey_required' });
    // The passkey signed over key A; the claim names key B.
    const assertion = await passkeyAssertion(`${base}/passkey-options`, acct, { ephemeralPublicKey: eph.publicKey });
    await call('POST', `${base}/email-otp`, acct, {});
    const swapped = await call('POST', base, acct, { ephemeralPublicKey: ephemeral().publicKey, passkeyAssertion: assertion, emailOtp: lastCode(acct.email) });
    expect(await swapped.json()).toMatchObject({ code: 'export_2fa_invalid' });
    // A request-time challenge is bound to another purpose.
    const requestTime = await passkeyAssertion(`/api/keys/${acct.keyId}/export/request/passkey-options`, acct);
    const reused = await call('POST', base, acct, { ephemeralPublicKey: eph.publicKey, passkeyAssertion: requestTime, emailOtp: '123456' });
    expect(await reused.json()).toMatchObject({ code: 'export_2fa_invalid' });
    const invalidKey = await call('POST', base, acct, { ephemeralPublicKey: { kty: 'EC' } });
    expect(await invalidKey.json()).toMatchObject({ code: 'invalid_ephemeral_public_key' });
    expect(await status(id)).toBe('PENDING_TIMELOCK');
  });

  test('a DBA-backdated timelock fails the TEE receipt check; nothing is unsealed', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct, { ageMs: 2 * HOUR, tamper: true });
    const { response } = await claim(acct, id);
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ code: 'timelock_integrity_failed' });
    expect(await status(id)).toBe('PENDING_TIMELOCK');
    expect((await prisma.ethereumKey.findUniqueOrThrow({ where: { id: acct.keyId } })).exportCount).toBe(0);
  });

  test('a passkey added after the request (or still maturing then) can never claim it', async () => {
    const acct = await account({ passkey: 'none' });
    const id = await seedAgedExport(acct);
    const rogue = await createSoftPasskey(prisma, acct.userId, true, RP.origin);
    // Mature now, but not before the request.
    await prisma.passkey.update({ where: { id: rogue.id }, data: { createdAt: new Date(Date.now() - DAY - 60_000) } });
    const response = await call('POST', `/api/keys/${acct.keyId}/export/${id}/claim/passkey-options`, acct, { ephemeralPublicKey: ephemeral().publicKey });
    expect(await response.json()).toMatchObject({ code: 'passkey_required' });
  });

  test('past claimExpiresAt the export expires (410) instead of completing', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct, { ageMs: 2 * DAY + 60_000 });
    const response = await call('POST', `/api/keys/${acct.keyId}/export/${id}/claim/passkey-options`, acct, { ephemeralPublicKey: ephemeral().publicKey });
    expect(response.status).toBe(410);
    expect(await status(id)).toBe('EXPIRED');
  });
});

describe('TOTP factor', () => {
  const codeFor = async (userId: string, offsetSteps = 0n) => {
    const row = await prisma.userTotpFactor.findUniqueOrThrow({ where: { userId } });
    const { unseal } = await import('@openkey/tee');
    const seed = base32Decode(await unseal(row.sealedSecret, await tee.deriveKey(`openkey/totp/${row.sealingContext}`)));
    return hotp(seed, totpStep(new Date()) + offsetSteps);
  };

  test('enrol under step-up, never overwrite, replay-proof, persisted lockout, and removal cancels an active export', async () => {
    const acct = await account({ passkey: 'none' });
    expect((await call('POST', '/api/account/totp/begin', acct, {})).status).toBe(403);
    await writeStepUpMarker(prisma, 'totp_register', acct.sessionId, new Date().toISOString());
    const begun = await call('POST', '/api/account/totp/begin', acct, {});
    expect(begun.status).toBe(200);
    expect(begun.headers.get('cache-control')).toContain('no-store');
    const { secret } = await begun.json() as { secret: string };
    expect((await prisma.userTotpFactor.findUniqueOrThrow({ where: { userId: acct.userId } })).sealedSecret).not.toContain(secret);
    const code = await codeFor(acct.userId);
    expect((await call('POST', '/api/account/totp/confirm', acct, { code })).status).toBe(200);
    expect(mails.some((m) => m.to === acct.email && m.subject.includes('authenticator app was added'))).toBe(true);
    // Same code again is a replay.
    await writeStepUpMarker(prisma, 'totp_register', acct.sessionId, new Date().toISOString());
    expect((await call('POST', '/api/account/totp/begin', acct, {})).status).toBe(409);

    // Five wrong codes lock the factor in the database.
    const { checkTotpCode } = await import('../services/totp');
    for (let i = 0; i < 4; i++) expect(await checkTotpCode(prisma, tee, acct.userId, '000000')).toBe('invalid');
    expect(await checkTotpCode(prisma, tee, acct.userId, '000000')).toBe('locked');
    expect(await checkTotpCode(prisma, tee, acct.userId, await codeFor(acct.userId, 1n))).toBe('locked');
    await prisma.userTotpFactor.update({ where: { userId: acct.userId }, data: { lockedUntil: null } });

    const id = await seedAgedExport(acct, { factor1: 'email_otp' });
    await writeStepUpMarker(prisma, 'totp_remove', acct.sessionId, new Date().toISOString());
    const removed = await call('POST', '/api/account/totp/remove', acct, { code: await codeFor(acct.userId, 1n) });
    expect(removed.status, await removed.clone().text()).toBe(200);
    const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } });
    expect([row.status, row.cancelledReason]).toEqual(['CANCELLED', 'security_factor_changed']);
  });

  test('an email-only account with a mature authenticator app exports with email code + TOTP at request and claim', async () => {
    const acct = await account({ passkey: 'none' });
    await writeStepUpMarker(prisma, 'totp_register', acct.sessionId, new Date().toISOString());
    await call('POST', '/api/account/totp/begin', acct, {});
    await call('POST', '/api/account/totp/confirm', acct, { code: await codeFor(acct.userId) });
    await prisma.userTotpFactor.update({ where: { userId: acct.userId }, data: { verifiedAt: new Date(Date.now() - 3 * DAY), lastUsedStep: 0 } });
    const base = `/api/keys/${acct.keyId}/export/request`;
    await call('POST', `${base}/email-otp`, acct, {});
    const requested = await call('POST', base, acct, { confirmation: `EXPORT ${acct.address.slice(-6)}`, emailOtp: lastCode(acct.email), totpCode: await codeFor(acct.userId) });
    expect(requested.status, await requested.clone().text()).toBe(201);
    const row = await prisma.keyExportRequest.findFirstOrThrow({ where: { userId: acct.userId, status: 'PENDING_TIMELOCK' } });
    expect([row.requestFactor1, row.requestFactor2]).toEqual(['email_otp', 'totp']);
    await prisma.keyExportRequest.update({ where: { id: row.id }, data: { status: 'CANCELLED', cancelledAt: new Date(), cancelledReason: 'user_session' } });

    const aged = await seedAgedExport(acct, { factor1: 'email_otp' });
    const keyStatus = await (await call('GET', `/api/keys/${acct.keyId}/export/status`, acct)).json() as Record<string, unknown>;
    expect(keyStatus).toMatchObject({ claimRequiresPasskey: false, activeExport: { id: aged } });
    const eph = ephemeral();
    const claimBase = `/api/keys/${acct.keyId}/export/${aged}/claim`;
    await call('POST', `${claimBase}/email-otp`, acct, {});
    const claimed = await call('POST', claimBase, acct, { ephemeralPublicKey: eph.publicKey, emailOtp: lastCode(acct.email), totpCode: await codeFor(acct.userId, 1n) });
    expect(claimed.status, await claimed.clone().text()).toBe(200);
  });
});

describe('cancellation', () => {
  test('a session cancels with no 2FA; cancel links inspect without mutating and work once', async () => {
    const acct = await account();
    const response = await requestWithPasskeyAndEmail(acct);
    const { export: { id } } = await response.json() as { export: { id: string } };
    const token = lastCancelToken(acct.email);
    const inspected = await (await call('POST', '/api/key-exports/cancel-token/inspect', null, { token })).json() as Record<string, unknown>;
    expect(inspected).toMatchObject({ valid: true, active: true, status: 'PENDING_TIMELOCK' });
    expect(inspected.maskedAddress).toBe(`${acct.address.slice(0, 6)}...${acct.address.slice(-4)}`);
    expect(JSON.stringify(inspected)).not.toContain(acct.email);
    expect(await status(id)).toBe('PENDING_TIMELOCK');

    const cancelled = await call('POST', `/api/keys/exports/${id}/cancel`, acct, {});
    expect(cancelled.status).toBe(200);
    expect(await status(id)).toBe('CANCELLED');
    expect(await (await call('POST', '/api/key-exports/cancel-token/inspect', null, { token })).json()).toEqual({ valid: false });
    expect(mails.some((m) => m.to === acct.email && m.subject.includes('cancelled'))).toBe(true);
  });

  test('Cancel & Freeze from the email link locks the account and ends every session and grant', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct);
    const token = 'A'.repeat(43);
    const { cancelTokenHash } = await import('../services/key-export-notifications');
    await prisma.keyExportCancelToken.create({ data: { tokenHash: cancelTokenHash(token), exportId: id, userId: acct.userId, purpose: 'initial', expiresAt: new Date(Date.now() + DAY) } });
    const response = await call('POST', '/api/key-exports/cancel-by-token', null, { token, action: 'cancel_and_lock_account' });
    expect(response.status, await response.clone().text()).toBe(200);
    expect(await response.json()).toMatchObject({ valid: true, cancelled: true, locked: true });
    const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } });
    expect([row.status, row.cancelledReason]).toEqual(['CANCELLED', 'panic_lock']);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: acct.userId } })).lockedAt).not.toBeNull();
    expect(await prisma.session.count({ where: { userId: acct.userId } })).toBe(0);
    expect(stoppedLeases).toContain(acct.userId);
    expect(endedTinyCloud).toContain(acct.userId);
    expect(await prisma.keyExportAuditEvent.count({ where: { userId: acct.userId, eventType: 'PANIC_LOCK' } })).toBe(1);
    // Used once.
    expect(await (await call('POST', '/api/key-exports/cancel-by-token', null, { token, action: 'cancel' })).json()).toEqual({ valid: false });
  });

  test('panic freeze tears down every way to act: DB sessions, OAuth tokens, grants and the cached TinyCloud session', async () => {
    const acct = await account();
    const other = `kx-session-${randomUUID()}`;
    await prisma.session.create({ data: { id: other, userId: acct.userId, token: randomUUID(), expiresAt: new Date(Date.now() + DAY) } });
    const id = await seedAgedExport(acct);
    cacheTinyCloudSessionForTest(acct.userId);
    expect(await tinyCloudService.isEnabledForUser(acct.userId)).toBe(true);

    const response = await call('POST', `/api/keys/exports/${id}/cancel`, acct, { action: 'cancel_and_lock_account' });
    expect(response.status, await response.clone().text()).toBe(200);
    expect(await response.json()).toMatchObject({ cancelled: true, locked: true });
    // The session that froze the account ends too: nothing that was signed in can act until an unlock.
    expect(await prisma.session.count({ where: { userId: acct.userId } })).toBe(0);
    expect((await call('GET', '/api/account/exports/active', acct)).status).toBe(401);
    expect(endedTinyCloud).toContain(acct.userId);
    expect(await tinyCloudService.isEnabledForUser(acct.userId)).toBe(false);
    expect(stoppedLeases).toContain(acct.userId);
  });

  test('a plain cancel keeps the account, its sessions and its cached TinyCloud session', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct);
    cacheTinyCloudSessionForTest(acct.userId);
    const response = await call('POST', `/api/keys/exports/${id}/cancel`, acct, { action: 'cancel' });
    expect(response.status).toBe(200);
    expect(await prisma.session.count({ where: { userId: acct.userId } })).toBe(1);
    expect(endedTinyCloud).not.toContain(acct.userId);
    expect(await tinyCloudService.isEnabledForUser(acct.userId)).toBe(true);
    tinyCloudService.endSessionForUser(acct.userId);
  });

  test('invalid tokens get a uniform answer, and only failures are throttled', async () => {
    const router = createPublicExportCancelRouter({ ...deps() }, { failuresPerMinute: 2 });
    const post = (token: string) => router.request('/cancel-token/inspect', {
      method: 'POST', headers: { origin: ORIGIN, 'content-type': 'application/json' }, body: JSON.stringify({ token }),
    });
    for (let i = 0; i < 2; i++) expect(await (await post('B'.repeat(43))).json()).toEqual({ valid: false });
    expect((await post('B'.repeat(43))).status).toBe(429);
    const acct = await account();
    const id = await seedAgedExport(acct);
    const { cancelTokenHash } = await import('../services/key-export-notifications');
    await prisma.keyExportCancelToken.create({ data: { tokenHash: cancelTokenHash('C'.repeat(43)), exportId: id, userId: acct.userId, purpose: 'initial', expiresAt: new Date(Date.now() + DAY) } });
    const valid = await post('C'.repeat(43));
    expect(valid.status).toBe(200);
    expect(await valid.json()).toMatchObject({ valid: true });
  });
});

describe('alert delivery hooks', () => {
  test('a Svix-signed Resend bounce cancels the export and blocks the next request until an email code proves delivery', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct);
    const secret = `whsec_${Buffer.from('resend-test-secret').toString('base64')}`;
    const handler = createResendWebhookHandler(prisma, secret);
    const hook = new Hono().post('/hook', handler);
    const body = JSON.stringify({ type: 'email.bounced', data: { email_id: 'msg_seed', to: [acct.email] } });
    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = createHash('sha256') && (await import('node:crypto')).createHmac('sha256', Buffer.from('resend-test-secret'))
      .update(`msg_1.${timestamp}.${body}`).digest('base64');
    const bad = await hook.request('/hook', { method: 'POST', body, headers: { 'svix-id': 'msg_1', 'svix-timestamp': timestamp, 'svix-signature': 'v1,AAAA' } });
    expect(bad.status).toBe(401);
    expect(verifySvixSignature(secret, { id: 'msg_1', timestamp, signature: `v1,${signature}` }, body)).toBe(true);
    const good = await hook.request('/hook', { method: 'POST', body, headers: { 'svix-id': 'msg_1', 'svix-timestamp': timestamp, 'svix-signature': `v1,${signature}` } });
    expect(await good.json()).toEqual({ outcome: 'cancelled' });
    const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } });
    expect([row.status, row.cancelledReason]).toEqual(['CANCELLED', 'alert_email_bounced']);
    const status = await (await call('GET', '/api/account/exports/active', acct)).json() as { eligibility: { blockers: string[] } };
    expect(status.eligibility.blockers).toContain('email_bounced');
    expect(await applyResendEvent(prisma, { type: 'email.delivered', data: { email_id: 'msg_seed' } })).toBe('ignored');
  });

  test('Apple email-disabled cancels the active export in the notification transaction', async () => {
    const acct = await account();
    const id = await seedAgedExport(acct);
    const sub = `apple-${randomUUID()}`;
    await prisma.account.create({ data: { id: randomUUID(), userId: acct.userId, providerId: 'apple', accountId: sub } });
    const outcome = await processAppleNotification(prisma as never, { jti: randomUUID(), rawType: 'email-disabled', type: 'email-disabled', sub, eventTimeMs: Date.now() });
    expect(outcome).toBe('email_updated');
    const row = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id } });
    expect([row.status, row.cancelledReason]).toEqual(['CANCELLED', 'email_became_undeliverable']);
  });
});

describe('sweep', () => {
  test('cancels stuck NOTIFYING rows, sends the 12h reminder, unlocks after GREATEST(...), and expires stale claims', async () => {
    const stuck = await account();
    const stuckId = `exp_${randomUUID()}`;
    const past = new Date(Date.now() - 2 * 60_000);
    await prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(`SET LOCAL session_replication_role = replica`);
      await tx.keyExportRequest.create({ data: {
        id: stuckId, userId: stuck.userId, keyId: stuck.keyId, keyAddress: stuck.address, status: 'NOTIFYING', requestedAt: past,
        unlockAt: new Date(past.getTime() + DAY), claimExpiresAt: new Date(past.getTime() + 2 * DAY), requestFactor1: 'passkey:x', requestFactor2: 'email_otp',
      } });
    });
    const remind = await account();
    const remindId = await seedAgedExport(remind, { ageMs: 13 * HOUR });
    const ready = await account();
    const readyId = await seedAgedExport(ready);
    const stale = await account();
    const staleId = await seedAgedExport(stale, { ageMs: 2 * DAY + HOUR });

    const report = await runKeyExportSweep(deps());
    expect(report.stuckCancelled).toBeGreaterThanOrEqual(1);
    expect((await prisma.keyExportRequest.findUniqueOrThrow({ where: { id: stuckId } })).cancelledReason).toBe('initial_alert_failed');
    expect((await prisma.keyExportRequest.findUniqueOrThrow({ where: { id: remindId } })).reminder12hSentAt).not.toBeNull();
    expect(mails.some((m) => m.to === remind.email && m.idempotencyKey === `export-reminder-${remindId}`)).toBe(true);
    const readyRow = await prisma.keyExportRequest.findUniqueOrThrow({ where: { id: readyId } });
    expect(readyRow.status).toBe('READY_TO_CLAIM');
    expect(readyRow.unlockAlertSentAt).not.toBeNull();
    expect(await status(staleId)).toBe('EXPIRED');
    expect(await status(remindId)).toBe('PENDING_TIMELOCK');
    // Idempotent: a second tick sends nothing new.
    const before = mails.length;
    const again = await runKeyExportSweep(deps());
    expect(again.reminders + again.unlockAlerts).toBe(0);
    expect(mails.length).toBe(before);
  });
});

describe('hygiene', () => {
  test('a full request -> claim run logs no key, code, token, email or IP', async () => {
    const written: string[] = [];
    const original = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
      written.push(String(chunk));
      return (original as (...a: unknown[]) => boolean)(chunk, ...rest);
    }) as typeof process.stdout.write;
    const acct = await account();
    let token: string;
    let code: string;
    try {
      const requested = await requestWithPasskeyAndEmail(acct);
      expect(requested.status).toBe(201);
      token = lastCancelToken(acct.email);
      code = lastCode(acct.email);
      await prisma.keyExportRequest.updateMany({ where: { userId: acct.userId, status: 'PENDING_TIMELOCK' }, data: { status: 'CANCELLED', cancelledAt: new Date(), cancelledReason: 'user_session' } });
      const id = await seedAgedExport(acct);
      const { response } = await claim(acct, id);
      expect(response.status).toBe(200);
    } finally {
      process.stdout.write = original;
    }
    const output = written.join('');
    for (const secret of [acct.privateKey.slice(2), token!, code!, acct.email, acct.sessionId]) expect(output).not.toContain(secret);
    const rows = JSON.stringify(await prisma.keyExportAuditEvent.findMany({ where: { userId: acct.userId } }));
    expect(rows).not.toContain(acct.privateKey.slice(2));
    expect(rows).not.toContain(acct.email);
  });

  test('status and cancel are ways out of the Terms gate in index.ts', async () => {
    const index = await readFile(join(root, 'apps/api/src/index.ts'), 'utf8');
    expect(index).toContain(`['GET', '/api/account/exports/active', allowBrowserBeforeTerms]`);
    expect(index).toContain(`['POST', '/api/keys/exports/:exportId/cancel']`);
    // Export routes are mounted before the key router, cancel links outside /api/keys.
    expect(index.indexOf('createKeyExportRouter(keyExportDeps)')).toBeLessThan(index.indexOf(`app.route('/api/keys', keysRouter)`));
    expect(index).toContain(`app.route('/api/key-exports', createPublicExportCancelRouter(keyExportDeps))`);
    // A panic lock drops this process's cached TinyCloud sessions for the account.
    expect(index).toContain('endTinyCloudSessions: (userId: string) => tinyCloudService.endSessionForUser(userId)');
  });
});
