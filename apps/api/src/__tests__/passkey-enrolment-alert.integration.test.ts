// TC-1441: a newly enrolled passkey sends the owner the same "a new factor was added" alert an authenticator app
// does. Best effort, after the enrolment committed: a mail outage never removes or blocks the passkey, and a refused
// enrolment sends nothing. Runs Better Auth's after-hook for /passkey/verify-registration against the tracked
// migrations on PGlite.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { PGlite } from '@electric-sql/pglite';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { passkeyEnrolmentPlugin, sendPasskeyEnrolledAlert } from '../services/passkey-enrolment';
import { writeStepUpMarker } from '../services/email-otp-step-up';
import type { ExportMail } from '../services/key-export-notifications';

const root = resolve(import.meta.dir, '../../../..');
let directory: string;
let prisma: PrismaClient;

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'openkey-passkey-alert-'));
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
}, 120_000);

afterAll(async () => {
  await prisma?.$disconnect();
  if (directory) await rm(directory, { recursive: true, force: true });
});

async function enrolling(options: { proof: boolean }) {
  const userId = `pk-alert-${randomUUID()}`;
  const sessionId = `pk-alert-session-${randomUUID()}`;
  const email = `${userId}@example.test`;
  await prisma.user.create({ data: { id: userId, email, name: 'x', emailVerified: true } });
  await prisma.session.create({ data: { id: sessionId, userId, token: randomUUID(), expiresAt: new Date(Date.now() + 3_600_000) } });
  if (options.proof) await writeStepUpMarker(prisma, 'passkey_register', sessionId, 'email_step_up');
  // What Better Auth's verify-registration has stored by the time the after-hook runs.
  const passkey = await prisma.passkey.create({ data: {
    id: randomUUID(), userId, name: 'new', publicKey: 'pk', credentialID: randomUUID(), counter: 0, deviceType: 'singleDevice', backedUp: false,
  } });
  return { userId, sessionId, email, passkey };
}

function afterHook(mailer: ((mail: ExportMail) => Promise<{ id: string }>) | undefined, session: { userId: string; sessionId: string; email: string }) {
  const plugin = passkeyEnrolmentPlugin(prisma, async () => ({
    session: { id: session.sessionId, createdAt: new Date() }, user: { id: session.userId, email: session.email },
  }), mailer);
  const hook = plugin.hooks.after.find((entry) => entry.matcher({ path: '/passkey/verify-registration' } as never))!;
  return (returned: unknown) => (hook.handler as unknown as (ctx: unknown) => Promise<unknown>)({
    path: '/passkey/verify-registration', headers: new Headers({ cookie: 'session' }), context: { returned },
  });
}

describe('passkey enrolment alert (TC-1441)', () => {
  test('a verified enrolment records provenance and mails the owner once, keyed by the passkey', async () => {
    const acct = await enrolling({ proof: true });
    const mails: ExportMail[] = [];
    const run = afterHook(async (mail) => { mails.push(mail); return { id: 'msg_1' }; }, acct);
    await run({ id: acct.passkey.id, userId: acct.userId, credentialID: acct.passkey.credentialID });

    const stored = await prisma.passkey.findUniqueOrThrow({ where: { id: acct.passkey.id } });
    expect(stored.enrolledVia).toBe('email_step_up');
    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ to: acct.email, subject: 'A new passkey was added to your OpenKey account' });
    expect(mails[0]!.idempotencyKey).toBe(`factor-added-passkey-${acct.passkey.id}`);
    expect(mails[0]!.text).toContain("can't be used to export keys for 24 hours");
    expect(mails[0]!.text).toContain('/dashboard/settings');
  });

  test('a mail outage never removes or blocks the enrolled passkey', async () => {
    const acct = await enrolling({ proof: true });
    const run = afterHook(async () => { throw new Error('provider down'); }, acct);
    await run({ id: acct.passkey.id, userId: acct.userId, credentialID: acct.passkey.credentialID });
    expect((await prisma.passkey.findUniqueOrThrow({ where: { id: acct.passkey.id } })).enrolledVia).toBe('email_step_up');
  });

  test('a refused enrolment (no step-up proof) deletes the passkey and sends nothing', async () => {
    const acct = await enrolling({ proof: false });
    const mails: ExportMail[] = [];
    const run = afterHook(async (mail) => { mails.push(mail); return { id: 'msg_2' }; }, acct);
    await expect(run({ id: acct.passkey.id, userId: acct.userId, credentialID: acct.passkey.credentialID })).rejects.toThrow();
    expect(await prisma.passkey.count({ where: { id: acct.passkey.id } })).toBe(0);
    expect(mails).toHaveLength(0);
  });

  test('sendPasskeyEnrolledAlert reports delivery and never throws', async () => {
    expect(await sendPasskeyEnrolledAlert(undefined, 'a@example.test', 'pk')).toBe(false);
    expect(await sendPasskeyEnrolledAlert(async () => ({ id: 'ok' }), 'a@example.test', 'pk')).toBe(true);
    expect(await sendPasskeyEnrolledAlert(async () => { throw new Error('down'); }, 'a@example.test', 'pk')).toBe(false);
  });
});
