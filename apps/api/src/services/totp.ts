// TC-1441: an authenticator-app second factor (RFC 6238: HMAC-SHA-1, 6 digits, 30-second steps, ±1 step).
//
// The seed is sealed in the TEE under openkey/totp/<sealingContext>; Postgres holds only the sealed blob. A code is
// accepted once: its time step must be strictly newer than the last accepted one, recorded by compare-and-set.
// Failures persist on the row (5 per hour, then a one-hour lockout), so a restart never resets the count, and they
// are written in their own statement, never inside a transaction a failure could roll back.
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import { seal, unseal, type TeeClient } from '@openkey/tee';
import { createSealingContext } from './key-sealing';

export const TOTP_STEP_SECONDS = 30;
export const TOTP_DIGITS = 6;
export const TOTP_MAX_FAILURES_PER_HOUR = 5;
const LOCKOUT_MS = 60 * 60 * 1000;
const WINDOW_MS = 60 * 60 * 1000;
const ISSUER = 'OpenKey';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text: string): Uint8Array {
  const clean = text.replace(/=+$/, '').toUpperCase();
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const char of clean) {
    const index = BASE32.indexOf(char);
    if (index < 0) throw new Error('invalid base32');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** RFC 4226 HOTP value for one counter. */
export function hotp(secret: Uint8Array, counter: bigint): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(counter);
  const digest = createHmac('sha1', secret).update(message).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary = ((digest[offset]! & 0x7f) << 24) | (digest[offset + 1]! << 16) | (digest[offset + 2]! << 8) | digest[offset + 3]!;
  digest.fill(0);
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
}

export function totpStep(now: Date): bigint {
  return BigInt(Math.floor(now.getTime() / 1000 / TOTP_STEP_SECONDS));
}

/** The matched time step for `code` within ±1 step of `now` and strictly after `lastUsedStep`, or null. */
export function matchTotpCode(secret: Uint8Array, code: string, now: Date, lastUsedStep: bigint): bigint | null {
  if (!/^\d{6}$/.test(code)) return null;
  const current = totpStep(now);
  let matched: bigint | null = null;
  // Check every candidate so timing does not reveal which step matched.
  for (const step of [current - 1n, current, current + 1n]) {
    const expected = Buffer.from(hotp(secret, step));
    if (timingSafeEqual(expected, Buffer.from(code)) && step > lastUsedStep && matched === null) matched = step;
  }
  return matched;
}

const sealingPath = (sealingContext: string) => `openkey/totp/${sealingContext}`;

async function openSeed(tee: TeeClient, row: { sealedSecret: string; sealingContext: string }): Promise<Uint8Array> {
  const key = await tee.deriveKey(sealingPath(row.sealingContext));
  try {
    return base32Decode(await unseal(row.sealedSecret, key));
  } finally {
    key.fill(0);
  }
}

type TotpDatabase = Pick<PrismaClient, 'userTotpFactor' | '$transaction'>;

export type TotpBeginResult =
  | { status: 'started'; secret: string; otpauthUri: string }
  | { status: 'already_enrolled' };

/**
 * Starts (or restarts) an enrolment. A verified factor is never overwritten: removing it is its own step-up.
 * The seed is returned once, to show as a QR code; the route sends it with `Cache-Control: no-store`.
 */
export async function beginTotpEnrolment(
  db: TotpDatabase, tee: TeeClient, user: { id: string; email: string }, enrolledVia: 'passkey_step_up' | 'email_step_up',
): Promise<TotpBeginResult> {
  const existing = await db.userTotpFactor.findUnique({ where: { userId: user.id }, select: { verifiedAt: true } });
  if (existing?.verifiedAt) return { status: 'already_enrolled' };
  const seed = randomBytes(20);
  const secret = base32Encode(seed);
  seed.fill(0);
  const sealingContext = createSealingContext();
  const key = await tee.deriveKey(sealingPath(sealingContext));
  let sealedSecret: string;
  try {
    sealedSecret = await seal(secret, key);
  } finally {
    key.fill(0);
  }
  const replaced = await db.$transaction(async (tx) => {
    // Only an unverified enrolment is replaced; a verification that landed meanwhile wins.
    await tx.userTotpFactor.deleteMany({ where: { userId: user.id, verifiedAt: null } });
    if (await tx.userTotpFactor.count({ where: { userId: user.id } }) > 0) return false;
    await tx.userTotpFactor.create({ data: { id: randomUUID(), userId: user.id, sealedSecret, sealingContext, enrolledVia } });
    return true;
  });
  if (!replaced) return { status: 'already_enrolled' };
  const label = encodeURIComponent(`${ISSUER}:${user.email}`);
  return {
    status: 'started',
    secret,
    otpauthUri: `otpauth://totp/${label}?secret=${secret}&issuer=${ISSUER}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_STEP_SECONDS}`,
  };
}

export type TotpCheckResult = 'verified' | 'invalid' | 'locked' | 'absent' | 'maturing';

type FactorRow = {
  id: string; sealedSecret: string; sealingContext: string; verifiedAt: Date | null; lastUsedStep: bigint;
  failedAttempts: number; failedWindowStart: Date | null; lockedUntil: Date | null;
};

async function recordFailure(db: TotpDatabase, row: FactorRow, now: Date): Promise<'invalid' | 'locked'> {
  const windowOpen = row.failedWindowStart && now.getTime() - row.failedWindowStart.getTime() < WINDOW_MS;
  const attempts = windowOpen ? row.failedAttempts + 1 : 1;
  const locked = attempts >= TOTP_MAX_FAILURES_PER_HOUR;
  await db.userTotpFactor.update({
    where: { id: row.id },
    data: {
      failedAttempts: locked ? 0 : attempts,
      failedWindowStart: locked ? null : windowOpen ? row.failedWindowStart : now,
      lockedUntil: locked ? new Date(now.getTime() + LOCKOUT_MS) : row.lockedUntil,
    },
  });
  return locked ? 'locked' : 'invalid';
}

/**
 * Grades one code against the user's factor. `confirming` grades the unverified enrolment (and verifies it);
 * otherwise the factor must be verified, and verified no later than `matureBy` when given.
 */
export async function checkTotpCode(
  db: TotpDatabase, tee: TeeClient, userId: string, code: unknown, now = new Date(),
  options: { confirming?: boolean; matureBy?: Date } = {},
): Promise<TotpCheckResult> {
  const row = await db.userTotpFactor.findUnique({
    where: { userId },
    select: {
      id: true, sealedSecret: true, sealingContext: true, verifiedAt: true, lastUsedStep: true,
      failedAttempts: true, failedWindowStart: true, lockedUntil: true,
    },
  });
  if (!row) return 'absent';
  if (options.confirming ? row.verifiedAt !== null : row.verifiedAt === null) return 'absent';
  if (row.lockedUntil && row.lockedUntil > now) return 'locked';
  if (options.matureBy && row.verifiedAt && row.verifiedAt > options.matureBy) return 'maturing';
  if (typeof code !== 'string') return recordFailure(db, row, now);
  const seed = await openSeed(tee, row);
  let step: bigint | null;
  try {
    step = matchTotpCode(seed, code, now, row.lastUsedStep);
  } finally {
    seed.fill(0);
  }
  if (step === null) return recordFailure(db, row, now);
  // Compare-and-set: of two requests with the same code, only one moves the step forward.
  const spent = await db.userTotpFactor.updateMany({
    where: { id: row.id, lastUsedStep: { lt: step }, ...(options.confirming ? { verifiedAt: null } : { verifiedAt: { not: null } }) },
    data: {
      lastUsedStep: step, failedAttempts: 0, failedWindowStart: null, lockedUntil: null,
      ...(options.confirming ? { verifiedAt: now } : {}),
    },
  });
  return spent.count === 1 ? 'verified' : 'invalid';
}

export async function confirmTotpEnrolment(db: TotpDatabase, tee: TeeClient, userId: string, code: unknown, now = new Date()) {
  return checkTotpCode(db, tee, userId, code, now, { confirming: true });
}

/** Removes the factor. The database trigger cancels any active key export (security_factor_changed). */
export async function removeTotpFactor(db: Pick<PrismaClient, 'userTotpFactor'>, userId: string): Promise<boolean> {
  return (await db.userTotpFactor.deleteMany({ where: { userId } })).count > 0;
}

/** Public status for the settings page: never the seed. */
export async function totpStatus(db: Pick<PrismaClient, 'userTotpFactor'>, userId: string) {
  const row = await db.userTotpFactor.findUnique({ where: { userId }, select: { verifiedAt: true, createdAt: true } });
  return { enrolled: row?.verifiedAt != null, pending: row !== null && row.verifiedAt === null, verifiedAt: row?.verifiedAt ?? null };
}
